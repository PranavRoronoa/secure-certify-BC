#!/usr/bin/env python
"""XGBoost classifier stage tests.

    ml/.venv/Scripts/python.exe ml/tests/test_classifier.py

Exit 0 only when every assertion passes. Same convention as the other suites.

What is asserted here is PROVENANCE, DETERMINISM and REFUSAL - not a score. The
classifier's numbers are a property of a corpus whose forgeries this project
generated; asserting a good ROC-AUC would pin a fact about the generator and
call it a test. What the code must guarantee is that the model was fitted on
train rows only, that it is reproducible, that it consumes exactly the 45
features its artifact claims, and that it refuses to load when any of that
stops being true.

The one substantive assertion about behaviour is that the two upstream model
scores stay MISSING. Populating them is fusion, and fusion is a later stage
with leakage questions of its own; a test is the right place to make that
non-negotiable.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import corpus_matrix as CM                                     # noqa: E402
import smoke_test as SM                                        # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml import classifier as C                   # noqa: E402
from securecertify_ml import features as F                     # noqa: E402
from securecertify_ml.features import imaging as I             # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

PASSED = 0
FAILED = 0


def check(label, condition, detail=""):
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print("  PASS  %s" % label)
    else:
        FAILED += 1
        print("  FAIL  %s %s" % (label, detail))


def section(name):
    print("\n=== %s ===" % name)


def raises(exc_type, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except exc_type:
        return True
    except Exception:
        return False
    return False


FINGERPRINT = "f05735f4fe195441ae029a6d5478638bea9afaabd2068d4fc95caa9f89b4d4f0"

ML_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIDECAR_PATH = os.path.join(A.DATA_MODELS_DIR, "classifier.json")
MODEL_PATH = os.path.join(A.DATA_MODELS_DIR, "classifier.ubj")
RESULTS_JSON = os.path.join(ML_DIR, "data", "results", "classifier_baseline.json")

HAVE_ARTIFACT = os.path.exists(SIDECAR_PATH) and os.path.exists(MODEL_PATH)


# --- stage contract ---------------------------------------------------------

section("stage contract")

check("the stage consumes the fusion model view", C.MODEL_VIEW == "fusion")
check("the fusion view is 45 features",
      len(V.feature_names(C.MODEL_VIEW)) == 45)
check("score direction is recorded",
      C.SCORE_DIRECTION == "higher_is_more_likely_manipulated")
check("the schema is unchanged by this phase",
      S.schema_fingerprint() == FINGERPRINT and S.FEATURE_COUNT == 48)
check("the classifier stage maps to the fusion view in ARTIFACT_VIEWS",
      V.ARTIFACT_VIEWS["classifier"] == "fusion")

# --- excluded inputs --------------------------------------------------------

section("forbidden inputs cannot become features")

names = V.feature_names(C.MODEL_VIEW)
check("no EXCLUDED_INPUTS name appears in the fusion view",
      not S.EXCLUDED_INPUTS.intersection(names),
      str(sorted(S.EXCLUDED_INPUTS.intersection(names))))
for forbidden in ("sha256_hash", "qr_token", "status", "revoked_at",
                  "blockchain_status", "provider_id", "id", "student_uid"):
    check("%s is not a feature" % forbidden, forbidden not in names)

# The extractor is the enforcement point, and it uses TWO different mechanisms.
# Asserting the wrong one would pass while proving nothing, so both are pinned
# here explicitly.
#
#   * `certificate` is read through an ALLOW-LIST (file_type, certificate_name,
#     issued_at). A forbidden field there is never copied, so it cannot become a
#     feature - extraction succeeds and the value simply never exists. The
#     allow-list is why `certificate.id`, which the transport contract requires
#     and EXCLUDED_INPUTS forbids, can be passed at all.
#   * `context` is asserted against EXCLUDED_INPUTS directly, because it is the
#     one dict that exists to carry trusted values and is therefore the one a
#     caller could smuggle authoritative state through.
poisoned = {
    "certificate": {"id": "c1", "file_type": "png", "certificate_name": "X",
                    "issued_at": "2024-01-01", "sha256_hash": "a" * 64,
                    "status": "revoked", "qr_token": "secret"},
    "context": {"owner_full_name": "A B"},
    "file": {}, "ocr": {"status": "completed", "data": {}},
}
extracted = F.extract(poisoned)
check("forbidden fields on the certificate are dropped by the allow-list",
      not S.EXCLUDED_INPUTS.intersection(extracted))
check("and none of their values reaches the fusion vector",
      len(V.model_input("fusion", extracted)["values"]) == 45)
check("the allow-list keeps certificate.id out of the features",
      "id" not in extracted)

for field, value in (("revoked_at", "2024-05-05"), ("sha256_hash", "b" * 64),
                     ("qr_token", "secret"), ("status", "revoked"),
                     ("blockchain_status", "anchored"), ("provider_id", "p1")):
    smuggled = copy.deepcopy(poisoned)
    smuggled["certificate"] = {"file_type": "png", "certificate_name": "X",
                               "issued_at": "2024-01-01"}
    smuggled["context"][field] = value
    check("%s smuggled through context is REFUSED" % field,
          raises(S.SchemaError, F.extract, smuggled))

if not HAVE_ARTIFACT:
    print("\n  SKIP  no trained artifact; run ml/train_classifier.py first")
else:
    with open(SIDECAR_PATH, "r", encoding="utf-8") as fh:
        sidecar = json.load(fh)

    # --- artifact compatibility -------------------------------------------

    section("artifact loading and compatibility")

    check("the artifact exists", A.exists("classifier"))
    check("it verifies against this build", A.is_loadable("classifier"))
    check("the stage reports itself available", C.is_available())

    model, meta = C.load(force=True)
    check("load() returns a fitted booster", hasattr(model, "predict_proba"))
    check("load() returns the sidecar",
          meta.get("model_type") == "xgboost.XGBClassifier")
    check("the booster expects 45 features",
          getattr(model, "n_features_in_", None) == 45,
          str(getattr(model, "n_features_in_", None)))
    check("the sidecar records this schema fingerprint",
          sidecar["feature_schema_fingerprint"] == FINGERPRINT)
    check("and this view fingerprint",
          sidecar["model_view"]["model_view_fingerprint"]
          == V.model_view_fingerprint("fusion"))
    check("it names 45 features with 45 canonical indices",
          sidecar["model_view"]["feature_count"] == 45
          and len(sidecar["model_view"]["feature_names"]) == 45
          and len(sidecar["model_view"]["feature_indices"]) == 45)
    check("the recorded names are exactly the fusion view's",
          tuple(sidecar["model_view"]["feature_names"]) == names)
    check("the three Phase-1H exclusions are absent from the artifact",
          not any(n in sidecar["model_view"]["feature_names"]
                  for n in V.MODEL_EXCLUDED_FEATURES))
    check("artifact sha256 is recorded and matches the file on disk",
          sidecar["artifact_sha256"] == A.digest("classifier"))
    check("labels are recorded explicitly",
          sidecar["labels"] == {"genuine": 0, "forged": 1})
    check("environment versions are recorded",
          bool(sidecar["environment"].get("xgboost")))
    check("describe() reports the loaded stage",
          C.describe()["available"] is True
          and C.describe()["model_view"] == "fusion")

    # --- train-only fitting -------------------------------------------------

    section("fitted on the train split only")

    training = sidecar["training"]
    check("fit splits are train only", training["fit_splits"] == ["train"])
    check("the fit rule is recorded",
          training["fit_rule"] == "split == 'train' (both classes)")

    rows = SM.load_manifest(CM.DEFAULT_MANIFEST)
    train_rows = [r for r in rows if r["split"] == "train"]
    check("the recorded sample count equals the train rows in the corpus",
          training["n_samples"] == len(train_rows),
          "%s vs %s" % (training["n_samples"], len(train_rows)))
    check("which is 3000 for the 6,000-sample corpus",
          training["n_samples"] == 3000)
    check("class counts are balanced 1500/1500",
          training["class_counts"] == {"genuine": 1500, "forged": 1500})
    check("class counts match the corpus",
          training["class_counts"]["forged"]
          == sum(1 for r in train_rows if r["label"] == 1))
    check("the training manifest fingerprint matches the corpus on disk",
          training["manifest_fingerprint"] == CM.manifest_fingerprint(rows))
    check("25 training template families are recorded",
          training["train_template_families"] == 25)

    # Selection used validation, and only validation.
    selection = sidecar["selection"]
    check("hyperparameters were selected on val",
          selection["selection_split"] == "val")
    check("every grid candidate is recorded, not just the winner",
          len(selection["candidates"]) >= 5)
    check("candidates record val metrics only",
          all(set(c) >= {"val_roc_auc", "val_pr_auc"}
              and not any(k.startswith("test") or k.startswith("unseen")
                          for k in c)
              for c in selection["candidates"]))
    check("the chosen config is one of the candidates",
          any(all(c[k] == selection["chosen"][k] for k in selection["chosen"])
              for c in selection["candidates"]))
    check("the selection note records that test/unseen were not read",
          "not read" in selection["note"])
    check("the seed is recorded", sidecar["random_seed"] == 20260906)
    check("the refit-reproducibility check passed",
          training["refit_reproduced_predictions"] is True)

    # --- fusion is NOT built ------------------------------------------------

    section("no fusion: the upstream model scores stay missing")

    check("both upstream scores are in the fusion view",
          all(n in names for n in C.UPSTREAM_SCORE_FEATURES))
    check("the artifact records them as unpopulated",
          sidecar["preprocessing"]["upstream_scores_populated"] is False)
    check("and lists them among the all-NaN columns",
          all(n in sidecar["preprocessing"]["all_nan_features"]
              for n in C.UPSTREAM_SCORE_FEATURES))
    check("the model never split on them",
          not any(n in sidecar["feature_importance"]["gain"]
                  for n in C.UPSTREAM_SCORE_FEATURES))

    val = CM.build("fusion", splits=("val",))
    idx = {n: i for i, n in enumerate(val["feature_names"])}
    check("every built row leaves the upstream scores as None",
          all(row[idx[n]] is None
              for row in val["X"] for n in C.UPSTREAM_SCORE_FEATURES))

    # --- deterministic inference -------------------------------------------

    section("deterministic inference")

    sample = val["X"][:80]
    first = C.predict_matrix(sample)
    check("predicting the same matrix twice is identical",
          first == C.predict_matrix(sample))

    C.load(force=True)
    check("a freshly loaded artifact predicts identically",
          first == C.predict_matrix(sample))
    check("predicting one row matches its value in the batch",
          C.predict_matrix([sample[0]])[0] == first[0])
    check("probabilities are in [0, 1]", all(0.0 <= p <= 1.0 for p in first))
    check("probabilities are not degenerate", len(set(first)) > 1)
    check("prediction is order-independent",
          C.predict_matrix(list(reversed(sample))) == list(reversed(first)))

    check("a 48-feature row (the canonical view) is refused",
          raises(C.ClassifierError, C.predict_matrix, [[0.0] * 48]))
    check("a 43-feature row (the anomaly view) is refused",
          raises(C.ClassifierError, C.predict_matrix, [[0.0] * 43]))

    ocr_by_id = SM.load_ocr(CM.ocr_shards())
    records = SM.ground_truth(rows)
    row = next(r for r in rows if r["split"] == "val")
    sparse = F.extract(SM.build_request(row, records[row["sample_id"]],
                                        ocr_by_id.get(row["sample_id"]),
                                        CM.DEFAULT_IMAGES))
    value, indicators = C.predict(sparse)
    check("predict() agrees with the matrix path",
          value == C.predict_matrix([V.model_input("fusion", sparse)["values"]])[0])
    check("predict() is deterministic", value == C.predict(sparse)[0])
    check("the indicator names its direction and view",
          indicators[0]["direction"] == C.SCORE_DIRECTION
          and indicators[0]["view"] == "fusion")
    check("the indicator accounts for all 45 features",
          indicators[0]["measured_feature_count"]
          + indicators[0]["missing_feature_count"] == 45)

    # --- deterministic training --------------------------------------------

    section("deterministic training")

    import numpy as np
    import xgboost as xgb

    train = CM.build("fusion", splits=("train",))
    X = np.array([[np.nan if v is None else float(v) for v in r]
                  for r in train["X"]], dtype=float)
    y = np.array(train["y"])
    params = dict(sidecar["hyperparameters"])
    a = xgb.XGBClassifier(**params).fit(X, y)
    b = xgb.XGBClassifier(**params).fit(X, y)
    Xv = np.array([[np.nan if v is None else float(v) for v in r]
                   for r in sample], dtype=float)
    check("two fits with the same seed and data agree exactly",
          np.array_equal(a.predict_proba(Xv), b.predict_proba(Xv)))
    # A refit no longer reproduces the saved artifact, and that is CORRECT.
    #
    # The artifact was fitted when all 18 image-forensic features were absent -
    # 18 all-NaN columns of the fusion view, which XGBoost cannot split on.
    # Phase 2E populated them, so a fit run today sees 18 more usable columns
    # and finds different trees. Asserting the old equality would be asserting
    # that Phase 2E changed nothing, which is the opposite of what happened.
    #
    # What must still hold, and is checked instead:
    #   * a refit is deterministic (above)
    #   * the SAVED artifact's own predictions are unchanged, because it never
    #     split on any of the 18 - which is what keeps every Phase 2B and 2D
    #     number valid against the current extractor
    forensic = [n for n in V.feature_names("fusion")
                if n in I.IMAGE_FORENSIC_FEATURES]
    check("the fusion view carries the 18 image-forensic features",
          len(forensic) == 18)
    check("the saved artifact split on none of them",
          not [n for n in forensic
               if n in (sidecar.get("feature_importance", {}).get("gain") or {})])

    # Blank the 18 back to their pre-2E state and re-score through the saved
    # model. If it never used them, the probabilities cannot move.
    columns = [i for i, n in enumerate(V.feature_names("fusion"))
               if n in I.IMAGE_FORENSIC_FEATURES]
    pre_2e = [list(row) for row in sample]
    for row in pre_2e:
        for i in columns:
            row[i] = None
    check("the saved artifact scores identically with and without them",
          C.predict_matrix(pre_2e) == list(first))

    check("a refit today differs from the artifact, because the inputs grew",
          not np.allclose(a.predict_proba(Xv)[:, 1], first, rtol=0, atol=1e-12))

    # --- stale and malformed artifacts --------------------------------------

    section("stale and malformed artifacts are refused")

    tmp = tempfile.mkdtemp(prefix="securecertify_classifier_")
    original = A.MODEL_DIRS
    try:
        shutil.copy(MODEL_PATH, tmp)
        A.MODEL_DIRS = (tmp,)

        def write(m):
            with open(os.path.join(tmp, "classifier.json"), "w",
                      encoding="utf-8") as fh:
                json.dump(m, fh)

        write(sidecar)
        check("an unmodified sidecar elsewhere still loads",
              A.is_loadable("classifier"))

        stale = copy.deepcopy(sidecar)
        stale["feature_schema_fingerprint"] = "0" * 64
        write(stale)
        check("a stale SCHEMA fingerprint is refused",
              raises(S.SchemaError, C.verify) and not C.is_available())

        stale = copy.deepcopy(sidecar)
        stale["model_view"]["model_view_fingerprint"] = "1" * 64
        write(stale)
        check("a stale VIEW fingerprint is refused",
              raises(S.SchemaError, C.verify))

        # The case a schema check alone cannot catch: fitted on the pre-1H
        # 48-feature canonical view, whose schema fingerprint is still correct.
        pre_1h = copy.deepcopy(sidecar)
        pre_1h["model_view"]["feature_count"] = 48
        pre_1h["model_view"]["feature_names"] = list(S.FUSION_FEATURES)
        write(pre_1h)
        check("an artifact fitted on the wider canonical view is refused",
              raises(S.SchemaError, C.verify))

        wrong_view = copy.deepcopy(sidecar)
        wrong_view["model_view"]["view"] = "anomaly"
        write(wrong_view)
        check("an artifact recording the anomaly view is refused",
              raises(S.SchemaError, C.verify))

        no_view = copy.deepcopy(sidecar)
        del no_view["model_view"]
        write(no_view)
        check("an artifact recording no model view is refused",
              raises(S.SchemaError, C.verify))

        os.remove(os.path.join(tmp, "classifier.json"))
        check("an artifact with no sidecar is refused",
              raises(S.SchemaError, C.verify))

        write(sidecar)
        os.remove(os.path.join(tmp, "classifier.ubj"))
        check("a sidecar with no model file is refused",
              raises(S.SchemaError, C.verify))

        with open(os.path.join(tmp, "classifier.ubj"), "w", encoding="utf-8") as fh:
            fh.write("not a booster")
        check("a corrupt model file is refused, not half-loaded",
              raises(C.ClassifierError, C.load, True))
    finally:
        A.MODEL_DIRS = original
        shutil.rmtree(tmp, ignore_errors=True)

    check("the real artifact still loads after the temp-dir swap",
          C.is_available())


# --- the recorded evaluation ------------------------------------------------

section("the recorded evaluation")

if not os.path.exists(RESULTS_JSON):
    print("  SKIP  no classifier_baseline.json; run ml/eval_classifier.py")
else:
    with open(RESULTS_JSON, "r", encoding="utf-8") as fh:
        results = json.load(fh)

    check("the evaluation used this schema",
          results["identity"]["feature_schema_fingerprint"] == FINGERPRINT)
    check("and the fusion view",
          results["identity"]["model_view"] == "fusion"
          and results["identity"]["model_view_feature_count"] == 45)
    check("it evaluated the corpus the model was fitted on",
          results["identity"]["evaluated_on_training_corpus"] is True)

    splits = results["splits"]
    check("all four splits were evaluated",
          set(splits) == {"train", "val", "test", "unseen_template"})
    check("train is flagged in-sample", splits["train"]["in_sample"] is True)
    check("test and unseen_template are separate, not pooled",
          splits["test"]["n"] == 840 and splits["unseen_template"]["n"] == 1200)
    check("every split is balanced",
          all(splits[s]["genuine"] == splits[s]["forged"] for s in splits))

    # The holdout is the point. Verify it really is the declared families.
    from securecertify_ml.dataset import templates as T
    rows = SM.load_manifest(CM.DEFAULT_MANIFEST)
    unseen = {r["template_id"] for r in rows if r["split"] == "unseen_template"}
    check("unseen_template is exactly the 10 declared holdout families",
          unseen == set(T.UNSEEN_TEMPLATES))
    check("none of them appears in train, val or test",
          not unseen & {r["template_id"] for r in rows
                        if r["split"] in ("train", "val", "test")})

    for split in ("val", "test", "unseen_template"):
        block = splits[split]
        check("%s reports ROC-AUC and PR-AUC" % split,
              block["roc_auc"] is not None and block["pr_auc"] is not None)
        check("%s reports a confusion matrix at p>=0.5" % split,
              set(block["at_p50"]["confusion_matrix"]) == {"tp", "fp", "tn", "fn"})
        check("%s confusion counts sum to n" % split,
              sum(block["at_p50"]["confusion_matrix"].values()) == block["n"])
        check("%s reports precision, recall, F1 and FPR" % split,
              all(block["at_p50"][k] is not None
                  for k in ("precision", "recall", "f1", "fpr")))
        check("%s reports all 12 manipulation classes" % split,
              len(block["by_manipulation"]) == 12)
        check("%s reports all three severity tiers" % split,
              set(block["by_severity"]) == {"subtle", "moderate", "obvious"})
        check("%s separates genuine from benign_recompression" % split,
              "none" in block["by_manipulation"]
              and "benign_recompression" in block["by_manipulation"])

    for split in ("test", "unseen_template"):
        check("%s carries val-calibrated operating points" % split,
              splits[split]["operating_points_val_calibrated"] is not None)
    check("val is not scored against thresholds calibrated on itself twice",
          splits["val"]["operating_points_val_calibrated"] is None)

    check("feature importance is reported with a causation caveat",
          "not what causes" in results["feature_importance"]["note"])
    check("importance is ranked by gain",
          len(results["feature_importance"]["top_by_gain"]) > 0)
    check("the comparison to the Phase 2A baseline is recorded",
          results["comparison_to_anomaly_baseline"] is not None)
    check("and it names the Isolation Forest",
          "IsolationForest" in
          results["comparison_to_anomaly_baseline"]["model_type"])
    check("the caveats record the synthetic-forgery upper bound",
          any("upper bound" in c for c in results["caveats"]))
    check("and that no fusion was built",
          any("no fusion" in c.lower() for c in results["caveats"]))


print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
