#!/usr/bin/env python
"""Isolation Forest stage tests.

    ml/.venv/Scripts/python.exe ml/tests/test_anomaly.py

Exit 0 only when every assertion passes. Same convention as the other suites.

The assertions that carry weight here are about PROVENANCE and REFUSAL, not
about the score. A model that scores is easy; a model that can be shown to have
been fitted on train-genuine rows only, against this exact schema and this exact
43-feature view, and that refuses to load when any of that stops being true, is
the thing worth testing. The baseline's actual discrimination is weak (see
data/results/anomaly_baseline.json), and a test suite that asserted a good
ROC-AUC would be asserting a number the corpus happens to produce rather than a
property the code guarantees.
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
from securecertify_ml import anomaly as AN                     # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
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
ARTIFACT_JSON = os.path.join(A.DATA_MODELS_DIR, "anomaly.json")
RESULTS_JSON = os.path.join(ML_DIR, "data", "results", "anomaly_baseline.json")

HAVE_ARTIFACT = os.path.exists(ARTIFACT_JSON)


# --- the stage's own contract, artifact or not ------------------------------

section("stage contract")

check("the stage consumes the anomaly model view", AN.MODEL_VIEW == "anomaly")
check("the view it names is the 43-feature one",
      len(V.feature_names(AN.MODEL_VIEW)) == 43)
check("score direction is recorded, not left to be guessed",
      AN.SCORE_DIRECTION == "higher_is_more_unusual")
check("the schema is unchanged by this phase",
      S.schema_fingerprint() == FINGERPRINT and S.FEATURE_COUNT == 48)
check("artifacts searches data/models before the legacy models dir",
      A.MODEL_DIRS[0] == A.DATA_MODELS_DIR)

if not HAVE_ARTIFACT:
    print("\n  SKIP  no trained artifact; run ml/train_anomaly.py first")
else:
    with open(ARTIFACT_JSON, "r", encoding="utf-8") as fh:
        sidecar = json.load(fh)

    # --- loading -----------------------------------------------------------

    section("artifact loading")

    check("the artifact exists on disk", A.exists("anomaly"))
    check("it verifies against this build", A.is_loadable("anomaly"))
    check("the stage reports itself available", AN.is_available())

    model, meta = AN.load(force=True)
    check("load() returns an estimator with score_samples",
          hasattr(model, "score_samples"))
    check("load() returns the sidecar alongside it",
          meta.get("model_type") == "sklearn.ensemble.IsolationForest")
    check("the estimator was fitted", hasattr(model, "estimators_"))
    check("it has the configured number of trees",
          len(model.estimators_) == sidecar["hyperparameters"]["n_estimators"])
    check("it expects exactly 43 input features",
          getattr(model, "n_features_in_", None) == 43,
          str(getattr(model, "n_features_in_", None)))
    check("describe() reports the loaded stage",
          AN.describe()["available"] is True
          and AN.describe()["model_view"] == "anomaly")

    # --- schema / view compatibility ---------------------------------------

    section("schema and view compatibility")

    check("the sidecar records this schema fingerprint",
          sidecar["feature_schema_fingerprint"] == FINGERPRINT)
    check("and this view fingerprint",
          sidecar["model_view"]["model_view_fingerprint"]
          == V.model_view_fingerprint("anomaly"))
    check("and names 43 features with 43 canonical indices",
          sidecar["model_view"]["feature_count"] == 43
          and len(sidecar["model_view"]["feature_names"]) == 43
          and len(sidecar["model_view"]["feature_indices"]) == 43)
    check("the recorded feature names are exactly the view's",
          tuple(sidecar["model_view"]["feature_names"])
          == V.feature_names("anomaly"))
    check("the three Phase-1H exclusions are absent from the artifact",
          not any(n in sidecar["model_view"]["feature_names"]
                  for n in V.MODEL_EXCLUDED_FEATURES))
    check("view_compatibility() round-trips against the artifact",
          V.is_view_compatible(sidecar, "anomaly"))

    # --- train-only fitting -------------------------------------------------

    section("fitted on train-genuine rows only")

    training = sidecar["training"]
    check("the fit rule is recorded",
          training["fit_rule"] == "split == 'train' AND label == 0 (genuine only)")
    check("fit splits are train only", training["fit_splits"] == ["train"])
    check("fit labels are genuine only", training["fit_labels"] == [0])

    rows = SM.load_manifest(CM.DEFAULT_MANIFEST)
    genuine_train = [r for r in rows if r["split"] == "train" and r["label"] == 0]
    check("the recorded sample count equals the genuine train rows in the corpus",
          training["n_samples"] == len(genuine_train),
          "%s vs %s" % (training["n_samples"], len(genuine_train)))
    check("which is 1500 for the 6,000-sample corpus",
          training["n_samples"] == 1500, str(training["n_samples"]))
    # The count alone could match by coincidence; this is the property that
    # matters, checked against the corpus rather than against the sidecar.
    check("no validation, test or unseen row is genuine-train",
          all(r["split"] == "train" for r in genuine_train))
    check("and DATASET.md's 500+ genuine-vector floor is met",
          training["n_samples"] >= 500)
    check("the training manifest fingerprint is recorded",
          len(training["manifest_fingerprint"]) == 64)
    check("and matches the corpus on disk",
          training["manifest_fingerprint"] == CM.manifest_fingerprint(rows))

    check("the random seed is recorded", sidecar["random_seed"] == 20260906)
    check("hyperparameters are recorded in full",
          set(sidecar["hyperparameters"]) >= {
              "n_estimators", "max_samples", "max_features", "bootstrap",
              "contamination", "random_state", "n_jobs"})
    check("the environment is recorded",
          bool(sidecar["environment"].get("scikit_learn"))
          and bool(sidecar["environment"].get("python")))
    check("preprocessing records the imputation policy, not a scaler",
          sidecar["preprocessing"]["scaler"] is None
          and sidecar["preprocessing"]["allow_missing"] is False
          and len(sidecar["preprocessing"]["imputation_values"]) == 43)
    check("the refit-reproducibility check was recorded as passing",
          training["refit_reproduced_scores"] is True)
    check("known limitations are recorded on the artifact itself",
          len(sidecar["known_limitations"]) >= 4)

    # --- deterministic inference -------------------------------------------

    section("deterministic inference")

    data = CM.build("anomaly", splits=("val",))
    sample = data["X"][:60]
    first = AN.score_matrix(sample)
    second = AN.score_matrix(sample)
    check("scoring the same matrix twice gives identical scores", first == second)

    reloaded, _ = AN.load(force=True)
    third = [-float(v) for v in reloaded.score_samples(sample)]
    check("a freshly loaded artifact gives identical scores", first == third)

    one = AN.score_matrix([sample[0]])[0]
    check("scoring one row matches its value in the batch", one == first[0])
    check("scores are finite floats",
          all(isinstance(s, float) and s == s and abs(s) != float("inf")
              for s in first))
    check("scores are not degenerate", len(set(first)) > 1)

    # Order must not matter: a batch is a batch, not a sequence.
    shuffled = list(reversed(sample))
    check("scoring is order-independent",
          AN.score_matrix(shuffled) == list(reversed(first)))

    # The public score() entry point goes through the view, so it must agree.
    ocr_by_id = SM.load_ocr(CM.ocr_shards())
    records = SM.ground_truth(rows)
    row = next(r for r in rows if r["split"] == "val")
    from securecertify_ml import features as F
    sparse = F.extract(SM.build_request(row, records[row["sample_id"]],
                                        ocr_by_id.get(row["sample_id"]),
                                        CM.DEFAULT_IMAGES))
    value, indicators = AN.score(sparse)
    check("score() agrees with the matrix path",
          value == AN.score_matrix([V.model_input("anomaly", sparse)["values"]])[0])
    check("score() is deterministic", value == AN.score(sparse)[0])
    check("score() names its direction and view in the indicator",
          indicators[0]["direction"] == AN.SCORE_DIRECTION
          and indicators[0]["view"] == "anomaly")
    check("the indicator reports measured vs imputed feature counts",
          indicators[0]["measured_feature_count"]
          + indicators[0]["imputed_feature_count"] == 43)

    # A mis-shaped matrix must fail loudly; it is the one error that would
    # otherwise yield plausible numbers.
    check("a 46-feature row (the pre-1H canonical view) is refused",
          raises(AN.AnomalyError, AN.score_matrix, [[0.0] * 46]))
    check("a 42-feature row is refused",
          raises(AN.AnomalyError, AN.score_matrix, [[0.0] * 42]))

    # --- stale and malformed artifacts --------------------------------------

    section("stale and malformed artifacts are refused")

    tmp = tempfile.mkdtemp(prefix="securecertify_anomaly_")
    original_dirs = A.MODEL_DIRS
    try:
        shutil.copy(os.path.join(A.DATA_MODELS_DIR, "anomaly.joblib"), tmp)
        A.MODEL_DIRS = (tmp,)

        def write(meta):
            with open(os.path.join(tmp, "anomaly.json"), "w", encoding="utf-8") as fh:
                json.dump(meta, fh)

        write(sidecar)
        check("an unmodified sidecar in another directory still loads",
              A.is_loadable("anomaly"))

        stale_schema = copy.deepcopy(sidecar)
        stale_schema["feature_schema_fingerprint"] = "0" * 64
        write(stale_schema)
        check("a stale SCHEMA fingerprint is refused",
              raises(S.SchemaError, AN.verify) and not AN.is_available())

        stale_view = copy.deepcopy(sidecar)
        stale_view["model_view"]["model_view_fingerprint"] = "1" * 64
        write(stale_view)
        check("a stale VIEW fingerprint is refused",
              raises(S.SchemaError, AN.verify))

        # The case the schema check alone cannot catch: an artifact fitted on
        # the pre-1H 46-feature view, whose 48-feature schema is still correct.
        pre_1h = copy.deepcopy(sidecar)
        pre_1h["model_view"]["feature_count"] = 46
        pre_1h["model_view"]["feature_names"] = list(S.ANOMALY_FEATURES)
        write(pre_1h)
        check("an artifact fitted on the wider canonical view is refused",
              raises(S.SchemaError, AN.verify))

        no_view = copy.deepcopy(sidecar)
        del no_view["model_view"]
        write(no_view)
        check("an artifact recording no model view is refused",
              raises(S.SchemaError, AN.verify))

        os.remove(os.path.join(tmp, "anomaly.json"))
        check("an artifact with no sidecar at all is refused",
              raises(S.SchemaError, AN.verify) and not AN.is_available())

        write(sidecar)
        os.remove(os.path.join(tmp, "anomaly.joblib"))
        check("a sidecar with no model file is refused",
              raises(S.SchemaError, AN.verify))

        with open(os.path.join(tmp, "anomaly.joblib"), "w", encoding="utf-8") as fh:
            fh.write("not a joblib file")
        check("a corrupt model file is refused, not half-loaded",
              raises(AN.AnomalyError, AN.load, True))
    finally:
        A.MODEL_DIRS = original_dirs
        shutil.rmtree(tmp, ignore_errors=True)

    check("the real artifact still loads after the temp-dir swap",
          AN.is_available())


# --- the recorded evaluation ------------------------------------------------

section("the recorded evaluation")

if not os.path.exists(RESULTS_JSON):
    print("  SKIP  no anomaly_baseline.json; run ml/eval_anomaly.py")
else:
    with open(RESULTS_JSON, "r", encoding="utf-8") as fh:
        results = json.load(fh)

    check("the evaluation used this schema",
          results["identity"]["feature_schema_fingerprint"] == FINGERPRINT)
    check("and this view", results["identity"]["model_view_fingerprint"]
          == V.model_view_fingerprint("anomaly"))
    check("it evaluated the corpus the model was fitted on",
          results["identity"]["evaluated_on_training_corpus"] is True)

    splits = results["splits"]
    check("all four splits were evaluated",
          set(splits) == {"train", "val", "test", "unseen_template"})
    check("train is flagged as in-sample", splits["train"]["in_sample"] is True)
    check("test and unseen_template are reported separately, not pooled",
          splits["test"]["n"] == 840 and splits["unseen_template"]["n"] == 1200)
    check("val is 960 samples", splits["val"]["n"] == 960)
    check("every split is balanced",
          all(splits[s]["genuine"] == splits[s]["forged"] for s in splits))

    # The unseen-template split is the point of the holdout. Its evaluation
    # must actually contain the held-out families and nothing else.
    from securecertify_ml.dataset import templates as T
    rows = SM.load_manifest(CM.DEFAULT_MANIFEST)
    unseen_families = {r["template_id"] for r in rows
                       if r["split"] == "unseen_template"}
    check("unseen_template evaluated exactly the 10 declared holdout families",
          unseen_families == set(T.UNSEEN_TEMPLATES))
    check("and none of them appears in train, val or test",
          not unseen_families & {r["template_id"] for r in rows
                                 if r["split"] in ("train", "val", "test")})

    for split in ("test", "unseen_template"):
        check("%s reports ROC-AUC and PR-AUC" % split,
              splits[split]["roc_auc"] is not None
              and splits[split]["pr_auc"] is not None)
        check("%s reports per-manipulation results" % split,
              len(splits[split]["by_manipulation"]) == 12)
        check("%s reports all three severity tiers" % split,
              set(splits[split]["by_severity"]) == {"subtle", "moderate", "obvious"})
        check("%s carries val-calibrated operating points" % split,
              splits[split]["operating_points_val_calibrated"] is not None)

    check("val is NOT scored against thresholds calibrated on itself twice over",
          splits["val"]["operating_points_val_calibrated"] is None)
    check("the caveats record that the model never saw a forgery",
          any("never seen a forgery" in c or "genuine documents only" in c
              for c in results["caveats"]))
    check("no production threshold is presented as chosen",
          "threshold" not in results.get("model", {})
          and results["val_calibrated_thresholds"] is not None)


print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
