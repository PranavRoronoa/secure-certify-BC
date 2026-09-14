#!/usr/bin/env python
"""Phase 2H weighted-fusion tests.

    ml/.venv/Scripts/python.exe ml/tests/test_fusion_v2.py

Exit 0 only when every assertion passes. Same convention as the other suites.

WHAT THESE TESTS ARE FOR
------------------------
The weighted fusion did not beat frozen XGBoost, so this suite is not about its
quality. It is about the properties that must hold whatever the result:

  * SCORE ALIGNMENT. Three models scored three different ways must be lined up
    on the same sample ids, in one order. Misalignment would silently compare
    one document's XGBoost score with another's CNN score, and every number in
    the report would be noise that looked like a finding.
  * FROZEN BASES. All three artifacts must still hash to what the fusion
    recorded. A fusion is a function OF three models; if one moves, the
    calibration fitted against its old score distribution is wrong and the
    artifact must refuse to load.
  * VALIDATION-ONLY CALIBRATION, proved by refitting the curves from the
    validation rows alone and requiring the coefficients back bit-identical.
  * DETERMINISM, MISSING SCORES, FORBIDDEN INPUTS.

Deliberately NOT asserted: any particular fusion metric. Pinning the numbers of
a rejected experiment would be pinning a property of the corpus.
"""

from __future__ import annotations

import copy
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import base_scores as BS                                       # noqa: E402
import train_fusion_v2 as TF2                                  # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml import fusion as FU                      # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402

ML_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ML_DIR, "data", "results", "fusion_v2_comparison.json")

# The digests every Phase 2A/2B/2C report was written against.
FROZEN = {
    "xgboost": "3b77d7fdd9bbce76cc69bfe36bf85448ec7753af477c42a5107c2e7f96903096",
    "efficientnet_b0": "806d6e6f9bf656c9cf0964f1a745ee65993446a188fc1659491597c6f73db397",
    "isolation_forest": "f4f6ef8838bc824721a7f9d8a9f64525247a44d4a8e0d8b9d9307ac12b48f60a",
}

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


# --- frozen base artifacts --------------------------------------------------

section("all three base artifacts are frozen")

identity = BS.base_identity()
for name, digest in sorted(FROZEN.items()):
    check("%s still hashes to its Phase 2A/2B/2C value" % name,
          identity[name]["artifact_sha256"] == digest,
          identity[name]["artifact_sha256"])
check("each artifact's file digest matches what it recorded when trained",
      all(identity[n]["artifact_sha256"] == identity[n]["recorded_artifact_sha256"]
          for n in FU.FUSION_INPUTS))
check("all three were fitted on the same corpus",
      len({identity[n]["manifest_fingerprint"] for n in FU.FUSION_INPUTS}) == 1)
check("assert_bases_frozen passes", BS.assert_bases_frozen() is not None)
check("the Isolation Forest is still the genuine-only model",
      "label == 0" in identity["isolation_forest"]["fit_rule"])


# --- score alignment --------------------------------------------------------

section("the three score streams are aligned")

scored = BS.ensure(verbose=False)
rows = scored["rows"]
check("every row carries all three scores",
      all(all(k in r for k in FU.FUSION_INPUTS) for r in rows))
check("the cache covers the whole corpus", scored["n_samples"] == 6000)
check("sample ids are unique", len({r["sample_id"] for r in rows}) == len(rows))

manifest_rows = {r["sample_id"]: r for r in
                 __import__("smoke_test").load_manifest(
                     __import__("corpus_matrix").DEFAULT_MANIFEST)}
check("every scored id exists in the manifest",
      all(r["sample_id"] in manifest_rows for r in rows))
check("labels agree with the manifest on every row",
      all(manifest_rows[r["sample_id"]]["label"] == r["label"] for r in rows))
check("splits agree with the manifest on every row",
      all(manifest_rows[r["sample_id"]]["split"] == r["split"] for r in rows))
check("manipulation types agree with the manifest",
      all(manifest_rows[r["sample_id"]]["manipulation_type"]
          == r["manipulation_type"] for r in rows))

X, y = BS.matrix(rows)
check("the matrix preserves row order and width",
      len(X) == len(rows) and all(len(v) == 3 for v in X))
check("column order is the declared FUSION_INPUTS order",
      all(X[i][0] == rows[i]["xgboost"]
          and X[i][1] == rows[i]["efficientnet_b0"]
          and X[i][2] == rows[i]["isolation_forest"]
          for i in range(0, len(rows), 500)))
check("labels come back in the same order",
      [int(r["label"]) for r in rows] == y)


# --- validation-only calibration --------------------------------------------

section("calibration used validation only")

with open(TF2.SIDECAR_PATH, "r", encoding="utf-8") as fh:
    sidecar = json.load(fh)
with open(TF2.MODEL_PATH, "r", encoding="utf-8") as fh:
    model = json.load(fh)

check("the artifact names validation as the calibration split",
      sidecar["calibration_split"] == "val")
check("nothing was fitted on certificates",
      sidecar["training"]["fit_splits"] == [])
check("the calibration row count is the validation split",
      sidecar["training"]["calibration_rows"] == 960)
check("the calibration classes are 480/480",
      sidecar["training"]["calibration_class_counts"]
      == {"genuine": 480, "forged": 480})
check("calibration used validation's 8 template families",
      sidecar["training"]["calibration_template_families"] == 8)
check("the artifact records calibration as deterministic",
      sidecar.get("calibration_deterministic") is True)

val_rows = BS.split_rows(scored, "val")
X_val, y_val = BS.matrix(val_rows)
reproduced, deterministic, differs_from_test = True, True, []
test_rows = BS.split_rows(scored, "test")
X_test, y_test = BS.matrix(test_rows)
for i, name in enumerate(FU.FUSION_INPUTS):
    column = [row[i] for row in X_val]
    again = TF2.fit_platt(column, y_val)
    stored = sidecar["calibration_parameters"][name]
    if (again["a"], again["b"]) != (stored["a"], stored["b"]):
        reproduced = False
    if TF2.fit_platt(column, y_val) != again:
        deterministic = False
    on_test = TF2.fit_platt([row[i] for row in X_test], y_test)
    differs_from_test.append((on_test["a"], on_test["b"])
                             != (stored["a"], stored["b"]))

check("every curve is reproduced exactly from the validation rows alone",
      reproduced)
check("refitting one column twice gives identical coefficients", deterministic)
check("the stored coefficients are NOT the ones test would have produced",
      all(differs_from_test))
check("the weight search recorded that it never read test or unseen",
      "unseen" in sidecar["weight_search"]["note"])
check("the weight set was small and predetermined",
      len(sidecar["weight_search"]["candidates"]) == 6
      and sidecar["weight_search"]["selection_split"] == "val")
check("the operating threshold was chosen on validation",
      sidecar["operating_point"]["chosen_on"] == "val")


# --- deterministic fusion ---------------------------------------------------

section("fusion inference is deterministic")

weights = model["weights"]
calibration = model["calibration"]
sample = {"xgboost": 0.7, "efficientnet_b0": 0.6, "isolation_forest": 0.5}
cal = {n: FU.calibrate(sample[n], calibration[n]) for n in FU.FUSION_INPUTS}

check("the same input fuses to a bitwise identical score",
      FU.fuse(cal, weights) == FU.fuse(dict(cal), weights))
check("the fused score is a probability in [0, 1]",
      0.0 <= FU.fuse(cal, weights) <= 1.0)
check("calibrate() is deterministic",
      FU.calibrate(0.42, calibration["xgboost"])
      == FU.calibrate(0.42, calibration["xgboost"]))
check("calibrate() is monotone",
      FU.calibrate(0.9, calibration["xgboost"])
      > FU.calibrate(0.1, calibration["xgboost"]))
check("raising a base score raises the fused score",
      FU.fuse({**cal, "xgboost": min(1.0, cal["xgboost"] + 0.2)}, weights)
      > FU.fuse(cal, weights))
check("the fused score is the weighted mean of the calibrated parts",
      abs(FU.fuse(cal, weights)
          - sum(weights[n] * cal[n] for n in FU.FUSION_INPUTS)
          / sum(weights.values())) < 1e-12)
check("a zero-weight arm ignores that model entirely",
      FU.fuse(cal, {"xgboost": 1.0, "efficientnet_b0": 0.0,
                    "isolation_forest": 0.0}) == cal["xgboost"])
check("the parameter fingerprint matches what the sidecar recorded",
      FU.model_fingerprint(model) == sidecar["fusion_fingerprint"])
check("the artifact digest matches the file on disk",
      sidecar["artifact_sha256"] == FU.file_sha256(TF2.MODEL_PATH))
check("sigmoid does not overflow on extreme scores",
      FU.sigmoid(-10000.0) == 0.0 and FU.sigmoid(10000.0) == 1.0)


# --- missing scores and forbidden inputs ------------------------------------

section("missing scores and forbidden inputs are refused")

check("a missing base score is refused, not defaulted",
      raises(FU.FusionError, FU.predict_one,
             {"xgboost": 0.5, "efficientnet_b0": 0.5}))
check("a wrong-width score row is refused",
      raises(FU.FusionError, FU.predict_matrix, [[0.5, 0.5]]))
check("fuse() refuses a weight vector summing to zero",
      raises(FU.FusionError, FU.fuse, cal,
             {n: 0.0 for n in FU.FUSION_INPUTS}))
check("the declared inputs pass their own guard",
      FU.assert_no_excluded_inputs(FU.FUSION_INPUTS) is None)

refused = [f for f in sorted(S.EXCLUDED_INPUTS)
           if raises(FU.FusionError, FU.assert_no_excluded_inputs,
                     list(FU.FUSION_INPUTS) + [f])]
check("all %d excluded inputs are refused individually" % len(S.EXCLUDED_INPUTS),
      len(refused) == len(S.EXCLUDED_INPUTS), "refused %d" % len(refused))
for field in ("sha256_hash", "certificate_status", "qr_token",
              "blockchain_tx_hash", "provider_id", "revoked_at"):
    check("%s is refused as a fusion input" % field,
          raises(FU.FusionError, FU.assert_no_excluded_inputs,
                 list(FU.FUSION_INPUTS) + [field]))
check("an unknown extra input is refused too",
      raises(FU.FusionError, FU.assert_no_excluded_inputs,
             list(FU.FUSION_INPUTS) + ["file_size_bytes"]))
check("no excluded input is among the declared inputs",
      not S.EXCLUDED_INPUTS.intersection(FU.FUSION_INPUTS))
check("the artifact records the excluded-input list it checked against",
      set(sidecar["excluded_inputs_checked"]) == set(S.EXCLUDED_INPUTS))


# --- stale artifact rejection -----------------------------------------------

section("a changed base model invalidates the fusion")

check("the cache fingerprint pins all three base digests",
      BS.cache_fingerprint(scored["manifest_fingerprint"], identity)
      == scored["cache_fingerprint"])

moved = copy.deepcopy(identity)
moved["xgboost"]["artifact_sha256"] = "0" * 64
check("changing one base digest changes the cache fingerprint",
      BS.cache_fingerprint(scored["manifest_fingerprint"], moved)
      != scored["cache_fingerprint"])

for name in FU.FUSION_INPUTS:
    shifted = copy.deepcopy(identity)
    shifted[name]["model_view_fingerprint"] = "1" * 64
    check("changing %s's view fingerprint changes the cache key" % name,
          BS.cache_fingerprint(scored["manifest_fingerprint"], shifted)
          != scored["cache_fingerprint"])

tampered = copy.deepcopy(model)
tampered["weights"]["xgboost"] = 0.99
check("an edited weight breaks the parameter fingerprint",
      FU.model_fingerprint(tampered) != sidecar["fusion_fingerprint"])
tampered = copy.deepcopy(model)
tampered["calibration"]["xgboost"]["a"] = 99.0
check("an edited calibration coefficient breaks it",
      FU.model_fingerprint(tampered) != sidecar["fusion_fingerprint"])
tampered = copy.deepcopy(model)
tampered["threshold"] = 0.999
check("an edited threshold breaks it",
      FU.model_fingerprint(tampered) != sidecar["fusion_fingerprint"])

broken = copy.deepcopy(identity)
broken["efficientnet_b0"]["recorded_artifact_sha256"] = "2" * 64
check("assert_bases_frozen refuses an artifact that no longer matches itself",
      raises(SystemExit, BS.assert_bases_frozen, broken))

check("the Phase 2D fusion artifact was not overwritten",
      os.path.isfile(os.path.join(A.DATA_MODELS_DIR, "fusion.model.json"))
      and os.path.isfile(TF2.MODEL_PATH)
      and TF2.MODEL_PATH != os.path.join(A.DATA_MODELS_DIR,
                                         "fusion.model.json"))


# --- the comparison report --------------------------------------------------

section("the comparison report")

if not os.path.exists(RESULTS):
    check("fusion_v2_comparison.json exists", False, "(run eval_fusion_v2.py)")
else:
    with open(RESULTS, "r", encoding="utf-8") as fh:
        report = json.load(fh)

    check("all six arms are reported", len(report["arms"]) == 6)
    check("the four required ablations are present",
          all(a in report["arms"] for a in
              ("xgb_only", "xgb_cnn", "xgb_iforest", "equal")))
    check("each arm is reported on all three splits",
          all(set(a["splits"]) == {"val", "test", "unseen_template"}
              for a in report["arms"].values()))
    check("test and unseen_template are not pooled",
          report["arms"]["equal"]["splits"]["test"]["n"] == 840
          and report["arms"]["equal"]["splits"]["unseen_template"]["n"] == 1200)
    check("score alignment was verified against the raw frozen model",
          all(v["matches"] for v in report["score_alignment_check"].values()))
    check("the report pins all three frozen base digests",
          all(report["base_models"][n]["artifact_sha256"] == FROZEN[n]
              for n in FROZEN))
    check("no base model was retrained",
          report["base_models_retrained"] is False)
    check("per-manipulation is reported for every arm and split",
          all(len(a["splits"][s]["by_manipulation"]) == 12
              for a in report["arms"].values()
              for s in ("test", "unseen_template")))
    check("per-severity covers all three tiers",
          all(set(a["splits"][s]["by_severity"])
              == {"subtle", "moderate", "obvious"}
              for a in report["arms"].values()
              for s in ("test", "unseen_template")))
    check("none and benign false-positive rates are reported",
          all(a["splits"][s]["genuine_vs_benign_recompression"]["difference"]
              is not None for a in report["arms"].values()
              for s in ("test", "unseen_template")))
    check("val is not scored against thresholds calibrated on itself",
          all(a["splits"]["val"]["operating_points_val_calibrated"] is None
              for a in report["arms"].values()))
    check("every arm carries its own validation-calibrated thresholds",
          len({json.dumps(a["val_calibrated_thresholds"], sort_keys=True)
               for a in report["arms"].values()}) > 1)
    check("deltas against the frozen baseline are reported for every arm",
          set(report["deltas_vs_frozen_xgboost"]) == set(report["arms"]))
    check("xgb_only has a zero delta against itself",
          all(abs(report["deltas_vs_frozen_xgboost"]["xgb_only"][s]
                  ["pr_auc_delta"]) < 1e-12 for s in ("test", "unseen_template")))
    check("the per-model contribution on unseen_template is reported",
          set(report["model_contribution_on_unseen_template"])
          == {"efficientnet_b0", "isolation_forest", "both_equal_weight"})

    verdict = report["verdict"]
    check("the verdict names the arm that shipped",
          verdict["selected_arm"] == sidecar["weight_search"]["selected_arm"])
    check("the verdict is decided on unseen_template",
          "unseen_template_pr_auc_gain_vs_frozen_xgb" in verdict)
    check("the verdict is consistent with the measured gain",
          verdict["fusion_beats_frozen_xgboost_on_unseen"]
          == (verdict["unseen_template_pr_auc_gain_vs_frozen_xgb"]
              >= verdict["material_gain_threshold"]))
    check("the report records the best arm on unseen_template",
          verdict["best_arm_on_unseen_template"] in report["arms"])


print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
