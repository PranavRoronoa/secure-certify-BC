#!/usr/bin/env python
"""Evidence-fusion stage tests.

    ml/.venv/Scripts/python.exe ml/tests/test_fusion.py

Exit 0 only when every assertion passes. Same convention as the other suites.

WHAT THESE TESTS ARE FOR
------------------------
A fusion is a function OF three other models, which gives it two failure modes
no single-model stage has, and both are silent.

The first is a BASE MODEL THAT MOVED. Retrain XGBoost and the Platt curve
fitted against its old score distribution is wrong; the fusion artifact still
loads, still returns numbers in [0, 1], and every number is meaningless. So the
suite mutates a base artifact and requires the fusion to become unloadable.

The second is CALIBRATION THAT SAW TOO MUCH. The claim "calibrated on
validation only" is not checked by reading the trainer - it is checked by
refitting the curves from the validation rows alone and requiring the
coefficients to come back bit-identical. If test scores had leaked into the
fit, they could not.

Deliberately NOT asserted: that fusion beats its base models. It does not, on
test, and a suite that pinned a favourable number would be testing the corpus.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import base_scores as BS                                       # noqa: E402
import train_fusion as TF                                      # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml import fusion as FU                      # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402

ML_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ML_DIR, "data", "results", "fusion_baseline.json")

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


# --- the input contract -----------------------------------------------------

section("the fusion consumes three model scores and nothing else")

check("exactly three inputs are declared", len(FU.FUSION_INPUTS) == 3)
check("the inputs are the three base scores",
      set(FU.FUSION_INPUTS) == {"xgboost", "efficientnet_b0",
                                "isolation_forest"})
check("every input maps to a frozen stage",
      set(FU.INPUT_STAGES) == set(FU.FUSION_INPUTS)
      and set(FU.INPUT_STAGES.values()) == {"classifier", "visual", "anomaly"})
check("no declared input is on the excluded-inputs list",
      not S.EXCLUDED_INPUTS.intersection(set(FU.FUSION_INPUTS)))
check("the declared inputs pass their own guard",
      FU.assert_no_excluded_inputs(FU.FUSION_INPUTS) is None)

# Every authoritative-state field must be refused by name, one at a time, so a
# single missed entry cannot hide behind the others.
refused = [name for name in sorted(S.EXCLUDED_INPUTS)
           if raises(FU.FusionError, FU.assert_no_excluded_inputs,
                     list(FU.FUSION_INPUTS) + [name])]
check("all %d excluded inputs are refused individually" % len(S.EXCLUDED_INPUTS),
      len(refused) == len(S.EXCLUDED_INPUTS),
      "refused only %d" % len(refused))
for field in ("sha256_hash", "certificate_status", "qr_token",
              "blockchain_tx_hash", "provider_id", "revoked_at", "student_uid"):
    check("%s is refused as a fusion input" % field,
          raises(FU.FusionError, FU.assert_no_excluded_inputs,
                 list(FU.FUSION_INPUTS) + [field]))

check("an unknown extra input is refused even if not on the excluded list",
      raises(FU.FusionError, FU.assert_no_excluded_inputs,
             list(FU.FUSION_INPUTS) + ["file_size_bytes"]))
check("a missing base score is refused, not defaulted",
      raises(FU.FusionError, FU.predict_one, {"xgboost": 0.5,
                                              "efficientnet_b0": 0.5}))
check("a wrong-width score row is refused",
      raises(FU.FusionError, FU.predict_matrix, [[0.5, 0.5]]))


# --- frozen base artifacts --------------------------------------------------

section("the base artifacts are frozen and verifiable")

identity = BS.base_identity()
check("all three base artifacts are on disk",
      all(identity[n]["artifact_sha256"] for n in FU.FUSION_INPUTS))
check("each artifact's file digest matches what it recorded when trained",
      all(identity[n]["artifact_sha256"] == identity[n]["recorded_artifact_sha256"]
          for n in FU.FUSION_INPUTS))
check("all three were fitted on the same corpus",
      len({identity[n]["manifest_fingerprint"] for n in FU.FUSION_INPUTS}) == 1)
check("each records a model view fingerprint",
      all(identity[n]["model_view_fingerprint"] for n in FU.FUSION_INPUTS))
check("the three views are distinct",
      len({identity[n]["model_view_fingerprint"]
           for n in FU.FUSION_INPUTS}) == 3)
check("assert_bases_frozen passes on the real artifacts",
      BS.assert_bases_frozen() is not None)

sidecar = FU.sidecar()
check("the fusion artifact loads", FU.is_available())
check("it records that no base model was retrained",
      sidecar.get("base_models_retrained") is False)
check("it records all three base SHA-256 values",
      all(sidecar["base_models"][n]["artifact_sha256"]
          == identity[n]["artifact_sha256"] for n in FU.FUSION_INPUTS))
check("it records all three base view fingerprints",
      all(sidecar["base_models"][n]["model_view_fingerprint"]
          == identity[n]["model_view_fingerprint"] for n in FU.FUSION_INPUTS))
check("it records the canonical schema fingerprint",
      sidecar["feature_schema_fingerprint"] == S.schema_fingerprint())
check("it records the manifest fingerprint",
      bool(sidecar["training"]["manifest_fingerprint"]))
check("it records its own artifact SHA-256",
      sidecar["artifact_sha256"] == FU.file_sha256(FU.MODEL_PATH))
check("it records a fusion fingerprint over the parameters",
      sidecar["fusion_fingerprint"]
      == FU.model_fingerprint(FU.read_model()))
check("it records a seed / configuration metadata",
      sidecar.get("random_seed") is not None
      and sidecar.get("calibration_settings"))


# --- calibration provenance -------------------------------------------------

section("calibration used validation only")

check("the artifact names validation as the calibration split",
      sidecar["calibration_split"] == "val")
check("nothing is fitted on certificates",
      sidecar["training"]["fit_splits"] == [])
check("the calibration row count is the validation split",
      sidecar["training"]["calibration_rows"] == 960)
check("the calibration classes are the validation split's 480/480",
      sidecar["training"]["calibration_class_counts"]
      == {"genuine": 480, "forged": 480})
check("calibration used validation's 8 template families",
      sidecar["training"]["calibration_template_families"] == 8)
check("no weight search was run", sidecar.get("weight_search") is None)
check("the weights are equal and sum to one",
      len({round(v, 12) for v in sidecar["weights"].values()}) == 1
      and abs(sum(sidecar["weights"].values()) - 1.0) < 1e-12)
check("the trainer defines no evaluation splits",
      not hasattr(TF, "EVAL_SPLITS"))
check("the trainer calibrates on val", TF.CALIBRATION_SPLIT == "val")

scored = BS.ensure(verbose=False)
check("the evaluation scored the base outputs the fusion was calibrated on",
      scored["cache_fingerprint"]
      == sidecar["training"]["base_score_cache_fingerprint"])

# The strong form: refit the curves from validation rows ALONE and require the
# coefficients back bit-identical. Test scores could not have contributed to a
# fit that this reproduces exactly.
val_rows = BS.split_rows(scored, "val")
X_val, y_val = BS.matrix(val_rows)
reproduced, deterministic = True, True
for i, name in enumerate(FU.FUSION_INPUTS):
    column = [row[i] for row in X_val]
    again = TF.fit_platt(column, y_val)
    stored = sidecar["calibration_parameters"][name]
    if (again["a"], again["b"]) != (stored["a"], stored["b"]):
        reproduced = False
    third = TF.fit_platt(column, y_val)
    if (third["a"], third["b"]) != (again["a"], again["b"]):
        deterministic = False

check("every calibration curve is reproduced exactly from validation alone",
      reproduced)
check("refitting the same column twice gives identical coefficients",
      deterministic)
check("the artifact records calibration as deterministic",
      sidecar.get("calibration_deterministic") is True)

# Calibrating on test would give different coefficients - so the fact that the
# stored ones match VALIDATION and not TEST is itself evidence.
test_rows = BS.split_rows(scored, "test")
X_test, y_test = BS.matrix(test_rows)
differs = []
for i, name in enumerate(FU.FUSION_INPUTS):
    on_test = TF.fit_platt([row[i] for row in X_test], y_test)
    stored = sidecar["calibration_parameters"][name]
    differs.append((on_test["a"], on_test["b"]) != (stored["a"], stored["b"]))
check("the stored coefficients are NOT the ones test would have produced",
      all(differs))


# --- deterministic inference ------------------------------------------------

section("fusion inference is deterministic")

model, _meta = FU.load(force=True)
sample = {"xgboost": 0.7, "efficientnet_b0": 0.6, "isolation_forest": 0.5}
first = FU.predict_one(sample, model=model)
second = FU.predict_one(dict(sample), model=model)
check("the same input gives a bitwise identical fused score",
      first["fused_probability"] == second["fused_probability"])
check("a fused score is a probability in [0, 1]",
      0.0 <= first["fused_probability"] <= 1.0)
check("the breakdown reports all three calibrated parts",
      set(first["calibrated"]) == set(FU.FUSION_INPUTS))
check("the fused score is the equal-weight mean of the calibrated parts",
      abs(first["fused_probability"]
          - sum(first["calibrated"].values()) / 3.0) < 1e-12)
check("the fused score rises when a base score rises",
      FU.predict_one(dict(sample, xgboost=0.95), model=model)
      ["fused_probability"] > first["fused_probability"])
check("scoring a matrix twice is bitwise identical",
      FU.predict_matrix(X_val[:64], model=model)
      == FU.predict_matrix(X_val[:64], model=model))
check("matrix and single-row scoring agree",
      FU.predict_matrix([X_val[0]], model=model)[0]
      == FU.predict_one(dict(zip(FU.FUSION_INPUTS, X_val[0])), model=model)
      ["fused_probability"])
check("calibrate() is monotone in its input",
      FU.calibrate(0.9, {"a": 2.0, "b": -1.0})
      > FU.calibrate(0.1, {"a": 2.0, "b": -1.0}))
check("sigmoid does not overflow on extreme scores",
      FU.sigmoid(-10000.0) == 0.0 and FU.sigmoid(10000.0) == 1.0)


# --- stale and malformed artifacts ------------------------------------------

section("a changed base model makes the fusion unloadable")

tmp = tempfile.mkdtemp(prefix="securecertify_fusion_")
original_dirs = A.MODEL_DIRS
original_model, original_sidecar = FU.MODEL_PATH, FU.SIDECAR_PATH
try:
    for name in os.listdir(A.DATA_MODELS_DIR):
        shutil.copy(os.path.join(A.DATA_MODELS_DIR, name), tmp)
    A.MODEL_DIRS = (tmp,)
    FU.MODEL_PATH = os.path.join(tmp, "fusion.model.json")
    FU.SIDECAR_PATH = os.path.join(tmp, "fusion.json")

    def write_sidecar(meta):
        with open(FU.SIDECAR_PATH, "w", encoding="utf-8") as fh:
            json.dump(meta, fh)

    def write_model(m):
        with open(FU.MODEL_PATH, "w", encoding="utf-8") as fh:
            json.dump(m, fh)

    check("the copied artifact still loads from another directory",
          FU.is_available())

    # The failure this stage exists to catch: a base model replaced under it.
    with open(os.path.join(tmp, "classifier.ubj"), "ab") as fh:
        fh.write(b"\x00")
    check("a MODIFIED base artifact is refused",
          raises(FU.FusionError, FU.verify) and not FU.is_available())

    shutil.copy(os.path.join(A.DATA_MODELS_DIR, "classifier.ubj"), tmp)
    check("restoring the base artifact makes the fusion loadable again",
          FU.is_available())

    os.remove(os.path.join(tmp, "visual.pt"))
    check("a MISSING base artifact is refused",
          raises(FU.FusionError, FU.verify))
    shutil.copy(os.path.join(A.DATA_MODELS_DIR, "visual.pt"), tmp)

    good = FU.sidecar()

    stale_base = copy.deepcopy(good)
    stale_base["base_models"]["xgboost"]["artifact_sha256"] = "0" * 64
    write_sidecar(stale_base)
    check("a fusion recording a different base SHA-256 is refused",
          raises(FU.FusionError, FU.verify))

    stale_view = copy.deepcopy(good)
    stale_view["base_models"]["isolation_forest"][
        "model_view_fingerprint"] = "1" * 64
    write_sidecar(stale_view)
    check("a fusion recording a different base model view is refused",
          raises(FU.FusionError, FU.verify))

    missing_base = copy.deepcopy(good)
    del missing_base["base_models"]["efficientnet_b0"]
    write_sidecar(missing_base)
    check("a fusion recording only two base models is refused",
          raises(FU.FusionError, FU.verify))

    stale_schema = copy.deepcopy(good)
    stale_schema["feature_schema_fingerprint"] = "2" * 64
    write_sidecar(stale_schema)
    check("a stale SCHEMA fingerprint is refused",
          raises(S.SchemaError, FU.verify))

    write_sidecar(good)
    tampered = FU.read_model()
    tampered["weights"]["xgboost"] = 0.9
    write_model(tampered)
    check("an edited weight is refused by the parameter fingerprint",
          raises(FU.FusionError, FU.verify))

    tampered = FU.read_model()
    tampered["weights"]["xgboost"] = 1.0 / 3.0
    tampered["calibration"]["xgboost"]["a"] = 99.0
    write_model(tampered)
    check("an edited calibration coefficient is refused",
          raises(FU.FusionError, FU.verify))

    tampered["calibration"]["xgboost"]["a"] = \
        good["calibration_parameters"]["xgboost"]["a"]
    tampered["threshold"] = 0.999
    write_model(tampered)
    check("an edited threshold is refused",
          raises(FU.FusionError, FU.verify))

    os.remove(FU.MODEL_PATH)
    check("a sidecar with no model file is refused",
          raises(FU.FusionError, FU.verify))

    with open(FU.MODEL_PATH, "w", encoding="utf-8") as fh:
        fh.write("not json")
    check("a corrupt model file is refused, not half-loaded",
          raises(FU.FusionError, FU.verify))
finally:
    A.MODEL_DIRS = original_dirs
    FU.MODEL_PATH, FU.SIDECAR_PATH = original_model, original_sidecar
    FU._CACHE.clear()
    shutil.rmtree(tmp, ignore_errors=True)

check("the real fusion artifact still loads after the temp-dir swap",
      FU.is_available())


# --- serving ----------------------------------------------------------------

section("serving is not silently enabled")

check("the production entry point still refuses to run",
      raises(NotImplementedError, FU.analyze, {}))
check("describe() states that serving is not implemented",
      FU.describe().get("serving_implemented") is False)
check("describe() reports the score direction",
      FU.describe()["score_direction"] == "higher_is_more_likely_manipulated")


# --- the evaluation report --------------------------------------------------

section("the evaluation report")

if not os.path.exists(RESULTS):
    check("fusion_baseline.json exists", False, "(run ml/eval_fusion.py)")
else:
    with open(RESULTS, "r", encoding="utf-8") as fh:
        results = json.load(fh)
    splits = results["splits"]

    check("all four splits are reported", set(splits) == {
        "train", "val", "test", "unseen_template"})
    check("test and unseen_template are not pooled",
          splits["test"]["fusion"]["n"] == 840
          and splits["unseen_template"]["fusion"]["n"] == 1200)
    check("all four models are reported on every split",
          all(set(splits[s]) == set(FU.FUSION_INPUTS) | {"fusion"}
              for s in splits))
    check("the report records that no base model was retrained",
          results["identity"]["base_models_retrained"] is False)
    check("the report carries all three base SHA-256 values",
          all(results["identity"]["base_models"][n]["artifact_sha256"]
              for n in FU.FUSION_INPUTS))

    for split in ("test", "unseen_template"):
        for name in FU.FUSION_INPUTS + ("fusion",):
            block = splits[split][name]
            check("%s/%s reports ROC-AUC and PR-AUC" % (split, name),
                  block["roc_auc"] is not None and block["pr_auc"] is not None)
        check("%s reports every manipulation class" % split,
              len(splits[split]["fusion"]["by_manipulation"]) == 12)
        check("%s reports all three severity tiers" % split,
              set(splits[split]["fusion"]["by_severity"])
              == {"subtle", "moderate", "obvious"})
        check("%s reports genuine vs benign_recompression" % split,
              splits[split]["fusion"]["genuine_vs_benign_recompression"]
              ["difference"] is not None)

    check("val is not scored against thresholds calibrated on itself",
          splits["val"]["fusion"]["operating_points_val_calibrated"] is None)
    check("threshold transfer is measured on both held-out splits",
          set(results["threshold_transfer"]) == {"test", "unseen_template"})
    check("every transfer row carries the REALIZED false-positive rate",
          all(row["realized_fpr"] is not None
              for split in results["threshold_transfer"].values()
              for model in split.values() for row in model.values()))
    check("the complementary-weakness table covers all seven named classes",
          all(len(results["complementary_weaknesses"][s]) == 7
              for s in ("test", "unseen_template")))
    check("the base numbers reproduce the earlier phase reports",
          all(abs(row["roc_auc_delta"]) < 1e-9
              for block in results["prior_report_consistency"].values()
              if block.get("available")
              for row in block["splits"].values()
              if row["roc_auc_delta"] is not None))

    # The honesty requirement: the threshold may not be called production-safe
    # unless transfer was measured AND passed.
    transferred = results["operating_threshold_transferred"]
    op = results["fusion"]["operating_point"]
    check("the operating threshold's transfer verdict is recorded",
          transferred is not None)
    check("production_safe is not claimed when transfer failed",
          transferred or FU.sidecar()["operating_point"]["production_safe"]
          is not True)
    check("the artifact carries the measured transfer verdict",
          FU.sidecar()["operating_point"].get("measured_transfer") is not None)


print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
