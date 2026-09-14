#!/usr/bin/env python
"""Phase 2G XGBoost v2 experiment tests.

    ml/.venv/Scripts/python.exe ml/tests/test_classifier_v2.py

Exit 0 only when every assertion passes. Same convention as the other suites.

WHAT THESE TESTS ARE FOR
------------------------
v2 lost. It is worse on `unseen_template` than the Phase 2B artifact and is not
being adopted, so this suite is not about its quality - it is about the two
things that must hold whatever the result:

  1. THE PHASE 2B ARTIFACT IS UNTOUCHED. Its SHA-256 must still be the value
     every Phase 2B, 2C and 2D report was written against. An experiment that
     quietly moved the baseline would invalidate all three.
  2. THE COMPARISON WAS FAIR. Both models were scored on identical rows of one
     matrix, which is only legitimate because 2B never split on an
     image-forensic column. That is re-checked here rather than assumed.

Deliberately NOT asserted: any particular v2 metric. Pinning the numbers of a
rejected experiment would be pinning a property of the corpus.
"""

from __future__ import annotations

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import fusion_matrix_cache as FMC                              # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml import classifier as C                   # noqa: E402
from securecertify_ml.features import imaging as I             # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS = A.DATA_MODELS_DIR
RESULTS = os.path.join(ML_DIR, "data", "results", "classifier_v2_comparison.json")

# The value every Phase 2B, 2C and 2D report was written against.
PHASE_2B_SHA256 = (
    "3b77d7fdd9bbce76cc69bfe36bf85448ec7753af477c42a5107c2e7f96903096")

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


# --- the frozen baseline ----------------------------------------------------

section("the Phase 2B artifact is untouched")

check("classifier.ubj is still on disk", A.exists("classifier"))
check("its SHA-256 is the value every prior report was written against",
      A.digest("classifier") == PHASE_2B_SHA256,
      "%s" % A.digest("classifier"))
check("it still loads through the production loader", C.is_available())

meta_2b = A.sidecar("classifier")
check("its recorded digest still matches the file",
      meta_2b.get("artifact_sha256") == A.digest("classifier"))
check("it is still version 1.0.0", meta_2b.get("model_version") == "1.0.0")
check("it still records the fusion view",
      meta_2b["model_view"]["view"] == "fusion")
check("v2 was written beside it, not over it",
      os.path.isfile(os.path.join(MODELS, "classifier_v2.ubj"))
      and os.path.isfile(os.path.join(MODELS, "classifier.ubj")))
check("the two artifacts are different files",
      A.digest("classifier")
      != FMC._file_sha256(os.path.join(MODELS, "classifier_v2.ubj")))


# --- the view layer was not perturbed ---------------------------------------

section("the model-view registry is unchanged")

check("there are still exactly three model views",
      V.MODEL_VIEW_NAMES == ("anomaly", "fusion", "visual"),
      str(V.MODEL_VIEW_NAMES))
check("the fusion view is still 45 features",
      len(V.feature_names("fusion")) == 45)
check("the fusion view fingerprint is unchanged",
      V.model_view_fingerprint("fusion")
      == meta_2b["model_view"]["model_view_fingerprint"])
check("the classifier stage still maps to the fusion view",
      V.ARTIFACT_VIEWS["classifier"] == "fusion")
check("the schema fingerprint is unchanged",
      S.schema_fingerprint()
      == "f05735f4fe195441ae029a6d5478638bea9afaabd2068d4fc95caa9f89b4d4f0")
check("no constant feature was excluded through a new layer",
      V.MODEL_EXCLUDED_FEATURES
      == ("ocr_status", "file_type_ocr_supported", "file_extension"))


# --- the v2 artifact records what it must -----------------------------------

section("the v2 artifact carries full provenance")

v2_path = os.path.join(MODELS, "classifier_v2.json")
if not os.path.isfile(v2_path):
    check("classifier_v2.json exists", False, "(run train_classifier_v2.py)")
    meta_v2 = {}
else:
    with open(v2_path, "r", encoding="utf-8") as fh:
        meta_v2 = json.load(fh)

    check("it records its own SHA-256",
          meta_v2.get("artifact_sha256")
          == FMC._file_sha256(os.path.join(MODELS, "classifier_v2.ubj")))
    check("it records the schema fingerprint",
          meta_v2["feature_schema_fingerprint"] == S.schema_fingerprint())
    check("it records the model-view fingerprint",
          meta_v2["model_view"]["model_view_fingerprint"]
          == V.model_view_fingerprint("fusion"))
    check("it records the manifest fingerprint",
          bool(meta_v2["training"]["manifest_fingerprint"]))
    check("it records the feature matrix it was fitted on",
          bool(meta_v2["training"]["feature_matrix_sha256"]))
    check("it records the seed", meta_v2.get("random_seed") == 20260906)
    check("it names the artifact it supersedes, and that artifact's digest",
          meta_v2["supersedes"]["artifact"] == "classifier"
          and meta_v2["supersedes"]["artifact_sha256"] == PHASE_2B_SHA256)

    fs = meta_v2["feature_set"]
    check("it records all 45 feature names and indices",
          len(fs["feature_names"]) == 45 and len(fs["feature_indices"]) == 45)
    check("it records the 18 image-forensic features",
          fs["image_forensic_feature_count"] == 18)
    check("it records the dead columns it found",
          set(fs["all_nan_on_train"]) == {"jpeg_quality_estimate",
                                          "visual_cnn_score",
                                          "anomaly_iforest_score"}
          and set(fs["constant_on_train"]) == {"color_mode", "exif_present",
                                               "exif_software_mismatch"})
    check("it excluded no constant, and says why",
          fs["excluded_constants"] == [] and bool(fs["exclusion_note"]))
    check("it records that the trees never split on a dead column",
          fs.get("dead_columns_are_never_split_on") is True)
    check("it records that dropping them is a no-op without column subsampling",
          fs.get("dropping_dead_columns_is_a_noop_without_colsample") is True)

    check("it was fitted on the train split only",
          meta_v2["training"]["fit_splits"] == ["train"]
          and meta_v2["training"]["n_samples"] == 3000)
    check("no dead column appears in the gain table",
          not (set(fs["all_nan_on_train"]) | set(fs["constant_on_train"]))
          & set(meta_v2["feature_importance"]["gain"]))
    check("selection read neither test nor unseen_template",
          "unseen" in meta_v2["selection"]["note"])
    check("it held the Phase 2B configuration fixed",
          meta_v2["selection"]["adopted_grid_candidate"] is False
          and meta_v2["selection"]["chosen"]
          == meta_2b["selection"]["chosen"])


# --- the comparison report --------------------------------------------------

section("the comparison report")

if not os.path.exists(RESULTS):
    check("classifier_v2_comparison.json exists", False,
          "(run eval_classifier_v2.py)")
else:
    with open(RESULTS, "r", encoding="utf-8") as fh:
        report = json.load(fh)

    check("both models were scored on every split",
          set(report["splits"]) == {"phase_2b", "v2"}
          and all(set(report["splits"][m])
                  == {"train", "val", "test", "unseen_template"}
                  for m in ("phase_2b", "v2")))
    check("test and unseen_template are not pooled",
          report["splits"]["v2"]["test"]["n"] == 840
          and report["splits"]["v2"]["unseen_template"]["n"] == 1200)
    check("the fairness check passed: 2B is indifferent to the new columns",
          report["fair_comparison_check"]
          ["phase_2b_indifferent_to_new_columns"] is True)
    check("the report pins the 2B artifact digest it compared against",
          report["models"]["phase_2b"]["artifact_sha256"] == PHASE_2B_SHA256)
    check("per-manipulation is reported on both held-out splits",
          set(report["per_manipulation_comparison"])
          == {"test", "unseen_template"})
    check("all seven weak classes are called out",
          all(len(report["weak_class_comparison"][s]) == 7
              for s in ("test", "unseen_template")))
    check("per-severity is reported for both models",
          all(set(report["splits"][m][s]["by_severity"])
              == {"subtle", "moderate", "obvious"}
              for m in ("phase_2b", "v2") for s in ("test", "unseen_template")))
    check("genuine vs benign_recompression is reported",
          report["splits"]["v2"]["test"]
          ["genuine_vs_benign_recompression"]["difference"] is not None)
    check("recall at all three fixed-FPR targets is compared",
          all("recall_at_val_fpr_%.2f" % f in report["deltas"]["test"]
              for f in (0.01, 0.05, 0.10)))

    verdict = report["verdict"]
    check("the verdict states whether the gain was material",
          isinstance(verdict["materially_better_on_unseen_template"], bool))
    check("the verdict is driven by unseen_template, not test",
          "unseen_template_pr_auc_gain" in verdict)
    check("the recommendation is consistent with the measured gain",
          (verdict["materially_better_on_unseen_template"]
           == (verdict["unseen_template_pr_auc_gain"]
               >= verdict["material_gain_threshold"])))
    check("v2 is not recommended for adoption on a negative gain",
          verdict["materially_better_on_unseen_template"]
          or "keep the Phase 2B artifact" in verdict["recommendation"])
    check("the report records how many image features the trees used",
          verdict["image_forensic_features_used_count"]
          == len(report["models"]["v2"]["image_forensic_features_used"]))
    check("every reported image-forensic feature is a real one",
          set(report["models"]["v2"]["image_forensic_features_used"])
          <= set(I.IMAGE_FORENSIC_FEATURES))


print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
