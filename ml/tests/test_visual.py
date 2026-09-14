#!/usr/bin/env python
"""EfficientNet-B0 visual stage tests.

    ml/.venv/Scripts/python.exe ml/tests/test_visual.py

Exit 0 only when every assertion passes. Same convention as the other suites.

WHAT THESE TESTS ARE FOR
------------------------
Two properties, neither of which is a metric.

The first is the INPUT CONTRACT. A visual score is only worth having if it was
produced from pixels and nothing else - the moment the network can reach a
filename, a hash or the feature vector, its agreement with the tabular model
stops being evidence and becomes an echo. That claim is checked behaviourally
(the same pixels under a different filename must score identically) rather than
by reading the source and trusting it.

The second is REFUSAL. This stage adds a third fingerprint to the two the other
stages carry: preprocessing. A model fitted on bicubic-224 and served
bilinear-256 passes every schema check and every view check, loads cleanly, and
returns wrong numbers with nothing visibly broken. So the preprocessing
fingerprint is checked here the way the view fingerprint is checked in
test_anomaly.py.

Deliberately NOT asserted: any particular ROC-AUC. The corpus produces what it
produces, and a suite that pinned the number would be testing the dataset.
"""

from __future__ import annotations

import copy
import json
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import visual_corpus as VC                                     # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml import visual as VIS                     # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULTS = os.path.join(ML_DIR, "data", "results", "visual_baseline.json")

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


# --- the view ---------------------------------------------------------------

section("the visual view consumes no tabular feature")

check("the visual model view is defined", "visual" in V.MODEL_VIEWS)
check("it names zero features", V.feature_names("visual") == ())
check("it names zero indices", V.feature_indices("visual") == ())
check("its consumer is efficientnet_b0",
      V.MODEL_VIEWS["visual"]["consumer"] == "efficientnet_b0")
check("it has no base canonical view",
      V.MODEL_VIEWS["visual"]["base_view"] is None)
check("densifying through it yields an empty vector, not a failure",
      V.model_input("visual", {})["values"] == [])
check("the visual view fingerprint differs from the tabular views",
      len({V.model_view_fingerprint(n)
           for n in ("visual", "anomaly", "fusion")}) == 3)
check("artifacts maps the visual stage to the visual view",
      V.ARTIFACT_VIEWS["visual"] == "visual")
check("the canonical 48-feature schema is untouched by this stage",
      S.FEATURE_COUNT == 48 and len(V.feature_names("anomaly")) == 43
      and len(V.feature_names("fusion")) == 45)


# --- the input contract -----------------------------------------------------

section("the model is given pixels and nothing else")

check("a feature dict is refused as input",
      raises(VIS.VisualError, VIS.assert_image_only,
             {"ocr_status": "completed"}))
check("a file path string is refused as input",
      raises(VIS.VisualError, VIS.assert_image_only, "corpus6000/s_abc.png"))
check("raw bytes are refused as input",
      raises(VIS.VisualError, VIS.assert_image_only, b"\x89PNG"))


class _Smuggler:
    """An object that looks like a feature vector. Must be refused."""

    feature_names = ["a"]
    values = [1.0]


check("an object carrying feature_names is refused",
      raises(VIS.VisualError, VIS.assert_image_only, _Smuggler()))
check("the input contract names the forbidden inputs",
      len(VIS.INPUT_CONTRACT["forbidden"]) >= 7
      and any("sha256" in f for f in VIS.INPUT_CONTRACT["forbidden"])
      and any("ocr" in f for f in VIS.INPUT_CONTRACT["forbidden"]))


# --- preprocessing ----------------------------------------------------------

section("preprocessing is deterministic and fingerprinted")

IMAGES = VC.DEFAULT_IMAGES
sample_files = sorted(os.listdir(IMAGES))[:3] if os.path.isdir(IMAGES) else []
have_corpus = len(sample_files) == 3

if not have_corpus:
    check("corpus images are present", False, "(%s missing)" % IMAGES)
else:
    import numpy as np

    first = os.path.join(IMAGES, sample_files[0])
    a = VIS.load_image(first)
    b = VIS.load_image(first)
    check("decoding the same file twice gives identical pixels",
          np.array_equal(a, b))
    check("the decoded shape is the declared input size",
          a.shape == (VIS.INPUT_SIZE, VIS.INPUT_SIZE, 3) and a.dtype == np.uint8)
    check("two different certificates decode to different pixels",
          not np.array_equal(a, VIS.load_image(os.path.join(IMAGES,
                                                            sample_files[1]))))

    t1 = VIS.to_tensor(a)
    t2 = VIS.to_tensor(b)
    check("tensor conversion is bitwise deterministic",
          bool((t1 == t2).all()))
    check("the tensor is normalised NCHW float",
          tuple(t1.shape) == (1, 3, VIS.INPUT_SIZE, VIS.INPUT_SIZE))

check("the preprocessing fingerprint is stable across calls",
      VIS.preprocessing_fingerprint() == VIS.preprocessing_fingerprint())
check("no augmentation is declared",
      VIS.PREPROCESSING["augmentation"] == "none"
      and VIS.PREPROCESSING["crop"] == "none")
# The fingerprint must actually track the definition. One that never moves
# would pass every refusal test below while guaranteeing nothing.
_before = VIS.preprocessing_fingerprint()
VIS.PREPROCESSING["resample"] = "bilinear"
_moved = VIS.preprocessing_fingerprint() != _before
VIS.PREPROCESSING["resample"] = VIS.RESAMPLE
check("the fingerprint moves when the definition changes", _moved)
check("the fingerprint is restored after that probe",
      VIS.preprocessing_fingerprint() == _before)


# --- image leakage ----------------------------------------------------------

section("image leakage checks")

if not have_corpus:
    check("corpus is present for leakage checks", False)
    rows = []
else:
    import smoke_test as SM

    rows = SM.load_manifest(VC.DEFAULT_MANIFEST)
    report = VC.leakage_report(rows, IMAGES)
    check("the real corpus passes every image leakage check", report["clean"],
          str({k: report[k] for k in report["checks_run"] if report[k]})[:200])
    check("at least ten distinct checks are run",
          len(report["checks_run"]) >= 10)
    check("no template family spans two splits",
          not report["template_id_spanning_splits"])
    check("no tampered child sits in a different split from its parent",
          not report["child_parent_split_mismatch"])
    check("no image content hash appears twice",
          not report["duplicate_content_hashes"])
    check("images live in one flat directory with no per-class subdirectory",
          not report["image_subdirectories"])
    check("no filename carries a label token",
          not report["label_bearing_filenames"])

    # A dirty manifest must actually trip the checks. A leakage report that
    # only ever returns "clean" is indistinguishable from one that does nothing.
    dirty = copy.deepcopy(rows[:200])
    child = next((r for r in dirty if r.get("parent_sample_id")), None)
    if child is None:
        check("a lineage row exists to corrupt", False)
    else:
        child["split"] = "test" if child["split"] != "test" else "val"
        bad = VC.leakage_report(dirty, IMAGES)
        check("a child moved out of its parent's split is detected",
              bool(bad["child_parent_split_mismatch"]) and not bad["clean"])

    dirty2 = copy.deepcopy(rows[:200])
    dirty2[1]["template_id"] = dirty2[0]["template_id"]
    dirty2[1]["split"] = ("test" if dirty2[0]["split"] != "test"
                          else "val")
    bad2 = VC.leakage_report(dirty2, IMAGES)
    check("one template family across two splits is detected",
          bool(bad2["template_id_spanning_splits"]))


# --- the trained artifact ---------------------------------------------------

section("the trained artifact")

have_artifact = A.exists("visual")
if not have_artifact:
    check("a trained visual artifact is on disk", False,
          "(run ml/train_visual.py first)")
    sidecar = {}
else:
    sidecar = A.sidecar("visual")
    check("it loads through the production loader", VIS.is_available())
    check("it records the EfficientNet-B0 architecture",
          sidecar.get("model_type") == VIS.ARCHITECTURE)
    check("it records ImageNet initialisation",
          sidecar.get("initialization") == VIS.INITIALIZATION)

    ck = sidecar.get("imagenet_checkpoint") or {}
    check("it records the exact ImageNet checkpoint it started from",
          ck.get("sha256") == VIS.IMAGENET_CHECKPOINT_SHA256
          and ck.get("sha256_verified") is True)
    check("it records that nothing was downloaded",
          ck.get("downloaded_by_this_run") is False)

    training = sidecar.get("training", {})
    check("it was fitted on the train split only",
          training.get("fit_splits") == ["train"])
    check("the fitted row count matches the train split",
          training.get("n_samples") == 3000)
    check("the fitted classes are balanced 1500/1500",
          training.get("class_counts") == {"genuine": 1500, "forged": 1500})
    check("train and val families are disjoint counts of the 50 families",
          training.get("train_template_families") == 25
          and training.get("val_template_families") == 8)
    check("it records the pixel cache it was fitted on",
          bool(training.get("pixel_cache_sha256")))
    check("save/load reproduced the in-memory scores",
          training.get("reload_reproduces_scores") is True)

    selection = sidecar.get("selection", {})
    check("validation selected only the epoch",
          selection.get("selection_split") == "val"
          and selection.get("hyperparameter_search") is None)
    check("the chosen epoch is one that was actually run",
          1 <= selection.get("chosen_epoch", 0) <= selection.get("epochs_run", 0))
    check("the epoch history is recorded in full",
          len(selection.get("history", [])) == selection.get("epochs_run"))
    check("test and unseen_template are recorded as unread during training",
          "unseen" in (selection.get("note") or ""))

    determinism = sidecar.get("determinism", {})
    check("the training loop was shown to be bitwise reproducible",
          determinism.get("bitwise_identical") is True
          and determinism.get("max_parameter_delta") == 0.0)
    check("the thread count is recorded with the determinism claim",
          determinism.get("num_threads") == 8)
    check("the seed is recorded", sidecar.get("random_seed") == 20260906)

    check("the leakage checks are recorded in the artifact",
          sidecar.get("leakage_clean") is True
          and len(sidecar.get("leakage_checks") or {}) >= 10)
    check("the resolution limitation is stated in the artifact",
          any("downsampl" in lim or "224px" in lim
              for lim in sidecar.get("known_limitations", [])))
    check("the generator-bias limitation is stated in the artifact",
          any("generator" in lim for lim in sidecar.get("known_limitations", [])))
    check("no decision threshold is recorded as chosen",
          "threshold" not in sidecar)

    if have_corpus:
        # The behavioural form of the input-contract claim: identical pixels
        # under a different name must produce an identical score. If the
        # filename reached the network in any form, this would not hold.
        tmpdir = tempfile.mkdtemp(prefix="securecertify_visual_")
        try:
            original = os.path.join(IMAGES, sample_files[0])
            renamed = os.path.join(tmpdir, "forged_obvious_label_leak.png")
            shutil.copy(original, renamed)
            model, _meta = VIS.load()
            a_score = VIS.score_paths([original], model=model)[0]
            b_score = VIS.score_paths([renamed], model=model)[0]
            check("the same image scores identically under a different filename",
                  a_score == b_score, "%r vs %r" % (a_score, b_score))
            check("scores are probabilities in [0, 1]", 0.0 <= a_score <= 1.0)
            check("scoring is repeatable",
                  VIS.score_paths([original], model=model)[0] == a_score)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


# --- refusal ----------------------------------------------------------------

section("stale and malformed artifacts are refused")

if not have_artifact:
    check("an artifact is present to mutate", False)
else:
    tmp = tempfile.mkdtemp(prefix="securecertify_visual_art_")
    original_dirs = A.MODEL_DIRS
    try:
        shutil.copy(os.path.join(A.DATA_MODELS_DIR, "visual.pt"), tmp)
        A.MODEL_DIRS = (tmp,)

        def write(meta):
            with open(os.path.join(tmp, "visual.json"), "w",
                      encoding="utf-8") as fh:
                json.dump(meta, fh)

        write(sidecar)
        check("an unmodified sidecar in another directory still loads",
              A.is_loadable("visual") and VIS.is_available())

        stale_schema = copy.deepcopy(sidecar)
        stale_schema["feature_schema_fingerprint"] = "0" * 64
        write(stale_schema)
        check("a stale SCHEMA fingerprint is refused",
              raises(S.SchemaError, VIS.verify) and not VIS.is_available())

        stale_view = copy.deepcopy(sidecar)
        stale_view["model_view"]["model_view_fingerprint"] = "1" * 64
        write(stale_view)
        check("a stale VIEW fingerprint is refused",
              raises(S.SchemaError, VIS.verify))

        # The failure neither of the above can see: correct schema, correct
        # view, different pixels. This is the one this stage owns.
        stale_pre = copy.deepcopy(sidecar)
        stale_pre["preprocessing"]["preprocessing_fingerprint"] = "2" * 64
        write(stale_pre)
        check("a stale PREPROCESSING fingerprint is refused",
              raises(VIS.VisualError, VIS.verify) and not VIS.is_available())

        no_pre = copy.deepcopy(sidecar)
        del no_pre["preprocessing"]
        write(no_pre)
        check("an artifact recording no preprocessing block is refused",
              raises(VIS.VisualError, VIS.verify))

        no_fp = copy.deepcopy(sidecar)
        no_fp["preprocessing"].pop("preprocessing_fingerprint", None)
        write(no_fp)
        check("an artifact recording no preprocessing fingerprint is refused",
              raises(VIS.VisualError, VIS.verify))

        wrong_view = copy.deepcopy(sidecar)
        wrong_view["model_view"]["view"] = "fusion"
        write(wrong_view)
        check("an artifact claiming a tabular view is refused",
              raises(S.SchemaError, VIS.verify))

        no_view = copy.deepcopy(sidecar)
        del no_view["model_view"]
        write(no_view)
        check("an artifact recording no model view is refused",
              raises(S.SchemaError, VIS.verify))

        os.remove(os.path.join(tmp, "visual.json"))
        check("an artifact with no sidecar at all is refused",
              raises(S.SchemaError, VIS.verify) and not VIS.is_available())

        write(sidecar)
        os.remove(os.path.join(tmp, "visual.pt"))
        check("a sidecar with no model file is refused",
              raises(S.SchemaError, VIS.verify))

        with open(os.path.join(tmp, "visual.pt"), "w", encoding="utf-8") as fh:
            fh.write("not a torch state_dict")
        check("a corrupt model file is refused, not half-loaded",
              raises(VIS.VisualError, VIS.load, True))
    finally:
        A.MODEL_DIRS = original_dirs
        shutil.rmtree(tmp, ignore_errors=True)

    check("the real artifact still loads after the temp-dir swap",
          VIS.is_available())


# --- serving is honestly reported as unbuilt --------------------------------

section("serving is not silently enabled")

check("the production entry point still refuses to run",
      raises(NotImplementedError, VIS.analyze, object()))
check("describe() states that serving is not implemented",
      VIS.describe().get("serving_implemented") is False)
check("describe() reports the score direction",
      VIS.describe()["score_direction"] == "higher_is_more_likely_manipulated")


# --- the evaluation report --------------------------------------------------

section("the evaluation report")

if not os.path.exists(RESULTS):
    check("visual_baseline.json exists", False, "(run ml/eval_visual.py)")
else:
    with open(RESULTS, "r", encoding="utf-8") as fh:
        results = json.load(fh)
    splits = results["splits"]

    check("all four splits are reported separately",
          set(splits) == {"train", "val", "test", "unseen_template"})
    check("test and unseen_template are not pooled",
          splits["test"]["n"] == 840 and splits["unseen_template"]["n"] == 1200)
    check("train is labelled in-sample", splits["train"]["in_sample"] is True)
    check("the evaluation scored the pixels the model was fitted on",
          results["identity"]["scored_identical_pixels"] is True)
    check("the report records zero tabular features consumed",
          results["identity"]["tabular_features_consumed"] == 0)
    check("the report carries the preprocessing fingerprint",
          results["identity"]["preprocessing_fingerprint"]
          == VIS.preprocessing_fingerprint())

    for split in ("test", "unseen_template"):
        check("%s reports ROC-AUC and PR-AUC" % split,
              splits[split]["roc_auc"] is not None
              and splits[split]["pr_auc"] is not None)
        check("%s reports every manipulation class" % split,
              len(splits[split]["by_manipulation"]) == 12)
        check("%s reports all three severity tiers" % split,
              set(splits[split]["by_severity"]) == {"subtle", "moderate",
                                                    "obvious"})
        check("%s carries val-calibrated operating points" % split,
              splits[split]["operating_points_val_calibrated"] is not None)

    check("val is not scored against thresholds calibrated on itself",
          splits["val"]["operating_points_val_calibrated"] is None)
    check("the XGBoost comparison is present",
          results["comparison_to_classifier_baseline"] is not None)
    check("the Isolation Forest comparison is present",
          results["comparison_to_anomaly_baseline"] is not None)
    check("the per-manipulation comparison covers test and unseen_template",
          set(results["per_manipulation_comparison"]) == {"test",
                                                          "unseen_template"})
    check("the comparison is stated not to be a combined score",
          any("not a combined score" in c for c in results["caveats"]))
    check("the resolution caveat is in the report",
          any("224px" in c for c in results["caveats"]))
    check("no production threshold is presented as chosen",
          "threshold" not in results.get("model", {})
          and results["val_calibrated_thresholds"] is not None)


print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
