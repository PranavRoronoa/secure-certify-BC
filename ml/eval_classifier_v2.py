#!/usr/bin/env python
"""Compare XGBoost v2 against the frozen Phase 2B artifact. Fits nothing.

    ml/.venv/Scripts/python.exe ml/eval_classifier_v2.py

Both models are loaded from disk and scored on the SAME rows of the SAME
matrix. Neither is refitted, and the Phase 2B artifact is opened read-only and
its SHA-256 re-checked afterwards.

WHY BOTH MODELS ARE SCORED ON THE CURRENT MATRIX
------------------------------------------------
The Phase 2B artifact was fitted when the 18 image-forensic columns were NaN,
and it never split on one - so feeding it the populated columns cannot change
its output. Phase 2E verified that directly, and this report re-verifies it by
scoring 2B twice, once with those columns blanked back to NaN, and requiring
bit-identical probabilities. That is what makes a single shared matrix a fair
substrate for both models rather than a hidden advantage for either.

WHAT WOULD COUNT AS THE FEATURES HAVING HELPED
----------------------------------------------
Not a higher validation number - validation chose the configuration. The test
is `unseen_template`, because that is the split held out by whole template
family and the only one that asks whether anything generalises. And not the
aggregate alone: Phase 2B was already strong on the three manipulations the
platform holds metadata for and near chance on the seven it does not, so the
per-manipulation table is where an image feature would have to show up.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import fusion_matrix_cache as FMC                              # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml.features import imaging as I             # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(ML_DIR, "data", "results")
MODELS_DIR = A.DATA_MODELS_DIR

EVAL_SPLITS = ("train", "val", "test", "unseen_template")
REPORT_SPLITS = ("test", "unseen_template")
FPR_TARGETS = (0.01, 0.05, 0.10)
MIN_OBSERVATIONS = 30

# The seven classes Phase 2B was weak on. These are the ones an image feature
# would have to move to justify the phase.
WEAK_CLASSES = (
    "text_replacement", "certificate_number_alteration", "grade_alteration",
    "font_layout_inconsistency", "seal_signature_manipulation",
    "copy_paste_region", "partial_replacement",
)

# How much unseen_template PR-AUC must improve to count as material rather
# than as noise on 1,200 rows. Set in advance.
MATERIAL_GAIN = 0.02


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat()


def describe(values):
    if not values:
        return {"n": 0, "reported": False}
    ordered = sorted(values)
    return {"n": len(ordered), "reported": len(ordered) >= MIN_OBSERVATIONS,
            "min": ordered[0], "max": ordered[-1],
            "mean": statistics.fmean(ordered),
            "std": statistics.stdev(ordered) if len(ordered) > 1 else 0.0}


def confusion(y, proba, threshold):
    tp = fp = tn = fn = 0
    for label, p in zip(y, proba):
        flagged = p >= threshold
        if label == 1 and flagged:
            tp += 1
        elif label == 1:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
    precision = tp / float(tp + fp) if (tp + fp) else None
    recall = tp / float(tp + fn) if (tp + fn) else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision and recall else 0.0 if precision is not None else None)
    return {"threshold": threshold,
            "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "precision": precision, "recall": recall, "f1": f1,
            "fpr": fp / float(fp + tn) if (fp + tn) else None,
            "accuracy": (tp + tn) / float(tp + fp + tn + fn)}


def threshold_at_fpr(genuine, fpr):
    if not genuine:
        return None
    ordered = sorted(genuine, reverse=True)
    allowed = int(len(ordered) * fpr)
    # float(), because these land in JSON and numpy scalars do not serialise.
    return float(ordered[allowed - 1] if allowed > 0 else ordered[0] + 1e-12)


def rate_at(scores, threshold):
    if threshold is None or not scores:
        return None
    return sum(1 for s in scores if s >= threshold) / float(len(scores))


def evaluate(split, rows, y, proba, val_thresholds=None):
    from sklearn.metrics import average_precision_score, roc_auc_score

    genuine = [p for p, lab in zip(proba, y) if lab == 0]
    forged = [p for p, lab in zip(proba, y) if lab == 1]

    auc = ap = None
    if len(set(y)) > 1:
        auc = float(roc_auc_score(y, proba))
        ap = float(average_precision_score(y, proba))

    self_ref, val_cal = {}, {}
    for fpr in FPR_TARGETS:
        key = "fpr_%.2f" % fpr
        self_ref[key] = dict(confusion(y, proba, threshold_at_fpr(genuine, fpr)),
                             target_fpr=fpr)
        if val_thresholds:
            block = confusion(y, proba, val_thresholds[key])
            val_cal[key] = dict(block, target_fpr=fpr,
                                realized_fpr=block["fpr"],
                                fpr_ratio=(block["fpr"] / fpr) if fpr else None)

    by_manip = collections.defaultdict(list)
    by_severity = collections.defaultdict(list)
    for meta, p in zip(rows, proba):
        by_manip[meta["manipulation_type"]].append(p)
        if meta["label"] == 1:
            by_severity[meta["tamper_severity"]].append(p)

    reference = ((val_thresholds or {}).get("fpr_0.05") if val_thresholds
                 else threshold_at_fpr(genuine, 0.05))

    manip = {}
    for key, values in sorted(by_manip.items()):
        is_genuine = key in ("none", "benign_recompression")
        manip[key] = {"label": 0 if is_genuine else 1,
                      "probability": describe(values),
                      "flagged_rate_at_reference": rate_at(values, reference),
                      "reference_meaning": ("false-positive rate" if is_genuine
                                            else "recall")}

    severity = {k: {"probability": describe(v),
                    "recall_at_reference": rate_at(v, reference)}
                for k, v in sorted(by_severity.items())}

    none_rate = manip.get("none", {}).get("flagged_rate_at_reference")
    benign_rate = manip.get("benign_recompression", {}).get(
        "flagged_rate_at_reference")

    return {"split": split, "n": len(y), "genuine": len(genuine),
            "forged": len(forged), "in_sample": split == "train",
            "roc_auc": auc, "pr_auc": ap,
            "probability_distribution": {"all": describe(list(proba)),
                                         "genuine": describe(genuine),
                                         "forged": describe(forged)},
            "at_p50": confusion(y, proba, 0.5),
            "operating_points_self_referential": self_ref,
            "operating_points_val_calibrated": val_cal or None,
            "reference_threshold": reference,
            "by_manipulation": manip, "by_severity": severity,
            "genuine_vs_benign_recompression": {
                "none_flagged_rate": none_rate,
                "benign_recompression_flagged_rate": benign_rate,
                "difference": (None if none_rate is None or benign_rate is None
                               else benign_rate - none_rate)}}


def load_booster(stem):
    import xgboost as xgb

    path = os.path.join(MODELS_DIR, "%s.ubj" % stem)
    if not os.path.isfile(path):
        raise SystemExit("no artifact at %s" % path)
    model = xgb.XGBClassifier()
    model.load_model(path)
    with open(os.path.join(MODELS_DIR, "%s.json" % stem),
              "r", encoding="utf-8") as fh:
        return model, json.load(fh), FMC._file_sha256(path)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=os.path.join(
        RESULTS_DIR, "classifier_v2_comparison.json"))
    args = ap.parse_args(argv)

    import numpy as np

    old, old_meta, old_sha = load_booster("classifier")
    new, new_meta, new_sha = load_booster("classifier_v2")

    print("SecureCertify - XGBoost v2 vs the frozen Phase 2B baseline")
    print("  2B  : %s  params %s"
          % (old_sha[:16], old_meta["selection"]["chosen"]))
    print("  v2  : %s  params %s"
          % (new_sha[:16], new_meta["selection"]["chosen"]))

    data = FMC.ensure()
    names = list(data["feature_names"])
    X, y, rows = data["X"], data["y"], data["rows"]
    split_of = np.array([r["split"] for r in rows])

    # The 2B model must be indifferent to the columns it never split on. Blank
    # them back to NaN and require identical probabilities, so scoring both
    # models on one matrix is demonstrably fair rather than merely assumed.
    forensic_idx = [i for i, n in enumerate(names)
                    if n in I.IMAGE_FORENSIC_FEATURES]
    X_pre2e = X.copy()
    X_pre2e[:, forensic_idx] = np.nan
    old_now = old.predict_proba(X)[:, 1]
    old_pre = old.predict_proba(X_pre2e)[:, 1]
    fair = bool(np.array_equal(old_now, old_pre))
    print("  2B is indifferent to the new columns: %s" % fair)

    scores = {"phase_2b": old_now, "v2": new.predict_proba(X)[:, 1]}

    thresholds = {}
    for tag, proba in scores.items():
        mask = split_of == "val"
        genuine = [float(p) for p, lab, m in zip(proba, y, mask) if m and lab == 0]
        thresholds[tag] = {"fpr_%.2f" % f: threshold_at_fpr(genuine, f)
                           for f in FPR_TARGETS}

    results = {}
    for tag, proba in scores.items():
        results[tag] = {}
        for split in EVAL_SPLITS:
            mask = split_of == split
            results[tag][split] = evaluate(
                split, [r for r, m in zip(rows, mask) if m],
                [int(v) for v in y[mask]], [float(v) for v in proba[mask]],
                val_thresholds=None if split == "val" else thresholds[tag])

    # --- the comparison ----------------------------------------------------
    deltas = {}
    for split in REPORT_SPLITS:
        a, b = results["phase_2b"][split], results["v2"][split]
        deltas[split] = {
            "roc_auc": {"phase_2b": a["roc_auc"], "v2": b["roc_auc"],
                        "delta": b["roc_auc"] - a["roc_auc"]},
            "pr_auc": {"phase_2b": a["pr_auc"], "v2": b["pr_auc"],
                       "delta": b["pr_auc"] - a["pr_auc"]},
        }
        for fpr in FPR_TARGETS:
            key = "recall_at_val_fpr_%.2f" % fpr
            ra = a["operating_points_val_calibrated"]["fpr_%.2f" % fpr]["recall"]
            rb = b["operating_points_val_calibrated"]["fpr_%.2f" % fpr]["recall"]
            deltas[split][key] = {"phase_2b": ra, "v2": rb, "delta": rb - ra}

    per_manip = {}
    for split in REPORT_SPLITS:
        table = {}
        for key in sorted(results["phase_2b"][split]["by_manipulation"]):
            a = results["phase_2b"][split]["by_manipulation"][key]
            b = results["v2"][split]["by_manipulation"].get(key, {})
            ra = a["flagged_rate_at_reference"]
            rb = b.get("flagged_rate_at_reference")
            table[key] = {"label": a["label"], "n": a["probability"]["n"],
                          "meaning": a["reference_meaning"],
                          "phase_2b": ra, "v2": rb,
                          "delta": (None if ra is None or rb is None
                                    else rb - ra),
                          "weak_class": key in WEAK_CLASSES}
        per_manip[split] = table

    unseen_gain = deltas["unseen_template"]["pr_auc"]["delta"]
    test_gain = deltas["test"]["pr_auc"]["delta"]
    forensic_used = new_meta.get("image_forensic_features_used", [])
    material = unseen_gain >= MATERIAL_GAIN

    report = {
        "report_version": "1.0.0",
        "generated_at_utc": _now(),
        "purpose": ("Phase 2G: does refitting XGBoost with the 18 "
                    "image-forensic features improve on Phase 2B?"),
        "identity": {
            "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
            "feature_schema_fingerprint": S.schema_fingerprint(),
            "model_view": "fusion",
            "model_view_fingerprint": V.model_view_fingerprint("fusion"),
            "model_view_feature_count": len(names),
            "manifest_fingerprint": data["manifest_fingerprint"],
            "feature_matrix_sha256": data["matrix_sha256"],
            "material_gain_threshold": MATERIAL_GAIN,
        },
        "models": {
            "phase_2b": {"artifact_sha256": old_sha,
                         "model_version": old_meta.get("model_version"),
                         "trained_at": old_meta.get("trained_at"),
                         "hyperparameters": old_meta.get("hyperparameters"),
                         "features_split_on": sorted(
                             old_meta.get("feature_importance", {}).get("gain", {})),
                         "all_nan_at_fit": old_meta.get("preprocessing", {})
                         .get("all_nan_features")},
            "v2": {"artifact_sha256": new_sha,
                   "model_version": new_meta.get("model_version"),
                   "trained_at": new_meta.get("trained_at"),
                   "hyperparameters": new_meta.get("hyperparameters"),
                   "selection": new_meta.get("selection"),
                   "feature_set": new_meta.get("feature_set"),
                   "features_split_on": sorted(
                       new_meta.get("feature_importance", {}).get("gain", {})),
                   "image_forensic_features_used": forensic_used},
        },
        "fair_comparison_check": {
            "phase_2b_indifferent_to_new_columns": fair,
            "note": ("2B never split on an image-forensic feature, so scoring "
                     "it on the populated matrix gives the same probabilities "
                     "as blanking those columns back to NaN"),
        },
        "fpr_targets": list(FPR_TARGETS),
        "val_calibrated_thresholds": thresholds,
        "splits": results,
        "deltas": deltas,
        "per_manipulation_comparison": per_manip,
        "weak_class_comparison": {
            split: {k: v for k, v in per_manip[split].items()
                    if v["weak_class"]}
            for split in REPORT_SPLITS
        },
        "feature_importance": {
            "method": "xgboost gain",
            "v2_top_by_gain": sorted(
                new_meta.get("feature_importance", {}).get("gain", {}).items(),
                key=lambda kv: -kv[1])[:20],
            "v2_image_forensic_gain": {
                n: g for n, g in
                new_meta.get("feature_importance", {}).get("gain", {}).items()
                if n in I.IMAGE_FORENSIC_FEATURES},
            "note": ("Importance describes what the model split on, not what "
                     "causes forgery."),
        },
        "verdict": {
            "unseen_template_pr_auc_gain": unseen_gain,
            "test_pr_auc_gain": test_gain,
            "material_gain_threshold": MATERIAL_GAIN,
            "materially_better_on_unseen_template": bool(material),
            "image_forensic_features_used_count": len(forensic_used),
            "recommendation": (
                "adopt v2" if material else
                "keep the Phase 2B artifact; the image-forensic features did "
                "not materially improve generalisation"),
        },
        "caveats": [
            "Both models were scored on identical rows of one matrix; neither "
            "was refitted here.",
            "test and unseen_template are reported separately and never pooled.",
            "train figures are IN-SAMPLE and are a sanity reference only.",
            "Every forgery came from this project's own generator; these "
            "numbers are an upper bound.",
            "Phase 2F established this corpus carries no local compression "
            "discontinuity, which bounds what the image features can offer.",
        ],
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")

    # --- printed summary ---------------------------------------------------
    print("")
    print("  %-16s %18s %18s" % ("split", "ROC-AUC  2B -> v2", "PR-AUC   2B -> v2"))
    for split in EVAL_SPLITS:
        a, b = results["phase_2b"][split], results["v2"][split]
        print("  %-16s %8.4f -> %-7.4f %8.4f -> %-7.4f%s"
              % (split, a["roc_auc"], b["roc_auc"], a["pr_auc"], b["pr_auc"],
                 "  (in-sample)" if a["in_sample"] else ""))

    print("")
    print("  v2 at p >= 0.50:")
    print("  %-16s %10s %8s %8s %8s" % ("split", "precision", "recall", "F1", "FPR"))
    for split in REPORT_SPLITS:
        m = results["v2"][split]["at_p50"]
        print("  %-16s %10.4f %8.4f %8.4f %8.4f"
              % (split, m["precision"], m["recall"], m["f1"], m["fpr"]))

    print("")
    print("  recall at validation-calibrated FPR targets:")
    print("  %-16s %-10s %10s %10s %10s" % ("split", "model", "1%", "5%", "10%"))
    for split in REPORT_SPLITS:
        for tag in ("phase_2b", "v2"):
            cal = results[tag][split]["operating_points_val_calibrated"]
            print("  %-16s %-10s %10.3f %10.3f %10.3f"
                  % (split, tag, *[cal["fpr_%.2f" % f]["recall"]
                                   for f in FPR_TARGETS]))

    print("")
    print("  per-severity recall (at each model's val 5%% FPR):")
    for split in REPORT_SPLITS:
        for tag in ("phase_2b", "v2"):
            sev = results[tag][split]["by_severity"]
            print("    %-16s %-10s %s" % (split, tag, "  ".join(
                "%s %.3f" % (k, v["recall_at_reference"])
                for k, v in sev.items())))

    print("")
    print("  genuine vs benign_recompression (v2):")
    for split in REPORT_SPLITS:
        g = results["v2"][split]["genuine_vs_benign_recompression"]
        print("    %-16s none %.3f | benign %.3f | diff %+.3f"
              % (split, g["none_flagged_rate"],
                 g["benign_recompression_flagged_rate"], g["difference"]))

    for split in REPORT_SPLITS:
        print("")
        print("  per-manipulation, %s (flagged rate at each model's val 5%% FPR):"
              % split)
        print("  %-32s %5s %9s %9s %9s %s"
              % ("manipulation", "n", "2B", "v2", "delta", "weak"))
        for key, row in sorted(per_manip[split].items(),
                               key=lambda kv: (kv[1]["label"], kv[0])):
            print("  %-32s %5s %9s %9s %+9.3f %s"
                  % (key, row["n"],
                     "-" if row["phase_2b"] is None else "%.3f" % row["phase_2b"],
                     "-" if row["v2"] is None else "%.3f" % row["v2"],
                     row["delta"] if row["delta"] is not None else 0.0,
                     "*" if row["weak_class"] else ""))

    print("")
    print("  image-forensic features the v2 trees split on: %d of 18"
          % len(forensic_used))
    if forensic_used:
        gains = report["feature_importance"]["v2_image_forensic_gain"]
        for name in sorted(forensic_used, key=lambda n: -gains.get(n, 0)):
            print("    %-30s gain %.2f" % (name, gains.get(name, 0.0)))

    print("")
    print("  unseen_template PR-AUC gain: %+.4f (material threshold %.2f)"
          % (unseen_gain, MATERIAL_GAIN))
    print("  VERDICT: %s" % report["verdict"]["recommendation"])

    after = FMC._file_sha256(os.path.join(MODELS_DIR, "classifier.ubj"))
    print("  Phase 2B artifact unchanged: %s" % (after == old_sha))
    print("\n  wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
