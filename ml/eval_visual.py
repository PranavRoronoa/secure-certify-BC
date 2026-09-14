#!/usr/bin/env python
"""Evaluate the fitted EfficientNet-B0. Loads the artifact; never fits.

    ml/.venv/Scripts/python.exe ml/eval_visual.py

No optimiser is constructed in this file. It loads what train_visual.py wrote,
through the loader production would use - which verifies the canonical schema
fingerprint, the model-view fingerprint AND the preprocessing fingerprint - and
scores validation, test and unseen_template with it.

WHAT THIS MODEL IS BEING ASKED
------------------------------
Whether the page bears the physical trace of an edit. Not what the page says.
At 224px a certificate is downsampled 4-7x, so a changed digit is gone; what
can survive is a splice boundary, a resampled block, a region at the wrong
compression level. The per-manipulation table is therefore the interesting one,
and it should be read as "which edits leave visible marks", not "which edits
this model understands".

WHY THE XGBOOST COMPARISON IS THE POINT
---------------------------------------
Phase 2B detects only manipulations the platform holds independent metadata
for - dates, names, ids - because those are the only ones the 48-feature schema
witnesses. It is at or below chance on grade_alteration, text_replacement and
certificate_number_alteration. Those three are the reason to spend CPU on
pixels at all, so the comparison is reported per manipulation class rather than
as a single headline AUC, where a genuine complementarity would be invisible.

TEST vs UNSEEN_TEMPLATE
-----------------------
Reported separately, never pooled - same rule as the other two stages.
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

import smoke_test as SM                                        # noqa: E402
import visual_corpus as VC                                     # noqa: E402
from securecertify_ml import visual as VIS                     # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(ML_DIR, "data", "results")
ANOMALY_RESULTS = os.path.join(RESULTS_DIR, "anomaly_baseline.json")
CLASSIFIER_RESULTS = os.path.join(RESULTS_DIR, "classifier_baseline.json")

EVAL_SPLITS = ("train", "val", "test", "unseen_template")
FPR_TARGETS = (0.01, 0.05, 0.10)
MIN_OBSERVATIONS = 30


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat()


def describe(values):
    if not values:
        return {"n": 0, "reported": False}
    ordered = sorted(values)

    def q(p):
        return ordered[min(len(ordered) - 1, int(p * (len(ordered) - 1)))]

    return {
        "n": len(ordered),
        "reported": len(ordered) >= MIN_OBSERVATIONS,
        "min": ordered[0], "p25": q(0.25), "median": q(0.5), "p75": q(0.75),
        "max": ordered[-1],
        "mean": statistics.fmean(ordered),
        "std": statistics.stdev(ordered) if len(ordered) > 1 else 0.0,
    }


def confusion(y, proba, threshold):
    """Counts at one threshold, plus every rate derived from them."""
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
    return {
        "threshold": threshold,
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fp / float(fp + tn) if (fp + tn) else None,
        "accuracy": (tp + tn) / float(tp + fp + tn + fn),
    }


def threshold_at_fpr(genuine_scores, fpr):
    """Lowest threshold flagging at most `fpr` of these genuine samples."""
    if not genuine_scores:
        return None
    ordered = sorted(genuine_scores, reverse=True)
    allowed = int(len(ordered) * fpr)
    if allowed <= 0:
        return ordered[0] + 1e-12
    return ordered[allowed - 1]


def rate_at(scores, threshold):
    if threshold is None or not scores:
        return None
    return sum(1 for s in scores if s >= threshold) / float(len(scores))


def evaluate_split(name, view, proba, val_thresholds=None):
    from sklearn.metrics import average_precision_score, roc_auc_score

    y = view["y"]
    genuine = [p for p, lab in zip(proba, y) if lab == 0]
    forged = [p for p, lab in zip(proba, y) if lab == 1]

    auc = ap = None
    if len(set(y)) > 1:
        auc = float(roc_auc_score(y, proba))
        ap = float(average_precision_score(y, proba))

    self_ref, val_cal = {}, {}
    for fpr in FPR_TARGETS:
        t = threshold_at_fpr(genuine, fpr)
        self_ref["fpr_%.2f" % fpr] = dict(
            confusion(y, proba, t),
            note="threshold from this split's own genuine scores; optimistic")
        if val_thresholds:
            vt = val_thresholds.get("fpr_%.2f" % fpr)
            val_cal["fpr_%.2f" % fpr] = dict(
                confusion(y, proba, vt),
                note="threshold calibrated on the validation split")

    by_manip = collections.defaultdict(list)
    by_severity = collections.defaultdict(list)
    for meta, p in zip(view["rows"], proba):
        by_manip[meta["manipulation_type"]].append(p)
        if meta["label"] == 1:
            by_severity[meta["tamper_severity"]].append(p)

    reference = (val_thresholds or {}).get("fpr_0.05") \
        if val_thresholds else threshold_at_fpr(genuine, 0.05)

    manip = {}
    for key, values in sorted(by_manip.items()):
        is_genuine = key in ("none", "benign_recompression")
        manip[key] = {
            "label": 0 if is_genuine else 1,
            "probability": describe(values),
            "flagged_rate_at_reference": rate_at(values, reference),
            "reference_meaning": "false-positive rate" if is_genuine else "recall",
        }

    severity = {
        key: {"probability": describe(values),
              "recall_at_reference": rate_at(values, reference)}
        for key, values in sorted(by_severity.items())
    }

    return {
        "split": name,
        "n": view["n"],
        "genuine": len(genuine),
        "forged": len(forged),
        "in_sample": name == "train",
        "roc_auc": auc,
        "pr_auc": ap,
        "probability_distribution": {
            "all": describe(list(proba)),
            "genuine": describe(genuine),
            "forged": describe(forged),
        },
        "at_p50": confusion(y, proba, 0.5),
        "operating_points_self_referential": self_ref,
        "operating_points_val_calibrated": val_cal or None,
        "reference_threshold": reference,
        "by_manipulation": manip,
        "by_severity": severity,
    }


def _prior(path):
    """Headline numbers from an earlier phase's own report.

    Read, never recomputed, and neither prior model is re-run or re-tuned here.
    The comparison means something only because all three scored identical
    splits of an identical corpus.
    """
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    out = {}
    for split in EVAL_SPLITS:
        block = report["splits"].get(split)
        if not block:
            continue
        cal = block.get("operating_points_val_calibrated") or {}
        self_ref = block.get("operating_points_self_referential") or {}
        out[split] = {
            "roc_auc": block["roc_auc"],
            "pr_auc": block["pr_auc"],
            "recall_at_val_fpr_0.05": (cal.get("fpr_0.05") or {}).get("recall"),
            "recall_at_self_fpr_0.05": (self_ref.get("fpr_0.05") or {}).get("recall"),
            "by_manipulation": {
                k: v.get("flagged_rate_at_reference")
                for k, v in (block.get("by_manipulation") or {}).items()
            },
        }
    return {
        "source": os.path.basename(path),
        "model_type": report["model"]["model_type"],
        "fit_rule": report["model"]["fit_rule"],
        "splits": out,
    }


def complementarity(results, classifier_prior):
    """Per-manipulation, side by side: does the CNN see what XGBoost cannot?

    Reported as two flagged-rates at each model's own validation-calibrated
    5% FPR threshold. Not a claim that they can be combined - that is fusion,
    which is a separate stage with its own leakage questions - only a statement
    of where each one currently has signal.
    """
    if not classifier_prior:
        return None
    out = {}
    for split in ("test", "unseen_template"):
        prior = (classifier_prior["splits"].get(split) or {}).get("by_manipulation") or {}
        mine = results[split]["by_manipulation"]
        rows = {}
        for key in sorted(set(prior) | set(mine)):
            block = mine.get(key) or {}
            rows[key] = {
                "label": block.get("label"),
                "meaning": block.get("reference_meaning"),
                "xgboost": prior.get(key),
                "efficientnet_b0": block.get("flagged_rate_at_reference"),
                "n": (block.get("probability") or {}).get("n"),
            }
        out[split] = rows
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default=VC.DEFAULT_MANIFEST)
    ap.add_argument("--images", default=VC.DEFAULT_IMAGES)
    ap.add_argument("--out", default=os.path.join(RESULTS_DIR,
                                                  "visual_baseline.json"))
    args = ap.parse_args(argv)

    model, sidecar = VIS.load(force=True)
    print("SecureCertify - EfficientNet-B0 evaluation (no refitting)")
    print("  artifact       : %s v%s" % (sidecar.get("model_type"),
                                         sidecar.get("model_version")))
    print("  initialisation : %s" % sidecar.get("initialization"))
    print("  chosen epoch   : %s of %s"
          % (sidecar["selection"]["chosen_epoch"],
             sidecar["selection"]["epochs_run"]))
    print("  fitted on      : %s" % sidecar["training"]["fit_rule"])

    rows = SM.load_manifest(args.manifest)
    cache = VC.ensure_cache(rows=rows, images_dir=args.images)

    # The pixels scored here must be the pixels fitted on. The cache hash is
    # the only thing that can actually show that.
    trained_pixels = sidecar["training"].get("pixel_cache_sha256")
    same_pixels = cache["pixel_sha256"] == trained_pixels

    import train_visual as TV                                 # noqa: E402

    views, scored = {}, {}
    for split in EVAL_SPLITS:
        view = VC.split_view(cache, split)
        views[split] = view
        scored[split] = TV.score_rows(model, cache, view["indices"])
        print("  scored %-16s %d" % (split, view["n"]))

    val_genuine = [p for p, lab in zip(scored["val"], views["val"]["y"])
                   if lab == 0]
    val_thresholds = {"fpr_%.2f" % f: threshold_at_fpr(val_genuine, f)
                      for f in FPR_TARGETS}

    results = {
        split: evaluate_split(split, views[split], scored[split],
                              val_thresholds=None if split == "val"
                              else val_thresholds)
        for split in EVAL_SPLITS
    }

    classifier_prior = _prior(CLASSIFIER_RESULTS)
    anomaly_prior = _prior(ANOMALY_RESULTS)

    import corpus_matrix as CM                                # noqa: E402
    fingerprint = CM.manifest_fingerprint(rows)

    report = {
        "report_version": "1.0.0",
        "generated_at_utc": _now(),
        "purpose": ("EfficientNet-B0 visual forgery detector over certificate "
                    "pixels; no threshold chosen, no fusion built"),
        "model": {
            "model_type": sidecar.get("model_type"),
            "initialization": sidecar.get("initialization"),
            "imagenet_checkpoint": sidecar.get("imagenet_checkpoint"),
            "model_version": sidecar.get("model_version"),
            "trained_at": sidecar.get("trained_at"),
            "artifact_sha256": sidecar.get("artifact_sha256"),
            "hyperparameters": sidecar.get("hyperparameters"),
            "random_seed": sidecar.get("random_seed"),
            "selection": sidecar.get("selection"),
            "determinism": sidecar.get("determinism"),
            "score_direction": VIS.SCORE_DIRECTION,
            "fit_rule": sidecar["training"]["fit_rule"],
            "class_counts": sidecar["training"]["class_counts"],
            "input_contract": sidecar.get("input_contract"),
            "known_limitations": sidecar.get("known_limitations"),
        },
        "identity": {
            "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
            "feature_schema_fingerprint": S.schema_fingerprint(),
            "model_view": VIS.MODEL_VIEW,
            "model_view_version": V.MODEL_VIEW_VERSION,
            "model_view_fingerprint": V.model_view_fingerprint(VIS.MODEL_VIEW),
            "model_view_feature_count": len(V.feature_names(VIS.MODEL_VIEW)),
            "tabular_features_consumed": 0,
            "preprocessing_fingerprint": VIS.preprocessing_fingerprint(),
            "pixel_cache_sha256": cache["pixel_sha256"],
            "training_pixel_cache_sha256": trained_pixels,
            "scored_identical_pixels": same_pixels,
            "evaluation_manifest_fingerprint": fingerprint,
            "training_manifest_fingerprint":
                sidecar["training"]["manifest_fingerprint"],
            "evaluated_on_training_corpus":
                fingerprint == sidecar["training"]["manifest_fingerprint"],
        },
        "leakage_checks": sidecar.get("leakage_checks"),
        "leakage_clean": sidecar.get("leakage_clean"),
        "fpr_targets": list(FPR_TARGETS),
        "val_calibrated_thresholds": val_thresholds,
        "min_observations": MIN_OBSERVATIONS,
        "splits": results,
        "comparison_to_classifier_baseline": classifier_prior,
        "comparison_to_anomaly_baseline": anomaly_prior,
        "per_manipulation_comparison": complementarity(results, classifier_prior),
        "caveats": [
            "Input is 224px; a certificate renders at 800-1500px. Manipulations "
            "whose only evidence is the meaning of a glyph are below this "
            "model's resolution and a low score is not evidence of "
            "authenticity.",
            "Every forgery came from this project's own generator; the traces "
            "learned are that generator's traces. Upper bound, not estimate.",
            "test and unseen_template are reported separately and must not be "
            "pooled.",
            "train figures are IN-SAMPLE and are a sanity reference only.",
            "No production threshold has been chosen; outputs are uncalibrated.",
            "No fusion has been built. The side-by-side per-manipulation table "
            "states where each model has signal; it is not a combined score.",
        ],
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")

    print("")
    print("  scored identical pixels to training: %s" % same_pixels)
    print("")
    print("  %-16s %6s %8s %8s %9s %9s" % ("split", "n", "ROC-AUC", "PR-AUC",
                                           "genuine mu", "forged mu"))
    for split in EVAL_SPLITS:
        r = results[split]
        print("  %-16s %6d %8.4f %8.4f %9.4f %9.4f%s"
              % (split, r["n"], r["roc_auc"], r["pr_auc"],
                 r["probability_distribution"]["genuine"]["mean"],
                 r["probability_distribution"]["forged"]["mean"],
                 "  (in-sample)" if r["in_sample"] else ""))

    print("")
    print("  at p >= 0.50:")
    print("  %-16s %10s %8s %8s %8s" % ("split", "precision", "recall", "F1", "FPR"))
    for split in ("val", "test", "unseen_template"):
        m = results[split]["at_p50"]
        print("  %-16s %10s %8s %8s %8s"
              % (split,
                 "-" if m["precision"] is None else "%.4f" % m["precision"],
                 "-" if m["recall"] is None else "%.4f" % m["recall"],
                 "-" if m["f1"] is None else "%.4f" % m["f1"],
                 "-" if m["fpr"] is None else "%.4f" % m["fpr"]))

    print("")
    print("  recall at validation-calibrated thresholds:")
    print("  %-16s %10s %10s %10s" % ("split", "FPR 1%", "FPR 5%", "FPR 10%"))
    for split in ("test", "unseen_template"):
        cal = results[split]["operating_points_val_calibrated"]
        print("  %-16s %10.3f %10.3f %10.3f"
              % (split, *[cal["fpr_%.2f" % f]["recall"] for f in FPR_TARGETS]))

    if classifier_prior:
        print("")
        print("  three models, identical splits and corpus:")
        print("  %-16s %22s %22s" % ("split", "ROC-AUC  IF / XGB / CNN",
                                     "PR-AUC   IF / XGB / CNN"))
        for split in ("test", "unseen_template"):
            x = classifier_prior["splits"][split]
            a = (anomaly_prior or {}).get("splits", {}).get(split, {})
            c = results[split]
            print("  %-16s %7.4f %7.4f %6.4f   %7.4f %7.4f %6.4f"
                  % (split, a.get("roc_auc", float("nan")), x["roc_auc"],
                     c["roc_auc"], a.get("pr_auc", float("nan")), x["pr_auc"],
                     c["pr_auc"]))

        print("")
        print("  per-manipulation flagged rate at each model's val 5%% FPR "
              "(test split):")
        print("  %-34s %6s %9s %9s" % ("manipulation", "n", "XGBoost", "CNN"))
        table = report["per_manipulation_comparison"]["test"]
        for key, row in sorted(table.items(),
                               key=lambda kv: (kv[1]["label"] or 0, kv[0])):
            print("  %-34s %6s %9s %9s"
                  % (key, row["n"],
                     "-" if row["xgboost"] is None else "%.3f" % row["xgboost"],
                     "-" if row["efficientnet_b0"] is None
                     else "%.3f" % row["efficientnet_b0"]))

    print("\n  wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
