#!/usr/bin/env python
"""Evaluate the fitted XGBoost classifier. Loads the artifact; never fits.

    ml/.venv/Scripts/python.exe ml/eval_classifier.py

No estimator is constructed in this file. It loads what train_classifier.py
wrote, through the loader production would use - which verifies the canonical
schema fingerprint and the model-view fingerprint first - and scores
validation, test and unseen_template with it.

WHAT THE NUMBERS MEAN
---------------------
Unlike the anomaly stage, this model was shown labels, so ROC-AUC and PR-AUC
are measuring what they normally measure. The catch is different and larger:
every forgery it learned from came from this project's own generator. The
features that separate the classes are substantially the features that
generator was told to disturb, and a real forger does not read tamper.py. So
these numbers are an UPPER BOUND on real-world behaviour, not an estimate of
it.

TEST vs UNSEEN_TEMPLATE
-----------------------
Reported separately, never pooled. `test` holds 7 template families and
`unseen_template` holds 10, and neither appears in training - but the split
rule that produced them differs, and the honest generalisation question is what
happens on a layout deliberately held out. The gap between the two columns is
the most informative number in this report.

THRESHOLDS
----------
No production threshold is chosen. Three reference operating points are
reported: the conventional p >= 0.5, and thresholds calibrated on the
VALIDATION split to hit target false-positive rates, applied unchanged to test
and unseen_template. A threshold taken from the split it is then measured on is
also shown, clearly labelled, because it is the number people quote and it is
optimistic by construction.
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

import corpus_matrix as CM                                     # noqa: E402
import smoke_test as SM                                        # noqa: E402
from securecertify_ml import classifier as C                   # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(ML_DIR, "data", "results")
ANOMALY_RESULTS = os.path.join(RESULTS_DIR, "anomaly_baseline.json")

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


def evaluate_split(name, data, proba, val_thresholds=None):
    from sklearn.metrics import average_precision_score, roc_auc_score

    y = data["y"]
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
    for meta, p in zip(data["rows"], proba):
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
        "n": data["n_samples"],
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


def anomaly_comparison():
    """Phase 2A's headline numbers, read from its own report.

    Read rather than recomputed, and the Isolation Forest is not re-run or
    re-tuned here. The comparison is between two models on identical splits of
    an identical corpus, which is the only way it means anything.
    """
    if not os.path.exists(ANOMALY_RESULTS):
        return None
    with open(ANOMALY_RESULTS, "r", encoding="utf-8") as fh:
        prior = json.load(fh)
    out = {}
    for split in EVAL_SPLITS:
        block = prior["splits"].get(split)
        if not block:
            continue
        cal = block.get("operating_points_val_calibrated") or {}
        self_ref = block.get("operating_points_self_referential") or {}
        out[split] = {
            "roc_auc": block["roc_auc"],
            "pr_auc": block["pr_auc"],
            "recall_at_val_fpr_0.05": (cal.get("fpr_0.05") or {}).get("recall"),
            "recall_at_self_fpr_0.05": (self_ref.get("fpr_0.05") or {}).get("recall"),
        }
    return {
        "source": os.path.basename(ANOMALY_RESULTS),
        "model_type": prior["model"]["model_type"],
        "fit_rule": prior["model"]["fit_rule"],
        "splits": out,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default=CM.DEFAULT_MANIFEST)
    ap.add_argument("--images", default=CM.DEFAULT_IMAGES)
    ap.add_argument("--out", default=os.path.join(RESULTS_DIR,
                                                  "classifier_baseline.json"))
    args = ap.parse_args(argv)

    model, sidecar = C.load(force=True)
    print("SecureCertify - XGBoost evaluation (no refitting)")
    print("  artifact       : %s v%s" % (sidecar.get("model_type"),
                                         sidecar.get("model_version")))
    print("  chosen params  : %s" % sidecar["selection"]["chosen"])
    print("  fitted on      : %s" % sidecar["training"]["fit_rule"])

    rows = SM.load_manifest(args.manifest)
    ocr_by_id = SM.load_ocr(CM.ocr_shards())
    fingerprint = CM.manifest_fingerprint(rows)
    trained_on = sidecar["training"]["manifest_fingerprint"]

    matrices, scored = {}, {}
    for split in EVAL_SPLITS:
        data = CM.build(C.MODEL_VIEW, rows=rows, ocr_by_id=ocr_by_id,
                        images=args.images, splits=(split,))
        matrices[split] = data
        scored[split] = C.predict_matrix(data["X"])

    val_genuine = [p for p, lab in zip(scored["val"], matrices["val"]["y"])
                   if lab == 0]
    val_thresholds = {"fpr_%.2f" % f: threshold_at_fpr(val_genuine, f)
                      for f in FPR_TARGETS}

    results = {
        split: evaluate_split(split, matrices[split], scored[split],
                              val_thresholds=None if split == "val"
                              else val_thresholds)
        for split in EVAL_SPLITS
    }

    # Importance is read off the saved artifact, not recomputed, so the report
    # describes the model that exists rather than one fitted in passing.
    importance = sidecar.get("feature_importance", {})
    ranked = sorted(importance.get("gain", {}).items(), key=lambda kv: -kv[1])

    report = {
        "report_version": "1.0.0",
        "generated_at_utc": _now(),
        "purpose": ("XGBoost supervised baseline over the 45-feature fusion "
                    "model view; no threshold chosen, no fusion built"),
        "model": {
            "model_type": sidecar.get("model_type"),
            "model_version": sidecar.get("model_version"),
            "trained_at": sidecar.get("trained_at"),
            "artifact_sha256": sidecar.get("artifact_sha256"),
            "hyperparameters": sidecar.get("hyperparameters"),
            "random_seed": sidecar.get("random_seed"),
            "selection": sidecar.get("selection"),
            "score_direction": C.SCORE_DIRECTION,
            "fit_rule": sidecar["training"]["fit_rule"],
            "class_counts": sidecar["training"]["class_counts"],
            "known_limitations": sidecar.get("known_limitations"),
        },
        "identity": {
            "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
            "feature_schema_fingerprint": S.schema_fingerprint(),
            "model_view": C.MODEL_VIEW,
            "model_view_version": V.MODEL_VIEW_VERSION,
            "model_view_fingerprint": V.model_view_fingerprint(C.MODEL_VIEW),
            "model_view_feature_count": len(V.feature_names(C.MODEL_VIEW)),
            "evaluation_manifest_fingerprint": fingerprint,
            "training_manifest_fingerprint": trained_on,
            "evaluated_on_training_corpus": fingerprint == trained_on,
        },
        "fpr_targets": list(FPR_TARGETS),
        "val_calibrated_thresholds": val_thresholds,
        "min_observations": MIN_OBSERVATIONS,
        "splits": results,
        "feature_importance": {
            "method": "xgboost gain (also recorded: weight, cover)",
            "note": ("Importance describes which features the model SPLIT on, "
                     "not what causes forgery. A feature can rank high because "
                     "the generator disturbs it, which is a fact about the "
                     "corpus rather than about certificates."),
            "top_by_gain": [{"feature": n, "gain": v} for n, v in ranked[:15]],
            "features_never_used": [
                n for n in V.feature_names(C.MODEL_VIEW)
                if n not in importance.get("gain", {})
            ],
            "all": importance,
        },
        "comparison_to_anomaly_baseline": anomaly_comparison(),
        "caveats": [
            "Every forgery in training came from this project's own generator; "
            "the separating features are largely the ones it was told to "
            "disturb. These numbers are an upper bound on real forgeries.",
            "test and unseen_template are reported separately and must not be "
            "pooled.",
            "train figures are IN-SAMPLE and are a sanity reference only.",
            "No production threshold has been chosen.",
            "visual_cnn_score and anomaly_iforest_score were left missing; no "
            "fusion has been built.",
        ],
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")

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
        print("  %-16s %10.4f %8.4f %8.4f %8.4f"
              % (split, m["precision"], m["recall"], m["f1"], m["fpr"]))

    print("")
    print("  recall at validation-calibrated thresholds:")
    print("  %-16s %10s %10s %10s" % ("split", "FPR 1%", "FPR 5%", "FPR 10%"))
    for split in ("test", "unseen_template"):
        cal = results[split]["operating_points_val_calibrated"]
        print("  %-16s %10.3f %10.3f %10.3f"
              % (split, *[cal["fpr_%.2f" % f]["recall"] for f in FPR_TARGETS]))

    prior = report["comparison_to_anomaly_baseline"]
    if prior:
        print("")
        print("  vs Phase 2A Isolation Forest (same splits, same corpus):")
        print("  %-16s %18s %18s" % ("split", "ROC-AUC IF -> XGB",
                                     "PR-AUC IF -> XGB"))
        for split in ("test", "unseen_template"):
            a = prior["splits"][split]
            b = results[split]
            print("  %-16s %8.4f -> %-7.4f %8.4f -> %-7.4f"
                  % (split, a["roc_auc"], b["roc_auc"], a["pr_auc"], b["pr_auc"]))

    print("\n  wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
