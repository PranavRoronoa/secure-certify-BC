#!/usr/bin/env python
"""Evaluate the fusion against all three base models. Fits nothing.

    ml/.venv/Scripts/python.exe ml/eval_fusion.py

Loads the fusion artifact through the loader production would use - which
re-verifies the SHA-256 of all three base artifacts - and scores validation,
test and unseen_template.

ALL FOUR MODELS ARE SCORED FROM ONE SOURCE
------------------------------------------
Every number in this report, for every model, comes from the same
`base_scores` cache: identical rows, identical order, identical artifacts. The
earlier phase reports are cross-checked against it and any disagreement is
printed, but they are not the source. Four models compared across four
separately-assembled matrices would differ for reasons no metric could
attribute.

THE QUESTION THIS REPORT EXISTS TO ANSWER
-----------------------------------------
Not "is the fused AUC higher" - averaging three scores usually raises an AUC a
little, and that alone is not worth a stage. The question is whether fusion
recovers the classes each base model is blind to: partial_replacement and
copy_paste_region, which only the CNN sees, and date/name/id/certificate-number
alterations, which only XGBoost sees. A fusion that improves the average while
losing XGBoost's 0.909 recall on date_alteration has made the system worse at
the thing it was already good at, and the per-manipulation table is where that
shows up.

THRESHOLD TRANSFER IS MEASURED, NEVER ASSUMED
---------------------------------------------
Phase 2C found the visual model's validation thresholds landing at 3.6x their
intended false-positive rate on test. So every fixed-FPR row here reports the
REALIZED false-positive rate beside the target, and the artifact's
`production_safe` flag is written from that measurement rather than from hope.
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

import base_scores as BS                                       # noqa: E402
import corpus_matrix as CM                                     # noqa: E402
import smoke_test as SM                                        # noqa: E402
from securecertify_ml import fusion as FU                      # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(ML_DIR, "data", "results")

PRIOR_REPORTS = {
    "xgboost": os.path.join(RESULTS_DIR, "classifier_baseline.json"),
    "efficientnet_b0": os.path.join(RESULTS_DIR, "visual_baseline.json"),
    "isolation_forest": os.path.join(RESULTS_DIR, "anomaly_baseline.json"),
}

EVAL_SPLITS = ("train", "val", "test", "unseen_template")
REPORT_SPLITS = ("test", "unseen_template")
FPR_TARGETS = (0.01, 0.05, 0.10)
MIN_OBSERVATIONS = 30

MODELS = tuple(FU.FUSION_INPUTS) + ("fusion",)

# The classes each base model is blind to, named in the phase brief. These are
# the ones fusion has to improve to be worth anything.
COMPLEMENTARY = (
    "partial_replacement",
    "copy_paste_region",
    "date_alteration",
    "name_alteration",
    "id_alteration",
    "certificate_number_alteration",
    "grade_alteration",
)

# How much realized FPR may exceed its target before the threshold is called
# non-transferring. Twice the target is already a large miss; this is a
# generous bar and it is still failed below.
TRANSFER_TOLERANCE = 2.0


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


def confusion(y, scores, threshold):
    tp = fp = tn = fn = 0
    for label, s in zip(y, scores):
        flagged = s >= threshold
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


def evaluate(name, rows, scores, val_thresholds=None):
    from sklearn.metrics import average_precision_score, roc_auc_score

    y = [r["label"] for r in rows]
    genuine = [s for s, lab in zip(scores, y) if lab == 0]
    forged = [s for s, lab in zip(scores, y) if lab == 1]

    auc = ap = None
    if len(set(y)) > 1:
        auc = float(roc_auc_score(y, scores))
        ap = float(average_precision_score(y, scores))

    self_ref, val_cal = {}, {}
    for fpr in FPR_TARGETS:
        key = "fpr_%.2f" % fpr
        self_ref[key] = dict(
            confusion(y, scores, threshold_at_fpr(genuine, fpr)),
            target_fpr=fpr,
            note="threshold from this split's own genuine scores; optimistic")
        if val_thresholds:
            block = confusion(y, scores, val_thresholds[key])
            realized = block["fpr"]
            val_cal[key] = dict(
                block,
                target_fpr=fpr,
                realized_fpr=realized,
                fpr_ratio=(realized / fpr) if (realized is not None and fpr)
                else None,
                transferred=(realized is not None
                             and realized <= fpr * TRANSFER_TOLERANCE),
                note="threshold calibrated on the validation split")

    by_manip = collections.defaultdict(list)
    by_severity = collections.defaultdict(list)
    for meta, s in zip(rows, scores):
        by_manip[meta["manipulation_type"]].append(s)
        if meta["label"] == 1:
            by_severity[meta["tamper_severity"]].append(s)

    reference = (val_thresholds or {}).get("fpr_0.05") \
        if val_thresholds else threshold_at_fpr(genuine, 0.05)

    manip = {}
    for key, values in sorted(by_manip.items()):
        is_genuine = key in ("none", "benign_recompression")
        manip[key] = {
            "label": 0 if is_genuine else 1,
            "score": describe(values),
            "flagged_rate_at_reference": rate_at(values, reference),
            "reference_meaning": "false-positive rate" if is_genuine else "recall",
        }

    severity = {
        key: {"score": describe(values),
              "recall_at_reference": rate_at(values, reference)}
        for key, values in sorted(by_severity.items())
    }

    # The two genuine sub-populations, reported against each other. A model
    # that flags recompressed-but-honest documents far more often than
    # untouched ones has learned the delivery channel, not the document.
    none_rate = manip.get("none", {}).get("flagged_rate_at_reference")
    benign_rate = manip.get("benign_recompression", {}).get(
        "flagged_rate_at_reference")

    return {
        "model": name,
        "n": len(rows),
        "genuine": len(genuine),
        "forged": len(forged),
        "roc_auc": auc,
        "pr_auc": ap,
        "score_distribution": {
            "all": describe(list(scores)),
            "genuine": describe(genuine),
            "forged": describe(forged),
        },
        "operating_points_self_referential": self_ref,
        "operating_points_val_calibrated": val_cal or None,
        "reference_threshold": reference,
        "by_manipulation": manip,
        "by_severity": severity,
        "genuine_vs_benign_recompression": {
            "none_flagged_rate": none_rate,
            "benign_recompression_flagged_rate": benign_rate,
            "difference": (None if (none_rate is None or benign_rate is None)
                           else benign_rate - none_rate),
            "note": ("both are label 0; a large positive difference means the "
                     "model is keying on recompression rather than on content"),
        },
    }


def prior_consistency(results):
    """Cross-check this report's base numbers against the earlier phases'.

    Not used as a source. If a number here disagrees with the number the base
    model's own phase reported, that is a fact worth surfacing rather than
    quietly resolving in favour of whichever ran last.
    """
    out = {}
    for name, path in PRIOR_REPORTS.items():
        if not os.path.exists(path):
            out[name] = {"available": False}
            continue
        with open(path, "r", encoding="utf-8") as fh:
            prior = json.load(fh)
        rows = {}
        for split in REPORT_SPLITS:
            block = prior["splits"].get(split) or {}
            here = results[split][name]
            rows[split] = {
                "prior_roc_auc": block.get("roc_auc"),
                "recomputed_roc_auc": here["roc_auc"],
                "roc_auc_delta": (None if block.get("roc_auc") is None
                                  else here["roc_auc"] - block["roc_auc"]),
                "prior_pr_auc": block.get("pr_auc"),
                "recomputed_pr_auc": here["pr_auc"],
                "pr_auc_delta": (None if block.get("pr_auc") is None
                                 else here["pr_auc"] - block["pr_auc"]),
            }
        out[name] = {"available": True,
                     "source": os.path.basename(path), "splits": rows}
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default=CM.DEFAULT_MANIFEST)
    ap.add_argument("--images", default=CM.DEFAULT_IMAGES)
    ap.add_argument("--out", default=os.path.join(RESULTS_DIR,
                                                  "fusion_baseline.json"))
    ap.add_argument("--no-artifact-update", action="store_true")
    args = ap.parse_args(argv)

    model, sidecar = FU.load(force=True)
    print("SecureCertify - fusion evaluation (nothing is fitted)")
    print("  fusion         : %s v%s" % (sidecar.get("model_type"),
                                         sidecar.get("model_version")))
    print("  calibration    : %s on %s" % (sidecar.get("calibration_method"),
                                           sidecar.get("calibration_split")))
    print("  weights        : %s" % model["weights"])
    print("  threshold      : %.6f (validation %.0f%% FPR)"
          % (model["threshold"],
             sidecar["operating_point"]["target_fpr"] * 100))

    rows_all = SM.load_manifest(args.manifest)
    scored = BS.ensure(rows=rows_all, images=args.images)

    # The fusion must be evaluated against the same base outputs it was
    # calibrated on. The cache fingerprint pins the artifacts; this pins the run.
    same_cache = (scored["cache_fingerprint"]
                  == sidecar["training"]["base_score_cache_fingerprint"])

    results = {}
    for split in EVAL_SPLITS:
        rows = BS.split_rows(scored, split)
        X, _y = BS.matrix(rows)
        per_model = {name: [row[i] for row in X]
                     for i, name in enumerate(FU.FUSION_INPUTS)}
        per_model["fusion"] = FU.predict_matrix(X, model=model)
        results[split] = {"_rows": rows, "_scores": per_model}

    # Each model gets thresholds calibrated on ITS OWN validation scores. A
    # single shared threshold across four differently-scaled scores would be
    # meaningless.
    val_rows = results["val"]["_rows"]
    val_thresholds = {}
    for name in MODELS:
        genuine = [s for s, r in zip(results["val"]["_scores"][name], val_rows)
                   if r["label"] == 0]
        val_thresholds[name] = {"fpr_%.2f" % f: threshold_at_fpr(genuine, f)
                                for f in FPR_TARGETS}

    evaluated = {}
    for split in EVAL_SPLITS:
        rows = results[split]["_rows"]
        evaluated[split] = {
            name: evaluate(name, rows, results[split]["_scores"][name],
                           val_thresholds=None if split == "val"
                           else val_thresholds[name])
            for name in MODELS
        }

    # --- threshold transfer ------------------------------------------------
    transfer = {}
    for split in REPORT_SPLITS:
        transfer[split] = {}
        for name in MODELS:
            cal = evaluated[split][name]["operating_points_val_calibrated"]
            transfer[split][name] = {
                key: {"target_fpr": cal[key]["target_fpr"],
                      "realized_fpr": cal[key]["realized_fpr"],
                      "ratio": cal[key]["fpr_ratio"],
                      "recall": cal[key]["recall"],
                      "transferred": cal[key]["transferred"]}
                for key in sorted(cal)
            }

    operating_key = "fpr_%.2f" % sidecar["operating_point"]["target_fpr"]
    fusion_transfer = {s: transfer[s]["fusion"][operating_key]
                       for s in REPORT_SPLITS}
    transfer_ok = all(b["transferred"] for b in fusion_transfer.values())

    # The artifact was written with this unknown - it could not be known before
    # test was scored. Fill it in here so the report and the artifact cannot
    # disagree about the one fact that governs whether the threshold is usable.
    operating_point = dict(sidecar["operating_point"])
    operating_point["production_safe"] = bool(transfer_ok)
    operating_point["measured_transfer"] = fusion_transfer

    # --- complementary weaknesses -----------------------------------------
    complementary = {}
    for split in REPORT_SPLITS:
        table = {}
        for key in COMPLEMENTARY:
            entry = {}
            for name in MODELS:
                block = evaluated[split][name]["by_manipulation"].get(key)
                entry[name] = None if block is None else block[
                    "flagged_rate_at_reference"]
            block = evaluated[split]["fusion"]["by_manipulation"].get(key)
            entry["n"] = None if block is None else block["score"]["n"]
            best_base = max(FU.FUSION_INPUTS,
                            key=lambda n: (entry[n] if entry[n] is not None
                                           else -1.0))
            entry["best_base"] = best_base
            entry["best_base_rate"] = entry[best_base]
            entry["fusion_minus_best_base"] = (
                None if (entry["fusion"] is None or entry[best_base] is None)
                else entry["fusion"] - entry[best_base])
            entry["fusion_beats_every_base"] = (
                entry["fusion"] is not None
                and all(entry["fusion"] >= (entry[n] or 0.0)
                        for n in FU.FUSION_INPUTS))
            table[key] = entry
        complementary[split] = table

    report = {
        "report_version": "1.0.0",
        "generated_at_utc": _now(),
        "purpose": ("first controlled evidence-fusion experiment over three "
                    "frozen base models; no base model retrained"),
        "fusion": {
            "model_type": sidecar.get("model_type"),
            "model_version": sidecar.get("model_version"),
            "trained_at": sidecar.get("trained_at"),
            "artifact_sha256": sidecar.get("artifact_sha256"),
            "fusion_fingerprint": sidecar.get("fusion_fingerprint"),
            "calibration_method": sidecar.get("calibration_method"),
            "calibration_description": sidecar.get("calibration_description"),
            "calibration_split": sidecar.get("calibration_split"),
            "calibration_parameters": sidecar.get("calibration_parameters"),
            "calibration_settings": sidecar.get("calibration_settings"),
            "calibration_deterministic": sidecar.get("calibration_deterministic"),
            "fusion_method": sidecar.get("fusion_method"),
            "weights": sidecar.get("weights"),
            "weight_search": sidecar.get("weight_search"),
            "operating_point": operating_point,
            "inputs": sidecar.get("inputs"),
            "input_contract": sidecar.get("input_contract"),
            "known_limitations": sidecar.get("known_limitations"),
        },
        "identity": {
            "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
            "feature_schema_fingerprint": S.schema_fingerprint(),
            "manifest_fingerprint": CM.manifest_fingerprint(rows_all),
            "base_score_cache_fingerprint": scored["cache_fingerprint"],
            "calibrated_on_same_base_scores": same_cache,
            "base_models": sidecar.get("base_models"),
            "base_models_retrained": False,
        },
        "fpr_targets": list(FPR_TARGETS),
        "val_calibrated_thresholds": val_thresholds,
        "transfer_tolerance": TRANSFER_TOLERANCE,
        "min_observations": MIN_OBSERVATIONS,
        "splits": {split: {name: evaluated[split][name] for name in MODELS}
                   for split in EVAL_SPLITS},
        "threshold_transfer": transfer,
        "operating_threshold_transferred": transfer_ok,
        "complementary_weaknesses": complementary,
        "prior_report_consistency": prior_consistency(evaluated),
        "caveats": [
            "All four models scored identical rows from one cache; the base "
            "models were loaded, not refitted.",
            "test and unseen_template are reported separately and must not be "
            "pooled.",
            "train figures are IN-SAMPLE for XGBoost and EfficientNet and are "
            "a sanity reference only.",
            "Equal weights were fixed in advance; no weight search was run.",
            "Every forgery came from this project's own generator, in all "
            "three base models. These numbers are an upper bound.",
        ],
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")

    # --- write the measured transfer verdict back into the artifact --------
    #
    # The artifact was written with production_safe unknown, because it could
    # not be known before test was scored. Leaving it null would let a consumer
    # read the threshold without the one fact that governs whether it may be
    # used. This touches only the sidecar's operating_point block; the fusion
    # parameters and their fingerprint are untouched.
    if not args.no_artifact_update:
        meta = FU.sidecar()
        meta["operating_point"]["production_safe"] = bool(transfer_ok)
        meta["operating_point"]["measured_transfer"] = fusion_transfer
        meta["operating_point"]["measured_by"] = "eval_fusion.py"
        meta["operating_point"]["measured_at"] = _now()
        if not transfer_ok:
            meta["operating_point"]["production_safe_note"] = (
                "MEASURED AND FAILED. The validation threshold does not hold "
                "its target false-positive rate on held-out data; see "
                "fusion_baseline.json threshold_transfer. Do not use this "
                "threshold as an operating point without recalibrating on data "
                "from the deployment population.")
        with open(FU.SIDECAR_PATH, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(meta, fh, indent=1)
            fh.write("\n")
        FU.load(force=True)

    # --- printed summary ---------------------------------------------------
    print("  scored the base outputs the fusion was calibrated on: %s"
          % same_cache)

    print("\n  ROC-AUC / PR-AUC by model and split:")
    print("  %-18s %17s %17s %17s" % ("model", "val", "test", "unseen_template"))
    for name in MODELS:
        cells = []
        for split in ("val", "test", "unseen_template"):
            r = evaluated[split][name]
            cells.append("%7.4f %7.4f" % (r["roc_auc"], r["pr_auc"]))
        print("  %-18s %17s %17s %17s" % (name, *cells))

    print("\n  fusion at the validation-chosen threshold (%.6f):"
          % model["threshold"])
    print("  %-16s %6s %8s %8s %8s %8s %s" % ("split", "TP/FP", "precision",
                                              "recall", "F1", "FPR", "cm"))
    for split in REPORT_SPLITS:
        m = confusion([r["label"] for r in results[split]["_rows"]],
                      results[split]["_scores"]["fusion"], model["threshold"])
        cm = m["confusion_matrix"]
        print("  %-16s %6s %8.4f %8.4f %8.4f %8.4f  tp=%d fp=%d tn=%d fn=%d"
              % (split, "%d/%d" % (cm["tp"], cm["fp"]), m["precision"],
                 m["recall"], m["f1"], m["fpr"], cm["tp"], cm["fp"], cm["tn"],
                 cm["fn"]))

    print("\n  threshold transfer - target vs REALIZED false-positive rate:")
    print("  %-16s %-18s %8s %10s %7s %8s %s"
          % ("split", "model", "target", "realized", "ratio", "recall", "ok"))
    for split in REPORT_SPLITS:
        for name in MODELS:
            for key in ("fpr_0.01", "fpr_0.05", "fpr_0.10"):
                b = transfer[split][name][key]
                print("  %-16s %-18s %8.2f %10.4f %7.1fx %8.4f %s"
                      % (split, name, b["target_fpr"], b["realized_fpr"],
                         b["ratio"], b["recall"],
                         "yes" if b["transferred"] else "NO"))

    print("\n  complementary weaknesses - flagged rate at each model's own "
          "val 5%% FPR threshold:")
    for split in REPORT_SPLITS:
        print("  --- %s ---" % split)
        print("  %-32s %5s %9s %9s %9s %9s %s"
              % ("manipulation", "n", "IF", "XGB", "CNN", "FUSION", "vs best"))
        for key in COMPLEMENTARY:
            e = complementary[split][key]

            def cell(v):
                return "-" if v is None else "%.3f" % v

            print("  %-32s %5s %9s %9s %9s %9s %+.3f"
                  % (key, e["n"], cell(e["isolation_forest"]),
                     cell(e["xgboost"]), cell(e["efficientnet_b0"]),
                     cell(e["fusion"]), e["fusion_minus_best_base"]))

    print("\n  genuine vs benign_recompression (fusion, at reference):")
    for split in REPORT_SPLITS:
        g = evaluated[split]["fusion"]["genuine_vs_benign_recompression"]
        print("    %-16s none %.3f | benign_recompression %.3f | diff %+.3f"
              % (split, g["none_flagged_rate"],
                 g["benign_recompression_flagged_rate"], g["difference"]))

    print("\n  per-severity recall (fusion, at reference):")
    for split in REPORT_SPLITS:
        sev = evaluated[split]["fusion"]["by_severity"]
        print("    %-16s %s" % (split, "  ".join(
            "%s %.3f (n=%d)" % (k, v["recall_at_reference"], v["score"]["n"])
            for k, v in sev.items())))

    print("\n  operating threshold transferred to held-out data: %s"
          % ("YES" if transfer_ok else "NO - not production-safe"))

    consistency = report["prior_report_consistency"]
    drift = [(n, s, b["roc_auc_delta"])
             for n, blk in consistency.items() if blk.get("available")
             for s, b in blk["splits"].items()
             if b["roc_auc_delta"] is not None and abs(b["roc_auc_delta"]) > 1e-9]
    print("  base numbers reproduce the earlier phase reports: %s"
          % ("yes" if not drift else "NO -> %s" % drift))

    print("\n  wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
