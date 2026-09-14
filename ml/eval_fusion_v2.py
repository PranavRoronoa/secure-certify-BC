#!/usr/bin/env python
"""Phase 2H evaluation: weighted fusion and its ablations vs frozen XGBoost.

    ml/.venv/Scripts/python.exe ml/eval_fusion_v2.py

Fits nothing. Loads the artifact `train_fusion_v2.py` wrote, re-verifies the
SHA-256 of all three base models, and scores validation, test and
unseen_template.

THE ABLATIONS ARE REPORTED ON HELD-OUT DATA, BUT NOT USED TO CHOOSE
------------------------------------------------------------------
All six arms are scored on test and unseen_template, because the phase asks
what each model contributes and that question cannot be answered on validation
alone. The arm that ships was already fixed by `train_fusion_v2.py` using
validation only, and nothing here can change it - the artifact is on disk. The
ablation table is a measurement of contribution, not a menu.

Each arm carries its OWN validation-calibrated thresholds. A single shared
threshold across six differently-scaled blends would compare nothing.

THE QUESTION
------------
Does fusion beat the frozen Phase 2B XGBoost on `unseen_template` - the split
held out by whole template family, and the only one that asks whether anything
generalises - and if so, which model supplies the gain.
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
import train_fusion_v2 as TF2                                  # noqa: E402
from securecertify_ml import fusion as FU                      # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(ML_DIR, "data", "results")

EVAL_SPLITS = ("val", "test", "unseen_template")
REPORT_SPLITS = ("test", "unseen_template")
FPR_TARGETS = (0.01, 0.05, 0.10)
MIN_OBSERVATIONS = 30

# How much unseen_template PR-AUC must improve over frozen XGBoost to count as
# material rather than noise on 1,200 rows. Fixed in advance, and the same bar
# Phase 2G used so the two phases are comparable.
MATERIAL_GAIN = 0.02

TRANSFER_TOLERANCE = 2.0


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
    return {"threshold": threshold,
            "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "precision": precision, "recall": recall, "f1": f1,
            "fpr": fp / float(fp + tn) if (fp + tn) else None,
            "accuracy": (tp + tn) / float(tp + fp + tn + fn)}


def rate_at(scores, threshold):
    if threshold is None or not scores:
        return None
    return sum(1 for s in scores if s >= threshold) / float(len(scores))


def evaluate(rows, scores, val_thresholds=None):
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
            confusion(y, scores, TF2.threshold_at_fpr(genuine, fpr)),
            target_fpr=fpr)
        if val_thresholds:
            block = confusion(y, scores, val_thresholds[key])
            realized = block["fpr"]
            val_cal[key] = dict(block, target_fpr=fpr, realized_fpr=realized,
                                fpr_ratio=(realized / fpr) if fpr else None,
                                transferred=(realized is not None
                                             and realized <= fpr * TRANSFER_TOLERANCE))

    by_manip = collections.defaultdict(list)
    by_severity = collections.defaultdict(list)
    for meta, s in zip(rows, scores):
        by_manip[meta["manipulation_type"]].append(s)
        if meta["label"] == 1:
            by_severity[meta["tamper_severity"]].append(s)

    reference = ((val_thresholds or {}).get("fpr_0.05") if val_thresholds
                 else TF2.threshold_at_fpr(genuine, 0.05))

    manip = {}
    for key, values in sorted(by_manip.items()):
        is_genuine = key in ("none", "benign_recompression")
        manip[key] = {"label": 0 if is_genuine else 1,
                      "score": describe(values),
                      "flagged_rate_at_reference": rate_at(values, reference),
                      "reference_meaning": ("false-positive rate" if is_genuine
                                            else "recall")}

    severity = {k: {"score": describe(v),
                    "recall_at_reference": rate_at(v, reference)}
                for k, v in sorted(by_severity.items())}

    none_rate = manip.get("none", {}).get("flagged_rate_at_reference")
    benign_rate = manip.get("benign_recompression", {}).get(
        "flagged_rate_at_reference")

    return {"n": len(y), "genuine": len(genuine), "forged": len(forged),
            "roc_auc": auc, "pr_auc": ap,
            "score_distribution": {"all": describe(list(scores)),
                                   "genuine": describe(genuine),
                                   "forged": describe(forged)},
            "at_p50": confusion(y, scores, 0.5),
            "operating_points_self_referential": self_ref,
            "operating_points_val_calibrated": val_cal or None,
            "reference_threshold": reference,
            "by_manipulation": manip, "by_severity": severity,
            "genuine_vs_benign_recompression": {
                "none_flagged_rate": none_rate,
                "benign_recompression_flagged_rate": benign_rate,
                "difference": (None if none_rate is None or benign_rate is None
                               else benign_rate - none_rate)}}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=os.path.join(
        RESULTS_DIR, "fusion_v2_comparison.json"))
    args = ap.parse_args(argv)

    with open(TF2.MODEL_PATH, "r", encoding="utf-8") as fh:
        model = json.load(fh)
    with open(TF2.SIDECAR_PATH, "r", encoding="utf-8") as fh:
        sidecar = json.load(fh)

    print("SecureCertify - Phase 2H fusion evaluation (nothing is fitted)")
    print("  selected arm   : %s  weights %s"
          % (sidecar["weight_search"]["selected_arm"],
             {k: round(v, 3) for k, v in model["weights"].items()}))
    print("  calibration    : %s on %s"
          % (model["calibration_method"], sidecar["calibration_split"]))

    rows = SM.load_manifest(CM.DEFAULT_MANIFEST)
    identity = BS.assert_bases_frozen()
    scored = BS.ensure(rows=rows)
    same_cache = (scored["cache_fingerprint"]
                  == sidecar["training"]["base_score_cache_fingerprint"])
    print("  scored the base outputs the fusion was calibrated on: %s"
          % same_cache)

    # Verify the artifact still matches its own parameters and its bases.
    if FU.model_fingerprint(model) != sidecar["fusion_fingerprint"]:
        raise SystemExit("fusion parameters do not match the recorded fingerprint")
    for name in FU.FUSION_INPUTS:
        if identity[name]["artifact_sha256"] != \
                sidecar["base_models"][name]["artifact_sha256"]:
            raise SystemExit("base model %r changed since the fusion was built"
                             % name)

    calibration = model["calibration"]
    by_split = {s: BS.split_rows(scored, s) for s in EVAL_SPLITS}

    def calibrated(rows_):
        X, _y = BS.matrix(rows_)
        return [{n: FU.calibrate(row[i], calibration[n])
                 for i, n in enumerate(FU.FUSION_INPUTS)} for row in X]

    cal_by_split = {s: calibrated(r) for s, r in by_split.items()}

    # --- every arm, on every split -----------------------------------------
    arms = {}
    for label, weights in TF2.WEIGHT_SETS:
        fused = {s: [FU.fuse(c, weights) for c in cal_by_split[s]]
                 for s in EVAL_SPLITS}
        val_genuine = [v for v, r in zip(fused["val"], by_split["val"])
                       if r["label"] == 0]
        thresholds = {"fpr_%.2f" % f: TF2.threshold_at_fpr(val_genuine, f)
                      for f in FPR_TARGETS}
        arms[label] = {
            "weights": dict(weights),
            "active_models": TF2.active_models(weights),
            "n_models": len(TF2.active_models(weights)),
            "val_calibrated_thresholds": thresholds,
            "splits": {s: evaluate(by_split[s], fused[s],
                                   val_thresholds=None if s == "val"
                                   else thresholds)
                       for s in EVAL_SPLITS},
        }

    # `xgb_only` is the frozen Phase 2B model under a monotone Platt curve, so
    # its ROC-AUC and PR-AUC must equal the raw model's exactly. If they do not,
    # the scores are not aligned and nothing below means anything.
    raw_check = {}
    for split in EVAL_SPLITS:
        rows_ = by_split[split]
        X, y = BS.matrix(rows_)
        raw = [row[0] for row in X]          # xgboost column
        from sklearn.metrics import average_precision_score, roc_auc_score
        raw_check[split] = {
            "raw_roc_auc": float(roc_auc_score(y, raw)),
            "arm_roc_auc": arms["xgb_only"]["splits"][split]["roc_auc"],
            "raw_pr_auc": float(average_precision_score(y, raw)),
            "arm_pr_auc": arms["xgb_only"]["splits"][split]["pr_auc"],
        }
        raw_check[split]["matches"] = (
            abs(raw_check[split]["raw_roc_auc"]
                - raw_check[split]["arm_roc_auc"]) < 1e-9
            and abs(raw_check[split]["raw_pr_auc"]
                    - raw_check[split]["arm_pr_auc"]) < 1e-9)

    baseline = arms["xgb_only"]
    selected = sidecar["weight_search"]["selected_arm"]

    # --- deltas against the frozen baseline --------------------------------
    deltas = {}
    for label, arm in arms.items():
        deltas[label] = {}
        for split in REPORT_SPLITS:
            a, b = baseline["splits"][split], arm["splits"][split]
            entry = {"roc_auc_delta": b["roc_auc"] - a["roc_auc"],
                     "pr_auc_delta": b["pr_auc"] - a["pr_auc"]}
            for fpr in FPR_TARGETS:
                key = "fpr_%.2f" % fpr
                entry["recall_delta_at_%s" % key] = (
                    b["operating_points_val_calibrated"][key]["recall"]
                    - a["operating_points_val_calibrated"][key]["recall"])
            deltas[label][split] = entry

    unseen_gain = deltas[selected]["unseen_template"]["pr_auc_delta"]
    best_unseen = max(arms, key=lambda k: arms[k]["splits"]["unseen_template"]["pr_auc"])

    # Which model supplies any gain: compare the two-model arms against
    # xgb_only on unseen_template.
    contribution = {
        "efficientnet_b0": deltas["xgb_cnn"]["unseen_template"]["pr_auc_delta"],
        "isolation_forest": deltas["xgb_iforest"]["unseen_template"]["pr_auc_delta"],
        "both_equal_weight": deltas["equal"]["unseen_template"]["pr_auc_delta"],
    }

    report = {
        "report_version": "1.0.0",
        "generated_at_utc": _now(),
        "purpose": ("Phase 2H: does weighted fusion of the three frozen models "
                    "beat frozen Phase 2B XGBoost on unseen_template?"),
        "identity": {
            "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
            "feature_schema_fingerprint": S.schema_fingerprint(),
            "model_view_version": V.MODEL_VIEW_VERSION,
            "manifest_fingerprint": CM.manifest_fingerprint(rows),
            "base_score_cache_fingerprint": scored["cache_fingerprint"],
            "calibrated_on_same_base_scores": same_cache,
            "material_gain_threshold": MATERIAL_GAIN,
        },
        "fusion_artifact": {
            "artifact_sha256": sidecar["artifact_sha256"],
            "fusion_fingerprint": sidecar["fusion_fingerprint"],
            "model_version": sidecar["model_version"],
            "trained_at": sidecar["trained_at"],
            "selected_arm": selected,
            "weights": model["weights"],
            "calibration_method": sidecar["calibration_method"],
            "calibration_parameters": sidecar["calibration_parameters"],
            "calibration_split": sidecar["calibration_split"],
            "weight_search": sidecar["weight_search"],
            "operating_point": sidecar["operating_point"],
        },
        "base_models": identity,
        "base_models_retrained": False,
        "score_alignment_check": raw_check,
        "arms": arms,
        "deltas_vs_frozen_xgboost": deltas,
        "model_contribution_on_unseen_template": contribution,
        "verdict": {
            "selected_arm": selected,
            "unseen_template_pr_auc_gain_vs_frozen_xgb": unseen_gain,
            "material_gain_threshold": MATERIAL_GAIN,
            "fusion_beats_frozen_xgboost_on_unseen": bool(
                unseen_gain >= MATERIAL_GAIN),
            "best_arm_on_unseen_template": best_unseen,
            "best_arm_unseen_pr_auc":
                arms[best_unseen]["splits"]["unseen_template"]["pr_auc"],
            "frozen_xgb_unseen_pr_auc":
                baseline["splits"]["unseen_template"]["pr_auc"],
        },
        "caveats": [
            "All arms were scored on identical rows from one cache of frozen "
            "base-model outputs; no base model was refitted.",
            "The shipping arm was fixed on validation before any held-out "
            "number was computed; the ablation table measures contribution "
            "and did not select anything.",
            "test and unseen_template are reported separately and never pooled.",
            "Every forgery came from this project's own generator, in all "
            "three base models. These numbers are an upper bound.",
        ],
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")

    # --- printed summary ---------------------------------------------------
    print("  score alignment (xgb_only must equal the raw frozen model): %s"
          % all(v["matches"] for v in raw_check.values()))

    print("")
    print("  ROC-AUC / PR-AUC by arm and split:")
    print("  %-14s %-6s %17s %17s %17s"
          % ("arm", "models", "val", "test", "unseen_template"))
    for label, _w in TF2.WEIGHT_SETS:
        cells = []
        for split in EVAL_SPLITS:
            b = arms[label]["splits"][split]
            cells.append("%7.4f %7.4f" % (b["roc_auc"], b["pr_auc"]))
        print("  %-14s %-6d %17s %17s %17s%s"
              % (label, arms[label]["n_models"], *cells,
                 "   <- selected" if label == selected else ""))

    print("")
    print("  vs frozen Phase 2B XGBoost (xgb_only), PR-AUC delta:")
    print("  %-14s %14s %18s" % ("arm", "test", "unseen_template"))
    for label, _w in TF2.WEIGHT_SETS:
        print("  %-14s %+14.4f %+18.4f"
              % (label, deltas[label]["test"]["pr_auc_delta"],
                 deltas[label]["unseen_template"]["pr_auc_delta"]))

    print("")
    print("  selected arm (%s) at p >= 0.50:" % selected)
    print("  %-16s %10s %8s %8s %8s   %s"
          % ("split", "precision", "recall", "F1", "FPR", "confusion"))
    for split in REPORT_SPLITS:
        m = arms[selected]["splits"][split]["at_p50"]
        c = m["confusion_matrix"]
        print("  %-16s %10.4f %8.4f %8.4f %8.4f   tp=%d fp=%d tn=%d fn=%d"
              % (split, m["precision"], m["recall"], m["f1"], m["fpr"],
                 c["tp"], c["fp"], c["tn"], c["fn"]))

    print("")
    print("  recall at validation-calibrated FPR (target -> realized):")
    print("  %-16s %-14s %8s %10s %8s" % ("split", "arm", "target", "realized",
                                          "recall"))
    for split in REPORT_SPLITS:
        for label in ("xgb_only", selected):
            cal = arms[label]["splits"][split]["operating_points_val_calibrated"]
            for fpr in FPR_TARGETS:
                b = cal["fpr_%.2f" % fpr]
                print("  %-16s %-14s %8.2f %10.4f %8.4f"
                      % (split, label, fpr, b["realized_fpr"], b["recall"]))

    print("")
    print("  per-severity recall (at each arm's val 5%% FPR):")
    for split in REPORT_SPLITS:
        for label in ("xgb_only", selected):
            sev = arms[label]["splits"][split]["by_severity"]
            print("    %-16s %-14s %s" % (split, label, "  ".join(
                "%s %.3f" % (k, v["recall_at_reference"])
                for k, v in sev.items())))

    print("")
    print("  genuine / benign_recompression false-positive rates:")
    for split in REPORT_SPLITS:
        for label in ("xgb_only", selected):
            g = arms[label]["splits"][split]["genuine_vs_benign_recompression"]
            print("    %-16s %-14s none %.3f | benign %.3f | diff %+.3f"
                  % (split, label, g["none_flagged_rate"],
                     g["benign_recompression_flagged_rate"], g["difference"]))

    for split in REPORT_SPLITS:
        print("")
        print("  per-manipulation, %s (flagged rate at each arm's val 5%% FPR):"
              % split)
        print("  %-32s %5s %9s %9s %9s"
              % ("manipulation", "n", "xgb_only", selected, "delta"))
        table = arms["xgb_only"]["splits"][split]["by_manipulation"]
        other = arms[selected]["splits"][split]["by_manipulation"]
        for key in sorted(table, key=lambda k: (table[k]["label"], k)):
            a = table[key]["flagged_rate_at_reference"]
            b = other[key]["flagged_rate_at_reference"]
            print("  %-32s %5d %9.3f %9.3f %+9.3f"
                  % (key, table[key]["score"]["n"], a, b, b - a))

    print("")
    print("  contribution on unseen_template (PR-AUC delta vs xgb_only):")
    for name, value in contribution.items():
        print("    %-20s %+.4f" % (name, value))

    print("")
    print("  best arm on unseen_template: %s (PR-AUC %.4f vs frozen %.4f)"
          % (best_unseen, arms[best_unseen]["splits"]["unseen_template"]["pr_auc"],
             baseline["splits"]["unseen_template"]["pr_auc"]))
    print("  selected arm unseen gain   : %+.4f (material threshold %.2f)"
          % (unseen_gain, MATERIAL_GAIN))
    print("  VERDICT: fusion beats frozen XGBoost on unseen_template: %s"
          % report["verdict"]["fusion_beats_frozen_xgboost_on_unseen"])
    print("\n  wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
