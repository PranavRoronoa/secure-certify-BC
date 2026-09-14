#!/usr/bin/env python
"""Evaluate the fitted Isolation Forest. Loads the artifact; never fits.

    ml/.venv/Scripts/python.exe ml/eval_anomaly.py

There is no estimator constructed in this file. It loads what train_anomaly.py
wrote, through the same loader production would use - which verifies the schema
fingerprint and the model-view fingerprint before handing anything back - and
scores val, test and unseen_template with it.

WHAT THE NUMBERS MEAN, AND WHAT THEY DO NOT
-------------------------------------------
ROC-AUC and PR-AUC need labels, and this model never saw one. They are being
used here to ask "does an unsupervised notion of unusual happen to line up with
forged?", which is a legitimate question and a much weaker claim than "this
model detects fraud". A model fitted only on genuine documents has no concept
of the positive class; any ranking ability it shows is a side effect of
forgeries being unusual, and it will not transfer to a forgery that is not.

THRESHOLDS
----------
No production threshold is chosen here. Two reference operating points are
reported, and the difference between them matters:

  * SELF-REFERENTIAL - the threshold is taken from the same split it is then
    measured on. Optimistic by construction, and reported only because it is
    the number people quote. Labelled as such everywhere it appears.

  * VAL-CALIBRATED - the threshold is taken from the VALIDATION split's genuine
    scores and applied unchanged to test and unseen_template. This is the
    honest one: it is what an operating point picked without seeing the test
    set would actually deliver.

`unseen_template` is reported separately from `test` throughout, never pooled.
Test shares its 25 layouts with the training split; unseen_template does not
share any. The gap between them is the only estimate here of what happens on a
layout the system has never met, and averaging the two would hide exactly that.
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
from securecertify_ml import anomaly as AN                     # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(ML_DIR, "data", "results")

EVAL_SPLITS = ("train", "val", "test", "unseen_template")

# False-positive rates at which recall is reported. Reference points for
# comparing splits and manipulation classes - not a shortlist to pick from.
FPR_TARGETS = (0.01, 0.05, 0.10)

# Below this many observations a rate is reported as a count only. A "recall"
# over nine samples is a number three of which would move by 33 points.
MIN_OBSERVATIONS = 30


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat()


def describe(values):
    if not values:
        return {"n": 0, "reported": False}
    values = sorted(values)
    def q(p):
        return values[min(len(values) - 1, int(p * (len(values) - 1)))]
    return {
        "n": len(values),
        "reported": len(values) >= MIN_OBSERVATIONS,
        "min": values[0],
        "p25": q(0.25),
        "median": q(0.5),
        "p75": q(0.75),
        "p95": q(0.95),
        "max": values[-1],
        "mean": statistics.fmean(values),
        "std": statistics.stdev(values) if len(values) > 1 else 0.0,
    }


def threshold_at_fpr(genuine_scores, fpr):
    """Lowest score that flags at most `fpr` of these genuine samples.

    Defined on the genuine side alone, so it can be computed on a split where
    the forged labels are not being looked at.
    """
    if not genuine_scores:
        return None
    ordered = sorted(genuine_scores, reverse=True)
    allowed = int(len(ordered) * fpr)
    if allowed <= 0:
        return ordered[0] + 1e-12          # flag nothing genuine
    return ordered[allowed - 1]


def rate_at(scores, threshold):
    if threshold is None or not scores:
        return None
    return sum(1 for s in scores if s >= threshold) / float(len(scores))


def roc_auc_pr_auc(y, scores):
    """ROC-AUC and average precision, or None when one class is absent."""
    if len(set(y)) < 2:
        return None, None
    from sklearn.metrics import average_precision_score, roc_auc_score
    return (float(roc_auc_score(y, scores)),
            float(average_precision_score(y, scores)))


def evaluate_split(name, data, scores, val_thresholds=None):
    genuine = [s for s, lab in zip(scores, data["y"]) if lab == 0]
    forged = [s for s, lab in zip(scores, data["y"]) if lab == 1]
    auc, ap = roc_auc_pr_auc(data["y"], scores)

    self_ref, val_cal = {}, {}
    for fpr in FPR_TARGETS:
        t = threshold_at_fpr(genuine, fpr)
        self_ref["fpr_%.2f" % fpr] = {
            "threshold": t,
            "recall": rate_at(forged, t),
            "actual_fpr": rate_at(genuine, t),
            "note": "threshold taken from this split's own genuine scores; "
                    "optimistic by construction",
        }
        if val_thresholds:
            vt = val_thresholds.get("fpr_%.2f" % fpr)
            val_cal["fpr_%.2f" % fpr] = {
                "threshold": vt,
                "recall": rate_at(forged, vt),
                "actual_fpr": rate_at(genuine, vt),
                "note": "threshold calibrated on the validation split",
            }

    # Per manipulation class, and per severity. `benign_recompression` is
    # reported next to `none` on purpose: both are genuine, and if the model
    # scores a re-saved certificate as materially more unusual than an original
    # then it has learned that compression is suspicious - the one lesson the
    # benign class exists to prevent.
    by_manip = collections.defaultdict(list)
    by_severity = collections.defaultdict(list)
    for meta, s in zip(data["rows"], scores):
        by_manip[meta["manipulation_type"]].append(s)
        if meta["label"] == 1:
            by_severity[meta["tamper_severity"]].append(s)

    reference = (val_thresholds or {}).get("fpr_0.05") if val_thresholds \
        else threshold_at_fpr(genuine, 0.05)

    manip = {}
    for key, values in sorted(by_manip.items()):
        genuine_class = key in ("none", "benign_recompression")
        manip[key] = {
            "label": 0 if genuine_class else 1,
            "scores": describe(values),
            "flagged_rate_at_reference": rate_at(values, reference),
            "reference_meaning": "false-positive rate" if genuine_class else "recall",
        }

    severity = {}
    for key, values in sorted(by_severity.items()):
        severity[key] = {
            "scores": describe(values),
            "recall_at_reference": rate_at(values, reference),
        }

    return {
        "split": name,
        "n": data["n_samples"],
        "genuine": len(genuine),
        "forged": len(forged),
        "in_sample": name == "train",
        "roc_auc": auc,
        "pr_auc": ap,
        "score_distribution": {
            "all": describe(scores),
            "genuine": describe(genuine),
            "forged": describe(forged),
        },
        "operating_points_self_referential": self_ref,
        "operating_points_val_calibrated": val_cal or None,
        "reference_threshold": reference,
        "by_manipulation": manip,
        "by_severity": severity,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default=CM.DEFAULT_MANIFEST)
    ap.add_argument("--images", default=CM.DEFAULT_IMAGES)
    ap.add_argument("--out", default=os.path.join(RESULTS_DIR,
                                                  "anomaly_baseline.json"))
    args = ap.parse_args(argv)

    # Loading, not fitting. This raises if the artifact's schema fingerprint or
    # model-view fingerprint does not match this build.
    model, sidecar = AN.load(force=True)
    print("SecureCertify - Isolation Forest evaluation (no refitting)")
    print("  artifact       : %s v%s" % (sidecar.get("model_type"),
                                         sidecar.get("model_version")))
    print("  fitted on      : %s" % sidecar.get("training", {}).get("fit_rule"))
    print("  view           : %s (%d features)"
          % (AN.MODEL_VIEW, len(V.feature_names(AN.MODEL_VIEW))))

    rows = SM.load_manifest(args.manifest)
    ocr_by_id = SM.load_ocr(CM.ocr_shards())

    fingerprint = CM.manifest_fingerprint(rows)
    trained_on = sidecar.get("training", {}).get("manifest_fingerprint")
    same_corpus = fingerprint == trained_on
    print("  corpus         : %s" % ("same as fitted on" if same_corpus
                                     else "DIFFERENT from the one fitted on"))

    matrices, scored = {}, {}
    for split in EVAL_SPLITS:
        data = CM.build(AN.MODEL_VIEW, rows=rows, ocr_by_id=ocr_by_id,
                        images=args.images, splits=(split,))
        matrices[split] = data
        scored[split] = AN.score_matrix(data["X"])

    # Validation-calibrated thresholds, computed once from val genuine scores
    # and reused unchanged for test and unseen_template.
    val_genuine = [s for s, lab in zip(scored["val"], matrices["val"]["y"])
                   if lab == 0]
    val_thresholds = {"fpr_%.2f" % f: threshold_at_fpr(val_genuine, f)
                      for f in FPR_TARGETS}

    results = {}
    for split in EVAL_SPLITS:
        results[split] = evaluate_split(
            split, matrices[split], scored[split],
            val_thresholds=None if split == "val" else val_thresholds)

    report = {
        "report_version": "1.0.0",
        "generated_at_utc": _now(),
        "purpose": ("Isolation Forest anomaly baseline; no threshold is chosen "
                    "and no other model is involved"),
        "model": {
            "model_type": sidecar.get("model_type"),
            "model_version": sidecar.get("model_version"),
            "trained_at": sidecar.get("trained_at"),
            "artifact_sha256": sidecar.get("artifact_sha256"),
            "hyperparameters": sidecar.get("hyperparameters"),
            "random_seed": sidecar.get("random_seed"),
            "score_direction": AN.SCORE_DIRECTION,
            "fit_rule": sidecar.get("training", {}).get("fit_rule"),
            "fit_sample_count": sidecar.get("training", {}).get("n_samples"),
            "known_limitations": sidecar.get("known_limitations"),
            "diagnostics": sidecar.get("diagnostics"),
        },
        "identity": {
            "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
            "feature_schema_fingerprint": S.schema_fingerprint(),
            "model_view": AN.MODEL_VIEW,
            "model_view_version": V.MODEL_VIEW_VERSION,
            "model_view_fingerprint": V.model_view_fingerprint(AN.MODEL_VIEW),
            "model_view_feature_count": len(V.feature_names(AN.MODEL_VIEW)),
            "evaluation_manifest_fingerprint": fingerprint,
            "training_manifest_fingerprint": trained_on,
            "evaluated_on_training_corpus": same_corpus,
        },
        "fpr_targets": list(FPR_TARGETS),
        "val_calibrated_thresholds": val_thresholds,
        "min_observations": MIN_OBSERVATIONS,
        "splits": results,
        "caveats": [
            "The model was fitted on genuine documents only and has never seen "
            "a forgery. ROC-AUC and PR-AUC measure whether 'unusual' happens to "
            "rank forgeries highly, not whether the model detects fraud.",
            "test shares its template families with train; unseen_template "
            "shares none. They are reported separately and must not be pooled.",
            "train figures are IN-SAMPLE and are a sanity reference only.",
            "No production threshold has been chosen. Self-referential "
            "operating points are optimistic by construction.",
            "Forgeries here are synthetic, produced by a generator this project "
            "also wrote. Ranking ability on them is an upper bound.",
        ],
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")

    # --- console summary ---
    print("")
    print("  %-16s %6s %8s %8s %10s %10s" % ("split", "n", "ROC-AUC", "PR-AUC",
                                             "genuine mu", "forged mu"))
    for split in EVAL_SPLITS:
        r = results[split]
        tag = "  (in-sample)" if r["in_sample"] else ""
        print("  %-16s %6d %8s %8s %10.4f %10.4f%s"
              % (split, r["n"],
                 "%.4f" % r["roc_auc"] if r["roc_auc"] is not None else "-",
                 "%.4f" % r["pr_auc"] if r["pr_auc"] is not None else "-",
                 r["score_distribution"]["genuine"]["mean"],
                 r["score_distribution"]["forged"]["mean"], tag))

    print("")
    print("  recall at validation-calibrated thresholds:")
    print("  %-16s %10s %10s %10s" % ("split", "FPR 1%", "FPR 5%", "FPR 10%"))
    for split in ("test", "unseen_template"):
        r = results[split]["operating_points_val_calibrated"]
        print("  %-16s %10s %10s %10s"
              % (split, *["%.3f" % r["fpr_%.2f" % f]["recall"] for f in FPR_TARGETS]))

    print("\n  wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
