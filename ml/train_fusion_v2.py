#!/usr/bin/env python
"""Phase 2H: weighted evidence fusion over the three frozen base models.

    ml/.venv/Scripts/python.exe ml/train_fusion_v2.py

Nothing about certificates is fitted. The three artifacts are loaded, verified
against the SHA-256 they recorded when they were trained, and used to score the
corpus. The only parameters produced are three Platt curves, one weight vector
and three thresholds - and all of them come from the VALIDATION split alone.

WHAT THIS ADDS OVER PHASE 2D
----------------------------
Phase 2D fused with EQUAL weights and rejected the result: averaging three
scores diluted XGBoost, the only strong model, and lost the per-class
strengths that motivated fusing at all. The obvious follow-up question is
whether a weighting that respects that asymmetry does better, so this runs a
SMALL PREDETERMINED set of weight vectors - six, written below before any
result was seen - and lets validation pick among them.

The six are also exactly the ablations the phase asks for. `xgb_only` is the
frozen baseline re-expressed as a fusion; `xgb_cnn` and `xgb_iforest` are the
two-model arms; `equal`, `xgb_dominant` and `xgb_heavy` are the three-model
arms at different emphases. One table answers both questions.

WHAT VALIDATION IS ALLOWED TO DECIDE
------------------------------------
Exhaustively: the three calibration curves, which of the six weight vectors to
adopt, and the three operating thresholds. Test and unseen_template are read
nowhere in this file.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import base_scores as BS                                       # noqa: E402
import corpus_matrix as CM                                     # noqa: E402
import smoke_test as SM                                        # noqa: E402
from securecertify_ml import fusion as FU                      # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = os.path.join(ML_DIR, "data", "models")
MODEL_PATH = os.path.join(MODELS_DIR, "fusion_weighted.model.json")
SIDECAR_PATH = os.path.join(MODELS_DIR, "fusion_weighted.json")

ARTIFACT_NAME = "fusion_weighted"
MODEL_VERSION = "2.0.0"
SEED = 20260908
CALIBRATION_SPLIT = "val"

FPR_TARGETS = (0.01, 0.05, 0.10)
OPERATING_FPR = 0.05

# The six candidates, fixed in advance. Order is (xgboost, efficientnet_b0,
# isolation_forest). They double as the phase's required ablations, which is
# why `xgb_only` is present as a weight vector rather than a special case.
WEIGHT_SETS = (
    ("xgb_only",     {"xgboost": 1.0, "efficientnet_b0": 0.0, "isolation_forest": 0.0}),
    ("xgb_cnn",      {"xgboost": 0.7, "efficientnet_b0": 0.3, "isolation_forest": 0.0}),
    ("xgb_iforest",  {"xgboost": 0.7, "efficientnet_b0": 0.0, "isolation_forest": 0.3}),
    ("xgb_heavy",    {"xgboost": 0.8, "efficientnet_b0": 0.1, "isolation_forest": 0.1}),
    ("xgb_dominant", {"xgboost": 0.6, "efficientnet_b0": 0.2, "isolation_forest": 0.2}),
    ("equal",        {"xgboost": 1 / 3.0, "efficientnet_b0": 1 / 3.0,
                      "isolation_forest": 1 / 3.0}),
)

# How much validation PR-AUC a simpler arm may give up and still be preferred.
# Same value and same reasoning as Phase 2B's: a difference this small on 960
# rows is not evidence of anything, and every extra model in the blend is a
# model whose failure modes reach production.
SELECTION_TOLERANCE = 0.005

LOGISTIC = {"solver": "lbfgs", "max_iter": 1000, "C": 1.0, "tol": 1e-6}


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat()


def _version(module):
    try:
        return __import__(module).__version__
    except Exception:                                 # pragma: no cover
        return None


def fit_platt(scores, labels):
    import numpy as np
    from sklearn.linear_model import LogisticRegression

    model = LogisticRegression(**LOGISTIC)
    model.fit(np.array(scores, dtype=float).reshape(-1, 1),
              np.array(labels, dtype=int))
    return {"a": float(model.coef_[0][0]), "b": float(model.intercept_[0])}


def threshold_at_fpr(genuine, fpr):
    if not genuine:
        return None
    ordered = sorted(genuine, reverse=True)
    allowed = int(len(ordered) * fpr)
    return float(ordered[allowed - 1] if allowed > 0 else ordered[0] + 1e-12)


def rates_at(scores, labels, threshold):
    tp = fp = tn = fn = 0
    for label, s in zip(labels, scores):
        flagged = s >= threshold
        if label == 1 and flagged:
            tp += 1
        elif label == 1:
            fn += 1
        elif flagged:
            fp += 1
        else:
            tn += 1
    return {"confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
            "recall": tp / float(tp + fn) if (tp + fn) else None,
            "fpr": fp / float(fp + tn) if (fp + tn) else None,
            "precision": tp / float(tp + fp) if (tp + fp) else None}


def active_models(weights):
    return [n for n in FU.FUSION_INPUTS if weights[n] > 0]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rebuild-scores", action="store_true")
    args = ap.parse_args(argv)

    try:
        from sklearn.metrics import average_precision_score, roc_auc_score
    except ImportError as exc:
        print("scikit-learn is required: %s" % exc)
        return 2

    print("SecureCertify - Phase 2H weighted evidence fusion")

    rows = SM.load_manifest(CM.DEFAULT_MANIFEST)
    identity = BS.assert_bases_frozen()
    print("  frozen base artifacts verified:")
    for name in FU.FUSION_INPUTS:
        block = identity[name]
        print("    %-18s %-34s %s..." % (name, block["model_type"],
                                         block["artifact_sha256"][:16]))

    started = time.time()
    scored = BS.ensure(rows=rows, rebuild=args.rebuild_scores)
    print("  aligned base scores: %d rows in %.1fs"
          % (scored["n_samples"], time.time() - started))

    # --- guards ------------------------------------------------------------
    val = BS.split_rows(scored, CALIBRATION_SPLIT)
    if not val:
        raise SystemExit("no validation rows")
    if any(r["split"] != CALIBRATION_SPLIT for r in val):
        raise SystemExit("calibration set contaminated")
    train_templates = {r["template_id"] for r in BS.split_rows(scored, "train")}
    val_templates = {r["template_id"] for r in val}
    shared = train_templates & val_templates
    if shared:
        raise SystemExit("template leakage between train and val: %s"
                         % sorted(shared)[:3])
    FU.assert_no_excluded_inputs(FU.FUSION_INPUTS)

    X_val, y_val = BS.matrix(val)
    n_pos = sum(y_val)
    print("  calibrating on : %s, %d rows (%d genuine / %d forged), %d families"
          % (CALIBRATION_SPLIT, len(val), len(val) - n_pos, n_pos,
             len(val_templates)))
    print("  test / unseen  : not read by this script")

    # --- calibration, validation only --------------------------------------
    by_name = {name: [row[i] for row in X_val]
               for i, name in enumerate(FU.FUSION_INPUTS)}

    calibration, deterministic = {}, True
    print("\n  Platt calibration (validation only):")
    print("    %-18s %12s %12s %12s" % ("base score", "a", "b", "val ROC"))
    for name in FU.FUSION_INPUTS:
        params = fit_platt(by_name[name], y_val)
        again = fit_platt(by_name[name], y_val)
        if (params["a"], params["b"]) != (again["a"], again["b"]):
            deterministic = False
        calibration[name] = params
        print("    %-18s %12.5f %12.5f %12.4f"
              % (name, params["a"], params["b"],
                 roc_auc_score(y_val, by_name[name])))
    if not deterministic:
        raise SystemExit("calibration is not deterministic; refusing to write")
    print("  refit reproduces identical coefficients: True")

    calibrated_val = {name: [FU.calibrate(s, calibration[name])
                             for s in by_name[name]]
                      for name in FU.FUSION_INPUTS}

    # --- the six predetermined arms, ranked on validation ------------------
    print("\n  weight arms on validation (this is the whole search):")
    print("    %-14s %-26s %9s %9s %s"
          % ("arm", "weights (xgb/cnn/if)", "val ROC", "val PR", "models"))
    trials = []
    for label, weights in WEIGHT_SETS:
        fused = [FU.fuse({n: calibrated_val[n][i] for n in FU.FUSION_INPUTS},
                         weights) for i in range(len(y_val))]
        trial = {
            "arm": label,
            "weights": dict(weights),
            "active_models": active_models(weights),
            "n_models": len(active_models(weights)),
            "val_roc_auc": float(roc_auc_score(y_val, fused)),
            "val_pr_auc": float(average_precision_score(y_val, fused)),
        }
        trials.append(trial)
        print("    %-14s %-26s %9.4f %9.4f %d"
              % (label,
                 "%.2f / %.2f / %.2f" % (weights["xgboost"],
                                         weights["efficientnet_b0"],
                                         weights["isolation_forest"]),
                 trial["val_roc_auc"], trial["val_pr_auc"], trial["n_models"]))

    # Selection rule, fixed in advance: among arms within SELECTION_TOLERANCE
    # PR-AUC of the best, take the one with the FEWEST models, then the highest
    # PR-AUC. A blend that is not measurably better than a simpler one is not
    # better - it is three deployment dependencies instead of one.
    top = max(t["val_pr_auc"] for t in trials)
    contenders = [t for t in trials if top - t["val_pr_auc"] <= SELECTION_TOLERANCE]
    best = sorted(contenders, key=lambda t: (t["n_models"], -t["val_pr_auc"]))[0]
    print("  best val PR-AUC %.4f; %d arm(s) within %.3f of it"
          % (top, len(contenders), SELECTION_TOLERANCE))
    print("  selected arm   : %s  (%d model(s), val PR-AUC %.4f)"
          % (best["arm"], best["n_models"], best["val_pr_auc"]))

    weights = dict(best["weights"])
    fused_val = [FU.fuse({n: calibrated_val[n][i] for n in FU.FUSION_INPUTS},
                         weights) for i in range(len(y_val))]

    # --- thresholds, validation only ---------------------------------------
    val_genuine = [s for s, lab in zip(fused_val, y_val) if lab == 0]
    thresholds = {"fpr_%.2f" % f: threshold_at_fpr(val_genuine, f)
                  for f in FPR_TARGETS}
    operating = thresholds["fpr_%.2f" % OPERATING_FPR]
    at_operating = rates_at(fused_val, y_val, operating)
    print("  thresholds     : %s"
          % {k: round(v, 6) for k, v in thresholds.items()})
    print("  operating point: %.6f -> val FPR %.4f, recall %.4f"
          % (operating, at_operating["fpr"], at_operating["recall"]))

    # --- write -------------------------------------------------------------
    model = {
        "model_version": MODEL_VERSION,
        "calibration_method": FU.CALIBRATION_METHOD,
        "calibration": calibration,
        "weights": weights,
        "threshold": operating,
        "threshold_note": ("validation %.0f%% FPR; transfer is measured by "
                           "eval_fusion_v2.py, never assumed"
                           % (OPERATING_FPR * 100)),
    }
    os.makedirs(MODELS_DIR, exist_ok=True)
    with open(MODEL_PATH, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(model, fh, indent=1, sort_keys=True)
        fh.write("\n")

    meta = {
        "name": ARTIFACT_NAME,
        "model_type": "calibrated weighted evidence fusion",
        "model_version": MODEL_VERSION,
        "version": MODEL_VERSION,
        "trained_at": _now(),
        "artifact_file": os.path.basename(MODEL_PATH),
        "artifact_sha256": FU.file_sha256(MODEL_PATH),
        "fusion_fingerprint": FU.model_fingerprint(model),
        "score_direction": FU.SCORE_DIRECTION,
        "labels": {"genuine": 0, "forged": 1},
        "random_seed": SEED,

        "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
        "feature_schema_fingerprint": S.schema_fingerprint(),
        "feature_count": S.FEATURE_COUNT,
        "model_view_version": V.MODEL_VIEW_VERSION,
        "base_model_view_fingerprints": {
            n: identity[n]["model_view_fingerprint"] for n in FU.FUSION_INPUTS},

        "inputs": list(FU.FUSION_INPUTS),
        "input_stages": dict(FU.INPUT_STAGES),
        "excluded_inputs_checked": sorted(S.EXCLUDED_INPUTS),
        "input_contract": (
            "exactly three base-model scores; no SHA-256, certificate status, "
            "revocation state, QR token, blockchain field, provider identity "
            "or id of any kind"),

        "base_models": identity,
        "base_models_retrained": False,
        "base_models_note": (
            "All three artifacts were loaded through the production loaders "
            "and their SHA-256 recomputed from disk. None was refitted, "
            "retuned or written to by this phase."),

        "calibration_method": FU.CALIBRATION_METHOD,
        "calibration_description": FU.CALIBRATION_DESCRIPTION,
        "calibration_split": CALIBRATION_SPLIT,
        "calibration_parameters": calibration,
        "calibration_settings": dict(LOGISTIC),
        "calibration_deterministic": deterministic,

        "fusion_method": "weighted mean of calibrated probabilities",
        "weights": weights,
        "weight_search": {
            "method": "six predetermined weight vectors, fixed before any "
                      "result was seen",
            "candidates": trials,
            "selection_split": CALIBRATION_SPLIT,
            "selection_metric": "average_precision (PR-AUC)",
            "selection_tolerance": SELECTION_TOLERANCE,
            "tie_break": "fewest models within tolerance, then highest PR-AUC",
            "best_val_pr_auc": top,
            "selected_arm": best["arm"],
            "note": "test and unseen_template were not read during selection",
        },

        "operating_point": {
            "threshold": operating,
            "chosen_on": CALIBRATION_SPLIT,
            "target_fpr": OPERATING_FPR,
            "validation_fpr": at_operating["fpr"],
            "validation_recall": at_operating["recall"],
            "validation_precision": at_operating["precision"],
            "production_safe": None,
            "production_safe_note": ("unknown until eval_fusion_v2.py measures "
                                     "transfer on test and unseen_template"),
        },
        "reporting_thresholds": thresholds,

        "training": {
            "fit_splits": [],
            "fit_rule": "nothing is fitted on certificates; calibration only",
            "calibration_rows": len(val),
            "calibration_class_counts": {"genuine": len(val) - n_pos,
                                         "forged": n_pos},
            "calibration_template_families": len(val_templates),
            "manifest_fingerprint": CM.manifest_fingerprint(rows),
            "base_score_cache_fingerprint": scored["cache_fingerprint"],
        },

        "known_limitations": [
            "Calibration is fitted on validation's 8 template families; a base "
            "score whose distribution shifts across layouts carries that shift "
            "into the calibrated probability and into any threshold from it.",
            "Fusion averages the base models; it cannot see evidence none of "
            "them saw.",
            "Every forgery came from this project's own generator, in all "
            "three base models. These numbers are an upper bound.",
            "Phase 2D found equal-weight fusion diluted the strongest model; "
            "this phase tests whether weighting fixes that, and the answer is "
            "in the evaluation report rather than assumed here.",
        ],

        "environment": {
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "platform": sys.platform,
            "numpy": _version("numpy"),
            "scikit_learn": _version("sklearn"),
            "xgboost": _version("xgboost"),
            "torch": _version("torch"),
        },
    }

    with open(SIDECAR_PATH, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(meta, fh, indent=1)
        fh.write("\n")

    print("\n  artifact       : %s" % MODEL_PATH)
    print("  artifact sha256: %s" % meta["artifact_sha256"][:32])
    print("  fusion fp      : %s" % meta["fusion_fingerprint"][:32])

    after = {n: BS.base_identity()[n]["artifact_sha256"] for n in FU.FUSION_INPUTS}
    unchanged = all(after[n] == identity[n]["artifact_sha256"]
                    for n in FU.FUSION_INPUTS)
    print("  base artifacts unchanged: %s" % unchanged)
    if not unchanged:
        raise SystemExit("a base artifact changed during the run")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
