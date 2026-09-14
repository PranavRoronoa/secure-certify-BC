#!/usr/bin/env python
"""Calibrate and combine the three frozen base models.

    ml/.venv/Scripts/python.exe ml/train_fusion.py

Nothing about certificates is fitted here. The three base models are loaded,
verified against the SHA-256 they recorded when they were trained, and used to
score the corpus. The only parameters this script produces are three Platt
curves and one threshold, and all four come from the VALIDATION split alone.

WHAT VALIDATION IS ALLOWED TO DECIDE, AND WHAT IT IS NOT
--------------------------------------------------------
Allowed, and exhaustively:

    * three calibration curves, one per base score
    * one operating threshold
    * the verdict on whether fusion beats the individual models

Not allowed, and not done: the weights. They are fixed at equal, in advance.
960 validation rows cannot distinguish a tuned weight vector from noise, and a
weight search would convert validation from a held-out set into a second
training set for a model with three free parameters.

Test and unseen_template are read nowhere in this file. `EVAL_SPLITS` does not
exist here on purpose.

WHY PLATT AND NOT RANK NORMALISATION
------------------------------------
Both put the three scores on a common scale. Platt produces a number that
means P(manipulated) given this base score, which is what makes an average of
the three interpretable as evidence rather than as an arbitrary blend of
percentiles. It is also two parameters per model, which is about as small as a
calibration can be. Its weakness is real and is measured rather than argued
with: a curve fitted on validation's 8 template families transfers only as far
as the base score distribution does.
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

# Not a random seed in the usual sense: nothing here samples. Recorded so the
# configuration is complete and so a future stochastic step cannot be added
# without a seed already being in the artifact.
SEED = 20260907

CALIBRATION_SPLIT = "val"

# Fixed in advance, before any result was seen.
WEIGHTS = {name: 1.0 / 3.0 for name in FU.FUSION_INPUTS}

# The one operating point. 5% is the middle of the three targets the earlier
# phases report, and picking it in advance is what stops it from being chosen
# after seeing which target flatters the result.
OPERATING_FPR = 0.05
REPORTING_FPRS = (0.01, 0.05, 0.10)

# scikit-learn logistic settings. lbfgs on a one-feature problem is
# deterministic; the refit check below proves it rather than assuming it.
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
    """One-dimensional logistic: P(manipulated) = sigmoid(a*score + b)."""
    import numpy as np
    from sklearn.linear_model import LogisticRegression

    X = np.array(scores, dtype=float).reshape(-1, 1)
    y = np.array(labels, dtype=int)
    model = LogisticRegression(**LOGISTIC)
    model.fit(X, y)
    return {"a": float(model.coef_[0][0]), "b": float(model.intercept_[0])}


def threshold_at_fpr(genuine_scores, fpr):
    """Lowest threshold flagging at most `fpr` of these genuine samples."""
    if not genuine_scores:
        return None
    ordered = sorted(genuine_scores, reverse=True)
    allowed = int(len(ordered) * fpr)
    if allowed <= 0:
        return ordered[0] + 1e-12
    return ordered[allowed - 1]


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
    return {
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "recall": tp / float(tp + fn) if (tp + fn) else None,
        "fpr": fp / float(fp + tn) if (fp + tn) else None,
        "precision": tp / float(tp + fp) if (tp + fp) else None,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default=CM.DEFAULT_MANIFEST)
    ap.add_argument("--images", default=CM.DEFAULT_IMAGES)
    ap.add_argument("--rebuild-scores", action="store_true")
    args = ap.parse_args(argv)

    try:
        import numpy as np
        from sklearn.metrics import average_precision_score, roc_auc_score
    except ImportError as exc:
        print("numpy / scikit-learn are required: %s" % exc)
        return 2

    print("SecureCertify - evidence fusion (no base model is retrained)")

    rows = SM.load_manifest(args.manifest)
    identity = BS.assert_bases_frozen()
    print("  frozen base artifacts verified:")
    for name in FU.FUSION_INPUTS:
        block = identity[name]
        print("    %-18s %-34s %s..." % (name, block["model_type"],
                                         block["artifact_sha256"][:16]))

    started = time.time()
    scored = BS.ensure(rows=rows, images=args.images,
                       rebuild=args.rebuild_scores)
    print("  base scores    : %d rows in %.1fs"
          % (scored["n_samples"], time.time() - started))

    # --- guards ------------------------------------------------------------
    val = BS.split_rows(scored, CALIBRATION_SPLIT)
    if not val:
        raise SystemExit("no validation rows; nothing to calibrate on")
    stray = [r for r in val if r["split"] != CALIBRATION_SPLIT]
    if stray:
        raise SystemExit("calibration set contaminated: %d stray row(s)"
                         % len(stray))

    train_templates = {r["template_id"] for r in BS.split_rows(scored, "train")}
    val_templates = {r["template_id"] for r in val}
    shared = train_templates & val_templates
    if shared:
        raise SystemExit("template leakage between train and val: %s"
                         % sorted(shared)[:3])

    # Nothing from the authoritative-state list may become an input. Asserted
    # at the point of building the vector, where a reader is asking.
    FU.assert_no_excluded_inputs(FU.FUSION_INPUTS)
    offending = S.EXCLUDED_INPUTS.intersection(set(FU.FUSION_INPUTS))
    if offending:
        raise SystemExit("forbidden inputs in the fusion vector: %s"
                         % sorted(offending))

    X_val, y_val = BS.matrix(val)
    n_pos = sum(y_val)
    print("  calibrating on : %s split, %d rows (%d genuine / %d forged), "
          "%d families" % (CALIBRATION_SPLIT, len(val), len(val) - n_pos,
                           n_pos, len(val_templates)))
    print("  test / unseen  : not read by this script")

    # --- calibration -------------------------------------------------------
    by_name = {name: [row[i] for row in X_val]
               for i, name in enumerate(FU.FUSION_INPUTS)}

    calibration, refit_ok = {}, True
    print("\n  Platt calibration, fitted on %s only:" % CALIBRATION_SPLIT)
    print("    %-18s %12s %12s %12s %12s" % ("base score", "a", "b",
                                             "raw val ROC", "cal val ROC"))
    for name in FU.FUSION_INPUTS:
        params = fit_platt(by_name[name], y_val)
        again = fit_platt(by_name[name], y_val)
        if (params["a"], params["b"]) != (again["a"], again["b"]):
            refit_ok = False
        calibration[name] = params
        cal = [FU.calibrate(s, params) for s in by_name[name]]
        print("    %-18s %12.5f %12.5f %12.4f %12.4f"
              % (name, params["a"], params["b"],
                 roc_auc_score(y_val, by_name[name]),
                 roc_auc_score(y_val, cal)))
    print("  refit reproduces identical coefficients: %s" % refit_ok)
    if not refit_ok:
        raise SystemExit("calibration is not deterministic; refusing to write")

    # --- fusion ------------------------------------------------------------
    model = {
        "model_version": FU.FUSION_MODEL_VERSION,
        "calibration_method": FU.CALIBRATION_METHOD,
        "calibration": calibration,
        "weights": WEIGHTS,
        "threshold": None,
        "threshold_note": None,
    }

    fused_val = [FU.fuse({n: FU.calibrate(row[i], calibration[n])
                          for i, n in enumerate(FU.FUSION_INPUTS)}, WEIGHTS)
                 for row in X_val]

    val_genuine = [s for s, lab in zip(fused_val, y_val) if lab == 0]
    thresholds = {"fpr_%.2f" % f: threshold_at_fpr(val_genuine, f)
                  for f in REPORTING_FPRS}
    operating = thresholds["fpr_%.2f" % OPERATING_FPR]
    model["threshold"] = operating
    model["threshold_note"] = (
        "validation %.0f%% FPR; NOT shown to transfer - measure before use"
        % (OPERATING_FPR * 100))

    # --- does fusion beat the parts? decided on validation, as required -----
    print("\n  validation comparison (this is what selects fusion or not):")
    print("    %-18s %10s %10s" % ("model", "ROC-AUC", "PR-AUC"))
    val_compare = {}
    for name in FU.FUSION_INPUTS:
        raw = by_name[name]
        val_compare[name] = {
            "roc_auc": float(roc_auc_score(y_val, raw)),
            "pr_auc": float(average_precision_score(y_val, raw)),
        }
        print("    %-18s %10.4f %10.4f" % (name, val_compare[name]["roc_auc"],
                                           val_compare[name]["pr_auc"]))
    val_compare["fusion"] = {
        "roc_auc": float(roc_auc_score(y_val, fused_val)),
        "pr_auc": float(average_precision_score(y_val, fused_val)),
    }
    print("    %-18s %10.4f %10.4f" % ("fusion", val_compare["fusion"]["roc_auc"],
                                       val_compare["fusion"]["pr_auc"]))

    best_base = max((n for n in FU.FUSION_INPUTS),
                    key=lambda n: val_compare[n]["pr_auc"])
    beats = (val_compare["fusion"]["pr_auc"] > val_compare[best_base]["pr_auc"])
    print("  best single base on validation: %s (PR-AUC %.4f)"
          % (best_base, val_compare[best_base]["pr_auc"]))
    print("  fusion beats it on validation : %s" % beats)

    at_operating = rates_at(fused_val, y_val, operating)
    print("  operating point: threshold %.6f -> val FPR %.4f, recall %.4f"
          % (operating, at_operating["fpr"], at_operating["recall"]))

    # --- write -------------------------------------------------------------
    os.makedirs(FU.MODELS_DIR, exist_ok=True)
    with open(FU.MODEL_PATH, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(model, fh, indent=1, sort_keys=True)
        fh.write("\n")

    meta = {
        "name": FU.ARTIFACT_NAME,
        "model_type": "calibrated equal-weight evidence fusion",
        "model_version": FU.FUSION_MODEL_VERSION,
        "version": FU.FUSION_MODEL_VERSION,
        "trained_at": _now(),
        "artifact_file": os.path.basename(FU.MODEL_PATH),
        "artifact_sha256": FU.file_sha256(FU.MODEL_PATH),
        "fusion_fingerprint": FU.model_fingerprint(model),
        "score_direction": FU.SCORE_DIRECTION,
        "labels": {"genuine": 0, "forged": 1},
        "random_seed": SEED,

        # Identity of the schema this whole pipeline is defined against.
        "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
        "feature_schema_fingerprint": S.schema_fingerprint(),
        "feature_count": S.FEATURE_COUNT,
        "model_view_version": V.MODEL_VIEW_VERSION,
        "all_model_views_fingerprint": V.model_view_fingerprint(),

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
            "All three artifacts were loaded through the production loaders and "
            "their SHA-256 recomputed from disk. None was refitted, retuned or "
            "written to by this phase."),

        "calibration_method": FU.CALIBRATION_METHOD,
        "calibration_description": FU.CALIBRATION_DESCRIPTION,
        "calibration_split": CALIBRATION_SPLIT,
        "calibration_parameters": calibration,
        "calibration_settings": dict(LOGISTIC),
        "calibration_deterministic": refit_ok,

        "fusion_method": FU.FUSION_METHOD,
        "weights": WEIGHTS,
        "weights_rationale": (
            "Equal, fixed in advance. 960 validation rows cannot distinguish a "
            "tuned weight vector from noise, and searching would turn the "
            "selection split into a training set for three more parameters."),
        "weight_search": None,

        "operating_point": {
            "threshold": operating,
            "chosen_on": CALIBRATION_SPLIT,
            "target_fpr": OPERATING_FPR,
            "chosen_in_advance": True,
            "validation_fpr": at_operating["fpr"],
            "validation_recall": at_operating["recall"],
            "validation_precision": at_operating["precision"],
            "production_safe": None,
            "production_safe_note": (
                "Unknown until threshold transfer is measured on test and "
                "unseen_template by eval_fusion.py. Phase 2C found the visual "
                "model's validation thresholds landing at 3.6x their intended "
                "FPR on test, so transfer must not be assumed."),
        },
        "reporting_thresholds": thresholds,

        "selection": {
            "decided_on": CALIBRATION_SPLIT,
            "best_single_base": best_base,
            "fusion_beats_best_base_on_validation": bool(beats),
            "validation_comparison": val_compare,
            "note": "test and unseen_template were not read during calibration",
        },

        "training": {
            "fit_splits": [],
            "fit_rule": "nothing is fitted on certificates; calibration only",
            "calibration_rows": len(val),
            "calibration_class_counts": {"genuine": len(val) - n_pos,
                                         "forged": n_pos},
            "calibration_template_families": len(val_templates),
            "manifest_fingerprint": CM.manifest_fingerprint(rows),
            "manifest_path": os.path.relpath(args.manifest, ML_DIR),
            "base_score_cache_fingerprint": scored["cache_fingerprint"],
        },

        "known_limitations": [
            "Calibration is fitted on validation's 8 template families. A base "
            "score whose distribution shifts across layouts carries that shift "
            "into the calibrated probability and into any threshold from it.",
            "Fusion averages the base models; it cannot see evidence none of "
            "them saw. The CNN's 224px resolution limit and the tabular "
            "models' blindness to unwitnessed edits both survive fusion.",
            "Every forgery came from this project's own generator, in all "
            "three base models. These numbers are an upper bound.",
            "Equal weights are a deliberate first experiment, not an optimum.",
            "No fusion serving path exists: the visual stage cannot run inside "
            "inference.analyze() because Stage 1 preprocessing is unbuilt.",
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

    with open(FU.SIDECAR_PATH, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(meta, fh, indent=1)
        fh.write("\n")

    print("\n  artifact       : %s" % FU.MODEL_PATH)
    print("  artifact sha256: %s" % meta["artifact_sha256"][:32])
    print("  fusion fp      : %s" % meta["fusion_fingerprint"][:32])

    FU.load(force=True)
    print("  loads back     : %s" % FU.is_available())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
