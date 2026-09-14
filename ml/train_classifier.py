#!/usr/bin/env python
"""Fit the XGBoost supervised classifier.

    ml/.venv/Scripts/python.exe ml/train_classifier.py

Fits on the TRAIN split, selects one configuration from a small fixed grid
using the VALIDATION split, and writes a versioned artifact. Test and
unseen_template are not read by this file at all.

HOW THE CONFIGURATION IS CHOSEN
-------------------------------
Six candidates, written out in full below, each fitted on train and ranked by
PR-AUC on validation. That is the entire search. No random search, no Bayesian
optimisation, no thousand-fit sweep - with 3,000 training rows and 25 usable
features, a large search would mostly be selecting noise, and every extra
candidate is another chance to overfit the validation split by proxy.

The grid is reported in the artifact so the choice is auditable: a reader can
see what lost, not just what won.

WHY SELECTING ON VALIDATION IS MEANINGFUL HERE
----------------------------------------------
The split is grouped by TEMPLATE FAMILY. Validation contains 8 families that
appear nowhere in training's 25. So ranking candidates by validation score is
not measuring "does this fit the training rows" but "does this transfer to
layouts it has never seen" - which is the property that actually matters, and
the reason a deeper tree does not automatically win.

WHAT IS DELIBERATELY LEFT EMPTY
-------------------------------
`visual_cnn_score` and `anomaly_iforest_score` are in the fusion view and stay
MISSING. Filling them would be fusion, which is a separate stage. XGBoost takes
NaN natively and never splits on a column that is entirely absent.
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

import corpus_matrix as CM                                     # noqa: E402
import smoke_test as SM                                        # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
ARTIFACT_NAME = "classifier"
MODEL_VIEW = "fusion"
CLASSIFIER_MODEL_VERSION = "1.0.0"

SEED = 20260906

# Held constant across every candidate, so the grid varies only what it claims
# to vary. `hist` with a single thread is the deterministic combination.
FIXED_PARAMS = {
    "objective": "binary:logistic",
    "eval_metric": "logloss",
    "tree_method": "hist",
    "subsample": 0.9,
    "colsample_bytree": 0.9,
    "min_child_weight": 1,
    "reg_lambda": 1.0,
    "random_state": SEED,
    "n_jobs": 1,
    # The training split is exactly 1500/1500, so no class weighting is needed
    # and applying one would silently shift the operating point.
    "scale_pos_weight": 1.0,
}

# How much validation PR-AUC a simpler model may give up and still be preferred.
# Set at roughly the width of this grid's own spread, because a difference that
# small is not evidence of anything.
SELECTION_TOLERANCE = 0.005

# Six candidates. Depth and learning rate are the two knobs that matter most on
# a small tabular problem; everything else is held fixed.
GRID = (
    {"max_depth": 2, "learning_rate": 0.10, "n_estimators": 300},
    {"max_depth": 3, "learning_rate": 0.05, "n_estimators": 400},
    {"max_depth": 3, "learning_rate": 0.10, "n_estimators": 300},
    {"max_depth": 4, "learning_rate": 0.05, "n_estimators": 400},
    {"max_depth": 4, "learning_rate": 0.10, "n_estimators": 300},
    {"max_depth": 6, "learning_rate": 0.05, "n_estimators": 300},
)


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat()


def _version(module):
    try:
        return __import__(module).__version__
    except Exception:                                 # pragma: no cover
        return None


def to_matrix(data):
    import numpy as np

    return np.array(
        [[np.nan if v is None else float(v) for v in row] for row in data["X"]],
        dtype=float)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default=CM.DEFAULT_MANIFEST)
    ap.add_argument("--images", default=CM.DEFAULT_IMAGES)
    ap.add_argument("--out", default=A.DATA_MODELS_DIR)
    args = ap.parse_args(argv)

    try:
        import numpy as np
        import xgboost as xgb
        from sklearn.metrics import average_precision_score, roc_auc_score
    except ImportError as exc:
        print("xgboost / numpy / scikit-learn are required: %s" % exc)
        return 2

    print("SecureCertify - XGBoost supervised classifier")
    print("  model view     : %s (%d features)"
          % (MODEL_VIEW, len(V.feature_names(MODEL_VIEW))))
    print("  schema         : v%s %s..."
          % (S.FEATURE_SCHEMA_VERSION, S.schema_fingerprint()[:16]))
    print("  view           : v%s %s..."
          % (V.MODEL_VIEW_VERSION, V.model_view_fingerprint(MODEL_VIEW)[:16]))

    rows = SM.load_manifest(args.manifest)
    ocr_by_id = SM.load_ocr(CM.ocr_shards())

    train = CM.build(MODEL_VIEW, rows=rows, ocr_by_id=ocr_by_id,
                     images=args.images, splits=("train",))
    val = CM.build(MODEL_VIEW, rows=rows, ocr_by_id=ocr_by_id,
                   images=args.images, splits=("val",))

    # Loud guards. If either fires, every number downstream is meaningless, and
    # a crash here is far cheaper than a plausible-looking result later.
    bad = [r for r in train["rows"] if r["split"] != "train"]
    if bad:
        raise SystemExit("fit set contaminated: %d row(s) outside train" % len(bad))
    bad = [r for r in val["rows"] if r["split"] != "val"]
    if bad:
        raise SystemExit("selection set contaminated: %d row(s) outside val" % len(bad))
    leaked = set(r["template_id"] for r in train["rows"]) & \
        set(r["template_id"] for r in val["rows"])
    if leaked:
        raise SystemExit("template leakage between train and val: %s" % sorted(leaked)[:3])

    # Nothing from EXCLUDED_INPUTS may be a feature. The extractor already
    # refuses them at the source; this asserts it at the point of fitting, where
    # a reader is actually asking the question.
    offending = S.EXCLUDED_INPUTS.intersection(train["feature_names"])
    if offending:
        raise SystemExit("forbidden inputs in the fusion view: %s" % sorted(offending))

    X_train, y_train = to_matrix(train), np.array(train["y"])
    X_val, y_val = to_matrix(val), np.array(val["y"])

    all_nan = [n for i, n in enumerate(train["feature_names"])
               if np.isnan(X_train[:, i]).all()]
    print("  train          : %d rows (%d genuine / %d forged) x %d features"
          % (train["n_samples"], int((y_train == 0).sum()), int((y_train == 1).sum()),
             train["n_features"]))
    print("  val            : %d rows (%d families, none shared with train)"
          % (val["n_samples"], len({r["template_id"] for r in val["rows"]})))
    print("  all-NaN columns: %d (includes the two upstream model scores)"
          % len(all_nan))

    # --- the grid ----------------------------------------------------------
    print("\n  candidate selection (ranked by validation PR-AUC):")
    print("    %-9s %-6s %-6s %9s %9s" % ("max_depth", "lr", "trees",
                                          "val ROC", "val PR"))
    trials = []
    for params in GRID:
        model = xgb.XGBClassifier(**dict(FIXED_PARAMS, **params))
        model.fit(X_train, y_train)
        proba = model.predict_proba(X_val)[:, 1]
        trial = dict(params)
        trial["val_roc_auc"] = float(roc_auc_score(y_val, proba))
        trial["val_pr_auc"] = float(average_precision_score(y_val, proba))
        trials.append(trial)
        print("    %-9d %-6.2f %-6d %9.4f %9.4f"
              % (params["max_depth"], params["learning_rate"],
                 params["n_estimators"], trial["val_roc_auc"], trial["val_pr_auc"]))

    # Selection rule: among candidates within SELECTION_TOLERANCE PR-AUC of the
    # best, take the SIMPLEST - fewest levels, then fewest trees.
    #
    # A strict argmax is the obvious rule and the wrong one here. The grid is
    # flat: on this corpus the six candidates span under 0.006 PR-AUC, so a
    # strict argmax hands the decision to noise and, on the first run, picked a
    # depth-6 tree over a depth-3 one on a margin of 0.0008. Depth costs
    # generalisation to layouts the model has never seen, which is the entire
    # thing this project has to get right, and 0.0008 does not buy it.
    #
    # Stated plainly because it is a rule chosen after seeing the grid: it
    # selects a model that scored WORSE on validation, so it cannot be a way of
    # cherry-picking a better number. Test and unseen_template were not
    # consulted, then or now.
    top = max(t["val_pr_auc"] for t in trials)
    contenders = [t for t in trials if top - t["val_pr_auc"] <= SELECTION_TOLERANCE]
    best = sorted(contenders, key=lambda t: (t["max_depth"], t["n_estimators"],
                                             -t["val_pr_auc"]))[0]
    chosen = {k: best[k] for k in ("max_depth", "learning_rate", "n_estimators")}
    print("  best val PR-AUC: %.4f; %d candidate(s) within %.3f of it"
          % (top, len(contenders), SELECTION_TOLERANCE))
    print("  chosen         : %s  (val PR-AUC %.4f, simplest within tolerance)"
          % (chosen, best["val_pr_auc"]))

    # --- final fit ---------------------------------------------------------
    final_params = dict(FIXED_PARAMS, **chosen)
    started = time.time()
    model = xgb.XGBClassifier(**final_params)
    model.fit(X_train, y_train)
    seconds = time.time() - started

    refit = xgb.XGBClassifier(**final_params)
    refit.fit(X_train, y_train)
    reproduced = bool(np.array_equal(model.predict_proba(X_val),
                                     refit.predict_proba(X_val)))
    print("  fit            : %.2fs, refit reproduces predictions exactly: %s"
          % (seconds, reproduced))
    if not reproduced:
        raise SystemExit("refit did not reproduce identical predictions; the "
                         "configuration is not deterministic")

    os.makedirs(args.out, exist_ok=True)
    # XGBoost's own binary format. The booster is written as classifier.ubj so
    # the sidecar can keep classifier.json - `artifacts.path_for` deliberately
    # skips .json when locating the model file.
    model_path = os.path.join(args.out, "%s.ubj" % ARTIFACT_NAME)
    model.save_model(model_path)

    booster = model.get_booster()
    importance = {}
    for kind in ("gain", "weight", "cover"):
        raw = booster.get_score(importance_type=kind)
        # Booster keys are f0..f44 positions into the fusion view.
        importance[kind] = {
            train["feature_names"][int(k[1:])]: float(v) for k, v in raw.items()
        }

    meta = V.view_compatibility(MODEL_VIEW)
    meta.update({
        "name": ARTIFACT_NAME,
        "model_type": "xgboost.XGBClassifier",
        "model_version": CLASSIFIER_MODEL_VERSION,
        "version": CLASSIFIER_MODEL_VERSION,
        "trained_at": _now(),
        "artifact_file": os.path.basename(model_path),
        "score_direction": "higher_is_more_likely_manipulated",
        "labels": {"genuine": 0, "forged": 1},
        "hyperparameters": final_params,
        "random_seed": SEED,
        "selection": {
            "method": "fixed grid of %d candidates, ranked by validation PR-AUC"
                      % len(GRID),
            "selection_split": "val",
            "selection_metric": "average_precision (PR-AUC)",
            "tie_break": "among candidates within %.3f PR-AUC of the best, "
                         "prefer smaller max_depth, then fewer trees"
                         % SELECTION_TOLERANCE,
            "selection_tolerance": SELECTION_TOLERANCE,
            "best_val_pr_auc": top,
            "candidates": trials,
            "chosen": chosen,
            "note": "test and unseen_template were not read during selection",
        },
        "training": {
            "fit_splits": ["train"],
            "fit_rule": "split == 'train' (both classes)",
            "n_samples": train["n_samples"],
            "n_features": train["n_features"],
            "class_counts": {"genuine": int((y_train == 0).sum()),
                             "forged": int((y_train == 1).sum())},
            "train_template_families": len({r["template_id"] for r in train["rows"]}),
            "val_template_families": len({r["template_id"] for r in val["rows"]}),
            "manifest_fingerprint": CM.manifest_fingerprint(rows),
            "manifest_path": os.path.relpath(args.manifest, ML_DIR),
            "images_dir": os.path.relpath(args.images, ML_DIR),
            "fit_seconds": round(seconds, 3),
            "refit_reproduced_predictions": reproduced,
        },
        "preprocessing": {
            "densification": "features.views.model_input('fusion', sparse)",
            "allow_missing": True,
            "imputation": "none - absences stay NaN and XGBoost splits on them",
            "scaler": None,
            "uses_missing_mask": False,
            "all_nan_features": all_nan,
            "all_nan_feature_count": len(all_nan),
            "upstream_scores_populated": False,
            "upstream_scores_note":
                "visual_cnn_score and anomaly_iforest_score are in the fusion "
                "view and were left missing. Populating them is fusion, which "
                "is a separate stage.",
        },
        "feature_importance": importance,
        "known_limitations": [
            "Every forgery in training came from this project's own generator; "
            "the separating features are largely the ones it was told to "
            "disturb. Performance here is an upper bound on real forgeries.",
            "%d of %d view features were entirely absent, including both "
            "upstream model scores." % (len(all_nan), train["n_features"]),
            "Feature importance describes what the model used, not what causes "
            "forgery.",
            "No decision threshold has been chosen; probabilities are "
            "uncalibrated.",
        ],
        "environment": {
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "platform": sys.platform,
            "numpy": _version("numpy"),
            "scikit_learn": _version("sklearn"),
            "xgboost": _version("xgboost"),
        },
    })

    sidecar_path = os.path.join(args.out, "%s.json" % ARTIFACT_NAME)
    for _ in range(2):
        with open(sidecar_path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(meta, fh, indent=1)
            fh.write("\n")
        meta["artifact_sha256"] = A.digest(ARTIFACT_NAME)

    print("  artifact       : %s" % model_path)
    print("  sha256         : %s" % meta["artifact_sha256"][:32])

    from securecertify_ml import classifier as C
    C.load(force=True)
    print("  loads back     : %s" % C.is_available())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
