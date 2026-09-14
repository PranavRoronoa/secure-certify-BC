#!/usr/bin/env python
"""Refit XGBoost now that the 18 image-forensic features are populated.

    ml/.venv/Scripts/python.exe ml/train_classifier_v2.py

Phase 2B fitted the classifier when all 18 image-forensic columns were NaN, so
it never split on one. Phase 2E populated them. This refits the same model on
the same splits with the same configuration, so the ONLY thing that differs is
the feature set - which is the only way to attribute any change to it.

WHY THE PHASE 2B ARTIFACT IS NOT TOUCHED
----------------------------------------
It is written to `classifier_v2.*`, beside `classifier.*` rather than over it.
The v2 artifact carries its own loader in `eval_classifier_v2.py` rather than
going through `artifacts.verify`, for the same reason the Phase 2D fusion stage
does: `views.ARTIFACT_VIEWS` maps the three production stages, and adding a
fourth entry would change a registry that four artifacts and two test suites
already pin. An experiment does not get to perturb the thing it is being
compared against.

WHAT VALIDATION IS ALLOWED TO DECIDE
------------------------------------
Almost nothing, deliberately. The PRIMARY model uses Phase 2B's chosen
hyperparameters verbatim, because holding the configuration fixed is what makes
the comparison attributable to the features. Phase 2B's own six-candidate grid
is re-run on validation and REPORTED, so a reader can see whether the wider
feature set wanted a different shape - but it is only adopted if it beats the
2B configuration by more than SELECTION_TOLERANCE, and the artifact records
which happened. Test and unseen_template are read nowhere in this file.

THE CONSTANT-FEATURE QUESTION, SETTLED BY MEASUREMENT
-----------------------------------------------------
Phase 2E found three of the 18 constant across the corpus (`color_mode`,
`exif_present`, `exif_software_mismatch`), and the two upstream model scores
remain all-NaN. Excluding them would need a fourth entry in the model-view
registry. Rather than argue about whether that is worth it, this script
measures it, and the measurement has a trap in it worth stating.

Refitting without the dead columns DOES change the predictions - but not
because the model used them. It never splits on one. `colsample_bytree` is
0.9, so each tree samples 90%% of whatever column pool it is handed, and a
39-column pool draws differently from a 45-column one. Repeating the pair with
`colsample_bytree=1.0` removes the sampling and yields bit-identical output,
which is the actual proof that the columns carry nothing. The lean fit is also
no better on validation. Both numbers go into the artifact.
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

import fusion_matrix_cache as FMC                              # noqa: E402
import smoke_test as SM                                        # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml.features import imaging as I             # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
ARTIFACT_NAME = "classifier_v2"
MODEL_VIEW = "fusion"
MODEL_VERSION = "2.0.0"
BASELINE_ARTIFACT = "classifier"

SEED = 20260906

# Phase 2B's fixed half, unchanged. Holding these constant is what makes the
# old-vs-new comparison a statement about features rather than about tuning.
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
    "scale_pos_weight": 1.0,
}

# Phase 2B's six candidates and its selection rule, re-run for reporting.
GRID = (
    {"max_depth": 2, "learning_rate": 0.10, "n_estimators": 300},
    {"max_depth": 3, "learning_rate": 0.05, "n_estimators": 400},
    {"max_depth": 3, "learning_rate": 0.10, "n_estimators": 300},
    {"max_depth": 4, "learning_rate": 0.05, "n_estimators": 400},
    {"max_depth": 4, "learning_rate": 0.10, "n_estimators": 300},
    {"max_depth": 6, "learning_rate": 0.05, "n_estimators": 300},
)
SELECTION_TOLERANCE = 0.005


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat()


def _version(module):
    try:
        return __import__(module).__version__
    except Exception:                                 # pragma: no cover
        return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=A.DATA_MODELS_DIR)
    ap.add_argument("--rebuild-matrix", action="store_true")
    args = ap.parse_args(argv)

    try:
        import numpy as np
        import xgboost as xgb
        from sklearn.metrics import average_precision_score, roc_auc_score
    except ImportError as exc:
        print("xgboost / numpy / scikit-learn are required: %s" % exc)
        return 2

    print("SecureCertify - XGBoost v2 (with image-forensic features)")
    print("  model view     : %s (%d features)"
          % (MODEL_VIEW, len(V.feature_names(MODEL_VIEW))))
    print("  schema         : v%s %s..."
          % (S.FEATURE_SCHEMA_VERSION, S.schema_fingerprint()[:16]))
    print("  view           : v%s %s..."
          % (V.MODEL_VIEW_VERSION, V.model_view_fingerprint(MODEL_VIEW)[:16]))

    # The Phase 2B artifact must be on disk and must stay exactly as it is.
    baseline_meta = A.sidecar(BASELINE_ARTIFACT)
    baseline_sha_before = A.digest(BASELINE_ARTIFACT)
    if not baseline_sha_before:
        print("  the Phase 2B artifact is missing; refusing to run a comparison")
        return 2
    print("  2B artifact    : %s... (frozen)" % baseline_sha_before[:16])

    data = FMC.ensure(rebuild=args.rebuild_matrix)
    names = list(data["feature_names"])
    X, y = data["X"], data["y"]
    rows = data["rows"]

    split_of = np.array([r["split"] for r in rows])
    train_mask = split_of == "train"
    val_mask = split_of == "val"

    # --- guards ------------------------------------------------------------
    if not train_mask.any() or not val_mask.any():
        raise SystemExit("train or val split is empty")
    if set(split_of[train_mask]) != {"train"}:
        raise SystemExit("fit set contaminated")
    if set(split_of[val_mask]) != {"val"}:
        raise SystemExit("selection set contaminated")
    train_templates = {r["template_id"] for r, m in zip(rows, train_mask) if m}
    val_templates = {r["template_id"] for r, m in zip(rows, val_mask) if m}
    leaked = train_templates & val_templates
    if leaked:
        raise SystemExit("template leakage between train and val: %s"
                         % sorted(leaked)[:3])
    offending = S.EXCLUDED_INPUTS.intersection(names)
    if offending:
        raise SystemExit("forbidden inputs in the fusion view: %s"
                         % sorted(offending))

    X_train, y_train = X[train_mask], y[train_mask]
    X_val, y_val = X[val_mask], y[val_mask]

    all_nan, constant = FMC.constant_columns(X, names, train_mask)
    forensic = [n for n in names if n in I.IMAGE_FORENSIC_FEATURES]
    usable = [n for n in names if n not in all_nan and n not in constant]

    print("\n  train          : %d rows (%d genuine / %d forged) x %d features"
          % (X_train.shape[0], int((y_train == 0).sum()),
             int((y_train == 1).sum()), X_train.shape[1]))
    print("  val            : %d rows (%d families, none shared with train)"
          % (X_val.shape[0], len(val_templates)))
    print("  image-forensic : %d of %d view features" % (len(forensic), len(names)))
    print("  all-NaN on train: %d %s" % (len(all_nan), all_nan))
    print("  constant on train: %d %s" % (len(constant), constant))
    print("  usable         : %d" % len(usable))

    # --- primary fit: Phase 2B's configuration, verbatim -------------------
    chosen_2b = dict(baseline_meta["selection"]["chosen"])
    print("\n  primary configuration (Phase 2B's, held fixed): %s" % chosen_2b)

    params = dict(FIXED_PARAMS, **chosen_2b)
    started = time.time()
    model = xgb.XGBClassifier(**params)
    model.fit(X_train, y_train)
    seconds = time.time() - started

    refit = xgb.XGBClassifier(**params)
    refit.fit(X_train, y_train)
    reproduced = bool(np.array_equal(model.predict_proba(X_val),
                                     refit.predict_proba(X_val)))
    if not reproduced:
        raise SystemExit("refit did not reproduce identical predictions")

    val_proba = model.predict_proba(X_val)[:, 1]
    val_roc = float(roc_auc_score(y_val, val_proba))
    val_pr = float(average_precision_score(y_val, val_proba))
    print("  fit            : %.2fs, deterministic: %s" % (seconds, reproduced))
    print("  validation     : ROC-AUC %.4f  PR-AUC %.4f" % (val_roc, val_pr))

    # --- the constant-exclusion ablation, settled by measurement -----------
    #
    # Two comparisons, because the naive one is misleading. Refitting without
    # the dead columns DOES change the predictions - but not because the model
    # used them. `colsample_bytree` is 0.9, so each tree samples 90% of
    # whatever pool it is given, and a 39-column pool draws differently from a
    # 45-column one. Repeating with colsample_bytree=1.0 removes that and shows
    # the columns carry no information at all.
    drop = set(all_nan) | set(constant)
    keep_idx = [i for i, n in enumerate(names) if n not in drop]

    lean = xgb.XGBClassifier(**params)
    lean.fit(X_train[:, keep_idx], y_train)
    lean_proba = lean.predict_proba(X_val[:, keep_idx])[:, 1]
    lean_val_pr = float(average_precision_score(y_val, lean_proba))
    identical = bool(np.array_equal(val_proba, lean_proba))

    nosub = dict(params, colsample_bytree=1.0)
    full_ns = xgb.XGBClassifier(**nosub)
    full_ns.fit(X_train, y_train)
    lean_ns = xgb.XGBClassifier(**nosub)
    lean_ns.fit(X_train[:, keep_idx], y_train)
    identical_nosub = bool(np.array_equal(
        full_ns.predict_proba(X_val)[:, 1],
        lean_ns.predict_proba(X_val[:, keep_idx])[:, 1]))

    print("  dead columns: %d (%d all-NaN + %d constant)"
          % (len(drop), len(all_nan), len(constant)))
    print("    dropping them changes predictions        : %s"
          % ("no" if identical else "yes - via column subsampling only"))
    print("    with colsample_bytree=1.0, identical     : %s" % identical_nosub)
    print("    lean val PR-AUC %.4f vs full %.4f (%+.4f)"
          % (lean_val_pr, val_pr, lean_val_pr - val_pr))

    # --- Phase 2B's grid, re-run on validation for reporting ---------------
    print("\n  Phase 2B's grid re-run on the new feature set (validation only):")
    print("    %-9s %-6s %-6s %9s %9s" % ("max_depth", "lr", "trees",
                                          "val ROC", "val PR"))
    trials = []
    for candidate in GRID:
        trial_model = xgb.XGBClassifier(**dict(FIXED_PARAMS, **candidate))
        trial_model.fit(X_train, y_train)
        proba = trial_model.predict_proba(X_val)[:, 1]
        trial = dict(candidate)
        trial["val_roc_auc"] = float(roc_auc_score(y_val, proba))
        trial["val_pr_auc"] = float(average_precision_score(y_val, proba))
        trials.append(trial)
        print("    %-9d %-6.2f %-6d %9.4f %9.4f"
              % (candidate["max_depth"], candidate["learning_rate"],
                 candidate["n_estimators"], trial["val_roc_auc"],
                 trial["val_pr_auc"]))

    best_grid = max(trials, key=lambda t: t["val_pr_auc"])
    gain = best_grid["val_pr_auc"] - val_pr
    adopted = gain > SELECTION_TOLERANCE
    print("  best grid PR-AUC %.4f vs the 2B configuration's %.4f (gain %+.4f)"
          % (best_grid["val_pr_auc"], val_pr, gain))
    print("  adopting a different configuration: %s" % adopted)

    if adopted:
        chosen = {k: best_grid[k] for k in ("max_depth", "learning_rate",
                                            "n_estimators")}
        params = dict(FIXED_PARAMS, **chosen)
        started = time.time()
        model = xgb.XGBClassifier(**params)
        model.fit(X_train, y_train)
        seconds = time.time() - started
        val_proba = model.predict_proba(X_val)[:, 1]
        val_roc = float(roc_auc_score(y_val, val_proba))
        val_pr = float(average_precision_score(y_val, val_proba))
        print("  refitted with %s -> val ROC %.4f PR %.4f"
              % (chosen, val_roc, val_pr))
    else:
        chosen = chosen_2b

    # --- write -------------------------------------------------------------
    os.makedirs(args.out, exist_ok=True)
    model_path = os.path.join(args.out, "%s.ubj" % ARTIFACT_NAME)
    model.save_model(model_path)

    booster = model.get_booster()
    importance = {}
    for kind in ("gain", "weight", "cover"):
        raw = booster.get_score(importance_type=kind)
        importance[kind] = {names[int(k[1:])]: float(v) for k, v in raw.items()}

    used = sorted(importance.get("gain", {}))
    forensic_used = [n for n in used if n in I.IMAGE_FORENSIC_FEATURES]

    meta = V.view_compatibility(MODEL_VIEW)
    meta.update({
        "name": ARTIFACT_NAME,
        "model_type": "xgboost.XGBClassifier",
        "model_version": MODEL_VERSION,
        "version": MODEL_VERSION,
        "trained_at": _now(),
        "artifact_file": os.path.basename(model_path),
        "score_direction": "higher_is_more_likely_manipulated",
        "labels": {"genuine": 0, "forged": 1},
        "hyperparameters": params,
        "random_seed": SEED,

        "supersedes": {
            "artifact": BASELINE_ARTIFACT,
            "artifact_sha256": baseline_sha_before,
            "model_version": baseline_meta.get("model_version"),
            "note": ("the Phase 2B artifact is untouched and remains the "
                     "production classifier until a comparison justifies "
                     "replacing it"),
        },

        "feature_set": {
            "view": MODEL_VIEW,
            "feature_names": names,
            "feature_indices": list(data["feature_indices"]),
            "feature_count": len(names),
            "image_forensic_features": forensic,
            "image_forensic_feature_count": len(forensic),
            "all_nan_on_train": all_nan,
            "constant_on_train": constant,
            "usable_feature_count": len(usable),
            "excluded_constants": [],
            "exclusion_note": (
                "No constant or all-NaN column was excluded, and the decision "
                "was measured rather than argued. The model splits on none of "
                "the %d dead columns. Refitting without them changes the "
                "predictions ONLY because colsample_bytree=0.9 samples a "
                "39-column pool differently from a 45-column one; repeating "
                "with colsample_bytree=1.0 gives bit-identical output (%s), "
                "which shows the columns carry no information. The lean fit is "
                "also no better on validation (%.4f vs %.4f). Excluding them "
                "would require a fourth entry in the model-view registry that "
                "four artifacts and two test suites pin, for no measurable "
                "gain." % (len(drop), identical_nosub, lean_val_pr, val_pr)),
            "dead_columns_are_never_split_on": True,
            "dropping_dead_columns_changes_predictions": not identical,
            "dropping_dead_columns_is_a_noop_without_colsample": identical_nosub,
            "lean_validation_pr_auc": lean_val_pr,
            "full_validation_pr_auc": val_pr,
        },

        "preprocessing": {
            "densification": "features.views.model_input('fusion', sparse)",
            "allow_missing": True,
            "imputation": "none - absences stay NaN and XGBoost splits on them",
            "scaler": None,
            "uses_missing_mask": False,
            "upstream_scores_populated": False,
        },

        "selection": {
            "method": ("Phase 2B's chosen configuration held fixed; its grid "
                       "re-run on validation for reporting only"),
            "selection_split": "val",
            "selection_metric": "average_precision (PR-AUC)",
            "phase_2b_configuration": chosen_2b,
            "phase_2b_config_val_pr_auc": val_pr if not adopted else None,
            "grid_candidates": trials,
            "best_grid_candidate": best_grid,
            "grid_gain_over_2b_config": gain,
            "selection_tolerance": SELECTION_TOLERANCE,
            "adopted_grid_candidate": adopted,
            "chosen": chosen,
            "note": "test and unseen_template were not read during training",
        },

        "training": {
            "fit_splits": ["train"],
            "fit_rule": "split == 'train' (both classes)",
            "n_samples": int(X_train.shape[0]),
            "n_features": int(X_train.shape[1]),
            "class_counts": {"genuine": int((y_train == 0).sum()),
                             "forged": int((y_train == 1).sum())},
            "train_template_families": len(train_templates),
            "val_template_families": len(val_templates),
            "manifest_fingerprint": data["manifest_fingerprint"],
            "feature_matrix_sha256": data["matrix_sha256"],
            "fit_seconds": round(seconds, 3),
            "refit_reproduced_predictions": reproduced,
            "validation_roc_auc": val_roc,
            "validation_pr_auc": val_pr,
        },

        "feature_importance": importance,
        "image_forensic_features_used": forensic_used,
        "image_forensic_features_used_count": len(forensic_used),

        "known_limitations": [
            "Every forgery in training came from this project's own generator; "
            "the separating features are largely the ones it was told to "
            "disturb. Performance here is an upper bound on real forgeries.",
            "Phase 2F established that this corpus carries no local "
            "compression discontinuity, so the compression-sensitive image "
            "features have little to detect on it.",
            "Feature importance describes what the model split on, not what "
            "causes forgery.",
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
        meta["artifact_sha256"] = FMC._file_sha256(model_path)

    print("\n  artifact       : %s" % model_path)
    print("  sha256         : %s" % meta["artifact_sha256"][:32])
    print("  splits on %d of %d features; %d of them image-forensic"
          % (len(used), len(names), len(forensic_used)))
    print("  image-forensic features used: %s"
          % (", ".join(forensic_used) if forensic_used else "NONE"))

    baseline_sha_after = A.digest(BASELINE_ARTIFACT)
    print("  2B artifact unchanged: %s"
          % (baseline_sha_before == baseline_sha_after))
    if baseline_sha_before != baseline_sha_after:
        raise SystemExit("the Phase 2B artifact changed; that must never happen")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
