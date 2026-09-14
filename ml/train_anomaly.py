#!/usr/bin/env python
"""Fit the Isolation Forest anomaly model.

    ml/.venv/Scripts/python.exe ml/train_anomaly.py

Fits on GENUINE rows from the TRAIN split only, and writes a versioned artifact
plus a sidecar recording everything needed to reproduce it and everything
needed to refuse it later.

WHAT IT FITS ON, AND WHY THAT IS THE WHOLE DESIGN
-------------------------------------------------
DATASET.md 3 and 12 are explicit: Isolation Forest is the one stage trainable
without labelled forgeries, and it consumes genuine documents only. That is
what makes it worth having - it is the only model here that does not inherit
the bias of a forgery generator this project also wrote. Feeding it a single
tampered sample would trade that property away for nothing, since it has no
mechanism to use a label.

So the fit set is: split == "train" AND label == 0. Validation, test and the
unseen-template holdout are never touched by this script; evaluation lives in
eval_anomaly.py, which loads the saved artifact and never fits.

NO THRESHOLD IS CHOSEN HERE
---------------------------
`contamination` is left at "auto" and `predict()` is never called. Both imply a
decision boundary, and picking one is a separate question that needs an
operating-point analysis this phase does not do. What is saved is a scorer.

DETERMINISM
-----------
`random_state` is fixed and `n_jobs=1`. Re-running this script on the same
corpus reproduces the same forest, which is checked by re-fitting and comparing
scores before the artifact is written - a model nobody can reproduce is a model
nobody can review.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import corpus_matrix as CM                                     # noqa: E402
import smoke_test as SM                                        # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
MODELS_DIR = A.DATA_MODELS_DIR
ARTIFACT_NAME = "anomaly"
MODEL_VIEW = "anomaly"

# Bumped when the fitted model's definition changes: hyperparameters, fit set,
# or preprocessing. Independent of the schema and view versions, which describe
# the input rather than the model.
ANOMALY_MODEL_VERSION = "1.0.0"

# Deterministic and deliberately unremarkable. n_estimators is generous because
# the matrix is small and 43 columns of which 20 are constant give each tree
# little to work with; max_samples follows the paper's default of 256, which is
# the setting the isolation argument is actually made for.
HYPERPARAMETERS = {
    "n_estimators": 300,
    "max_samples": 256,
    "max_features": 1.0,
    "bootstrap": False,
    # "auto" leaves `offset_` at the paper's default. It is recorded for
    # completeness and is NOT a chosen threshold: this script never calls
    # predict(), and eval_anomaly.py scores with score_samples only.
    "contamination": "auto",
    "random_state": 20260906,
    "n_jobs": 1,
}


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat()


def build_sidecar(data, constant, seconds, reproduced):
    """Everything an artifact must carry to be reproducible and refusable."""
    meta = V.view_compatibility(MODEL_VIEW)          # schema + view blocks
    meta.update({
        "name": ARTIFACT_NAME,
        "model_type": "sklearn.ensemble.IsolationForest",
        "model_version": ANOMALY_MODEL_VERSION,
        "version": ANOMALY_MODEL_VERSION,
        "trained_at": _now(),
        "score_direction": "higher_is_more_unusual",
        "hyperparameters": dict(HYPERPARAMETERS),
        "random_seed": HYPERPARAMETERS["random_state"],
        "training": {
            "fit_splits": ["train"],
            "fit_labels": [0],
            "fit_rule": "split == 'train' AND label == 0 (genuine only)",
            "n_samples": data["n_samples"],
            "n_features": data["n_features"],
            "manifest_fingerprint": data["manifest_fingerprint"],
            "manifest_path": os.path.relpath(CM.DEFAULT_MANIFEST, ML_DIR),
            "images_dir": os.path.relpath(CM.DEFAULT_IMAGES, ML_DIR),
            "ocr_shards": [os.path.basename(p) for p in CM.ocr_shards()],
            "fit_seconds": round(seconds, 3),
            "refit_reproduced_scores": reproduced,
        },
        "preprocessing": {
            # No scaling, no PCA, no encoder of this module's own. Everything is
            # the schema's own densification, so the training matrix and a
            # request scored in production are built by identical code.
            "densification": "features.views.model_input('anomaly', sparse)",
            "allow_missing": False,
            "imputation": "per-feature schema.FeatureSpec.imputation",
            "imputation_values": {
                n: S.BY_NAME[n].imputation for n in data["feature_names"]
            },
            "scaler": None,
            # The mask is produced by the view and deliberately NOT appended to
            # the matrix: the model view is 43 features and adding 43 mask
            # columns would make the fitted input something the view does not
            # describe. The consequence is recorded in `known_limitations`.
            "uses_missing_mask": False,
        },
        "diagnostics": {
            "constant_features_in_fit": constant,
            "constant_feature_count": len(constant),
            "varying_feature_count": data["n_features"] - len(constant),
        },
        "known_limitations": [
            "Fitted on genuine documents only; a high score means 'unlike the "
            "genuine documents fitted on', never 'forged'.",
            "%d of %d view features were constant across the fit set, so the "
            "forest can draw no informative split on them."
            % (len(constant), data["n_features"]),
            "name_mismatch and date_order_violation are False on every genuine "
            "sample by construction, so the two most direct tampering signals "
            "are among the features this model can least see.",
            "The missing-mask is not part of the fitted matrix, so an imputed "
            "value and a measured value of the same magnitude are "
            "indistinguishable to the model.",
            "No decision threshold has been chosen; scores are uncalibrated.",
        ],
        "environment": {
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "platform": sys.platform,
            "numpy": _version("numpy"),
            "scikit_learn": _version("sklearn"),
            "joblib": _version("joblib"),
        },
    })
    return meta


def _version(module):
    try:
        return __import__(module).__version__
    except Exception:                                 # pragma: no cover
        return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default=CM.DEFAULT_MANIFEST)
    ap.add_argument("--images", default=CM.DEFAULT_IMAGES)
    ap.add_argument("--out", default=MODELS_DIR)
    args = ap.parse_args(argv)

    try:
        import joblib
        import numpy as np
        from sklearn.ensemble import IsolationForest
    except ImportError as exc:
        print("scikit-learn / numpy / joblib are required: %s" % exc)
        return 2

    print("SecureCertify - Isolation Forest (anomaly stage)")
    print("  model view     : %s (%d features)"
          % (MODEL_VIEW, len(V.feature_names(MODEL_VIEW))))
    print("  schema         : v%s %s..."
          % (S.FEATURE_SCHEMA_VERSION, S.schema_fingerprint()[:16]))
    print("  view           : v%s %s..."
          % (V.MODEL_VIEW_VERSION, V.model_view_fingerprint(MODEL_VIEW)[:16]))

    rows = SM.load_manifest(args.manifest)
    ocr_by_id = SM.load_ocr(CM.ocr_shards())

    # THE fit set. Stated once, here, and recorded in the artifact.
    data = CM.build(MODEL_VIEW, rows=rows, ocr_by_id=ocr_by_id,
                    images=args.images, splits=("train",), labels=(0,))
    data["manifest_fingerprint"] = CM.manifest_fingerprint(rows)

    # A loud guard rather than a comment: every row that reaches fit() must be
    # a genuine training row. If this ever fires, every metric downstream is
    # meaningless, and finding out here is far cheaper than finding out never.
    bad = [r for r in data["rows"] if r["split"] != "train" or r["label"] != 0]
    if bad:
        raise SystemExit("fit set contaminated: %d row(s) outside train/genuine, "
                         "first is %r" % (len(bad), bad[0]))

    constant = CM.constant_columns(data["X"], data["feature_names"])
    print("  fit set        : %d genuine train rows x %d features"
          % (data["n_samples"], data["n_features"]))
    print("  constant cols  : %d (%d actually vary)"
          % (len(constant), data["n_features"] - len(constant)))

    X = np.asarray(data["X"], dtype=float)
    if not np.isfinite(X).all():
        raise SystemExit("fit matrix contains non-finite values; the anomaly "
                         "view is contracted to be dense and finite")

    import time
    started = time.time()
    model = IsolationForest(**HYPERPARAMETERS).fit(X)
    seconds = time.time() - started

    # Determinism check before anything is written. Same seed, same data, same
    # scores - to the bit, not approximately.
    refit = IsolationForest(**HYPERPARAMETERS).fit(X)
    reproduced = bool(np.array_equal(model.score_samples(X), refit.score_samples(X)))
    print("  fit            : %.2fs, refit reproduces scores exactly: %s"
          % (seconds, reproduced))
    if not reproduced:
        raise SystemExit("refit did not reproduce identical scores; the "
                         "configuration is not deterministic and the artifact "
                         "would not be reviewable")

    os.makedirs(args.out, exist_ok=True)
    model_path = os.path.join(args.out, "%s.joblib" % ARTIFACT_NAME)
    joblib.dump(model, model_path)

    meta = build_sidecar(data, constant, seconds, reproduced)
    meta["artifact_file"] = os.path.basename(model_path)
    with open(os.path.join(args.out, "%s.json" % ARTIFACT_NAME), "w",
              encoding="utf-8", newline="\n") as fh:
        json.dump(meta, fh, indent=1)
        fh.write("\n")

    # The sha256 is recorded only after the file exists, then rewritten in, so
    # the sidecar identifies the exact bytes on disk.
    meta["artifact_sha256"] = A.digest(ARTIFACT_NAME)
    with open(os.path.join(args.out, "%s.json" % ARTIFACT_NAME), "w",
              encoding="utf-8", newline="\n") as fh:
        json.dump(meta, fh, indent=1)
        fh.write("\n")

    print("  artifact       : %s" % model_path)
    print("  sha256         : %s" % meta["artifact_sha256"][:32])
    print("  manifest fp    : %s..." % data["manifest_fingerprint"][:16])

    # Prove the artifact this script just wrote is one the loader accepts.
    from securecertify_ml import anomaly as AN
    AN.load(force=True)
    print("  loads back     : %s" % AN.is_available())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
