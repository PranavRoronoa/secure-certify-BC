"""Stage 5 - structured-feature classification.

A gradient-boosted classifier (XGBoost) over the 45-feature fusion model view.
Unlike the anomaly stage it is SUPERVISED: it is fitted on labelled genuine and
forged rows, so it can learn the features that actually separate them rather
than only what "unusual" looks like.

WHAT IT IS AND IS NOT
---------------------
The output is a probability that the document LOOKS manipulated, given the OCR
and consistency features extracted from it. It is one input to `risk_level`,
never the verdict, and it says nothing about whether a certificate is
authentic - SHA-256 fingerprinting, the ledger record, revocation state and
access authorization remain the only authoritative checks.

THE BIAS IT INHERITS AND THE ANOMALY STAGE DOES NOT
---------------------------------------------------
Every forgery it was trained on came from a generator this project also wrote.
The features that separate the classes are, to a large degree, the features
that generator was told to disturb. A real forger does not consult
`tamper.py`. So a strong score here is an upper bound on real-world
performance, and the gap between the `test` split and the `unseen_template`
holdout is the closest thing available to an honest estimate.

This is exactly why DATASET.md keeps the Isolation Forest around despite its
weak numbers: it never saw a synthetic forgery, so when the two disagree the
disagreement is informative and should be reported rather than averaged away.

FUSION IS NOT BUILT HERE
------------------------
The fusion view contains `visual_cnn_score` and `anomaly_iforest_score`. Both
are left MISSING - XGBoost handles NaN natively and simply never splits on
them. Populating them would be fusion, which is a later stage with its own
leakage questions (an anomaly score computed by a model fitted on the same
rows is not a free feature). The artifact records that they were absent.
"""

from __future__ import annotations

import os

from ..features import views as V
from ..features.schema import SchemaError

ARTIFACT_NAME = "classifier"
MODEL_VIEW = "fusion"

# Higher = more likely to look manipulated. Recorded so no consumer has to
# infer the direction, and so a change of convention would be visible.
SCORE_DIRECTION = "higher_is_more_likely_manipulated"

# The two features that must stay empty until fusion is a deliberate stage.
UPSTREAM_SCORE_FEATURES = ("visual_cnn_score", "anomaly_iforest_score")


class ClassifierError(SchemaError):
    """The classifier artifact is missing, unreadable, or does not match."""


def sidecar() -> dict:
    from .. import artifacts

    return artifacts.sidecar(ARTIFACT_NAME)


def verify() -> None:
    """Raise unless a loadable artifact matching this build is on disk.

    Checks the canonical schema fingerprint AND the model-view fingerprint. The
    view check is the one a schema check cannot do: the fusion view narrowed
    from 48 features to 45 in Phase 1H without the 48-feature schema moving, so
    an artifact fitted on the wider view would satisfy every schema check and
    then be handed a vector three columns short.
    """
    from .. import artifacts

    artifacts.verify(ARTIFACT_NAME)


def is_available() -> bool:
    try:
        import xgboost  # noqa: F401
    except ImportError:
        return False
    try:
        verify()
    except Exception:
        return False
    return True


_CACHE = {}


def load(force=False):
    """Load the fitted booster, after verifying it matches this build."""
    verify()
    from .. import artifacts

    path = artifacts.path_for(ARTIFACT_NAME)
    meta = artifacts.sidecar(ARTIFACT_NAME)
    if path is None:
        raise ClassifierError("no classifier artifact on disk")

    key = (path, os.path.getmtime(path))
    if not force and key in _CACHE:
        return _CACHE[key], meta

    try:
        import xgboost as xgb
    except ImportError as exc:                       # pragma: no cover
        raise ClassifierError("xgboost is required to load the classifier") from exc

    model = xgb.XGBClassifier()
    try:
        model.load_model(path)
    except Exception as exc:
        raise ClassifierError(
            "classifier artifact could not be loaded: %s" % exc) from exc

    _CACHE.clear()
    _CACHE[key] = model
    return model, meta


def _as_matrix(X):
    """List-of-rows (None for missing) -> float array with NaN for missing."""
    import numpy as np

    expected = len(V.feature_names(MODEL_VIEW))
    for i, row in enumerate(X):
        if len(row) != expected:
            raise ClassifierError(
                "row %d has %d features, the fusion view defines %d"
                % (i, len(row), expected))
    return np.array(
        [[np.nan if v is None else float(v) for v in row] for row in X],
        dtype=float)


def predict_matrix(X):
    """Probabilities for a list of already-built fusion-view vectors."""
    model, _meta = load()
    return [float(p) for p in model.predict_proba(_as_matrix(X))[:, 1]]


def predict(features: dict):
    """Return (probability, [indicator, ...]) for one sparse feature dict.

    The probability is the model's own output, uncalibrated and unthresholded.
    No decision boundary is applied here: choosing one is a separate decision
    that needs an operating-point analysis, and turning a score into a verdict
    inside the scorer is how an advisory signal stops being advisory.
    """
    vector = V.model_input(MODEL_VIEW, features)
    value = predict_matrix([vector["values"]])[0]

    measured = [name for name, v in zip(vector["feature_names"], vector["values"])
                if v is not None]
    indicators = [{
        "code": "CLASSIFIER_PROBABILITY",
        "probability": value,
        "direction": SCORE_DIRECTION,
        "measured_feature_count": len(measured),
        "missing_feature_count": len(vector["feature_names"]) - len(measured),
        "view": MODEL_VIEW,
    }]
    return value, indicators


def describe() -> dict:
    meta = sidecar()
    block = meta.get("model_view") if isinstance(meta, dict) else None
    training = meta.get("training", {}) if isinstance(meta, dict) else {}
    return {
        "stage": ARTIFACT_NAME,
        "available": is_available(),
        "score_direction": SCORE_DIRECTION,
        "model_type": meta.get("model_type") if isinstance(meta, dict) else None,
        "trained_at": meta.get("trained_at") if isinstance(meta, dict) else None,
        "training_sample_count": training.get("n_samples"),
        "model_view": block.get("view") if isinstance(block, dict) else None,
        "model_view_fingerprint": (block or {}).get("model_view_fingerprint")
        if isinstance(block, dict) else None,
        "feature_schema_fingerprint": meta.get("feature_schema_fingerprint")
        if isinstance(meta, dict) else None,
    }
