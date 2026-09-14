"""Stage 4 - anomaly detection.

Unsupervised outlier scoring over the feature vector (IsolationForest from
scikit-learn). Answers "is this certificate unlike the ones this platform
normally sees?", which is a different and more attainable question than "is
this certificate forged".

This stage exists because supervised fraud detection needs labelled forgeries,
and a final-year project will not have a credible corpus of them. Anomaly
detection needs only genuine documents, which the platform already
accumulates - and which is why this stage, alone among the three, does not
inherit the synthesis bias of a generator this project also wrote.

The obvious trap: RARITY IS NOT FRAUD. An unusual but legitimate certificate -
a rare course, an old template, a poor scan - will score high here. That is why
the output is advisory, why every indicator names the feature that drove it,
and why this can never gate access on its own.

WHAT IT IS FITTED ON
--------------------
Genuine rows from the TRAIN split only. Not validation, not test, not the
unseen-template holdout, and not a single forged sample. The model has never
been shown what a forgery looks like; a high score means "unlike the genuine
documents I was fitted on", nothing more.

A CONSEQUENCE WORTH STATING
---------------------------
Fitting on genuine data means every feature that is constant across genuine
documents is constant in training - including `name_mismatch` and
`date_order_violation`, which are False on every genuine certificate by
construction. Isolation Forest draws split thresholds between the minimum and
maximum a feature takes within a node, so a feature with no spread in training
yields no useful split, and a novel value at scoring time is close to
invisible to it. The two most direct tampering signals in the vector are
therefore among the ones this model can least see. That is not a defect in the
model; it is the price of not needing labels, and it is precisely why the
fusion classifier exists.

SCORE CONVENTION
----------------
`score_samples` in scikit-learn returns higher values for MORE normal points.
This module negates it, so the number it reports rises with unusualness, in
the direction every caller expects. `predict()` and `contamination` are
deliberately unused: they imply a decision threshold, and choosing one is a
separate decision this stage does not make.
"""

from __future__ import annotations

import json
import os

from ..features import views as V
from ..features.schema import SchemaError

ARTIFACT_NAME = "anomaly"
MODEL_VIEW = "anomaly"

# Higher = more unusual. Recorded so a consumer never has to guess which way
# the number points, and so a future change of convention is a visible one.
SCORE_DIRECTION = "higher_is_more_unusual"


class AnomalyError(SchemaError):
    """The anomaly artifact is missing, unreadable, or does not match."""


def _paths():
    from .. import artifacts

    return artifacts.path_for(ARTIFACT_NAME), artifacts.sidecar(ARTIFACT_NAME)


def sidecar() -> dict:
    from .. import artifacts

    return artifacts.sidecar(ARTIFACT_NAME)


def verify() -> None:
    """Raise unless a loadable artifact matching this build is on disk.

    Delegates to `artifacts.verify`, which checks the canonical schema
    fingerprint AND the model-view fingerprint. The view check is the one that
    matters here: this stage's input narrowed from 46 features to 43 in Phase
    1H without the 48-feature schema moving at all, so an artifact fitted on
    the wider view would pass every schema check and then be handed a vector
    three columns short.
    """
    from .. import artifacts

    artifacts.verify(ARTIFACT_NAME)


def is_available() -> bool:
    """True only when scikit-learn is importable AND a matching artifact loads."""
    try:
        import sklearn  # noqa: F401
    except ImportError:
        return False
    try:
        verify()
    except Exception:
        return False
    return True


_CACHE = {}


def load(force=False):
    """Load the fitted estimator, after verifying it matches this build.

    Cached by (path, mtime): a long-lived process should not re-read the model
    per request, and should not keep serving a stale one after it is replaced.
    """
    verify()
    path, meta = _paths()
    if path is None:
        raise AnomalyError("no anomaly artifact on disk")

    key = (path, os.path.getmtime(path))
    if not force and key in _CACHE:
        return _CACHE[key], meta

    try:
        import joblib
    except ImportError as exc:                       # pragma: no cover
        raise AnomalyError("joblib is required to load the anomaly model") from exc

    try:
        model = joblib.load(path)
    except Exception as exc:
        raise AnomalyError("anomaly artifact could not be loaded: %s" % exc) from exc

    _CACHE.clear()
    _CACHE[key] = model
    return model, meta


def score_matrix(X):
    """Anomaly scores for a list of already-built model-view vectors.

    Returns a list of floats, higher meaning more unusual. The caller is
    responsible for having built `X` through `views.model_input("anomaly", ...)`;
    the width is checked here because a silently mis-shaped matrix is the one
    error that would otherwise produce plausible numbers.
    """
    model, _meta = load()
    expected = len(V.feature_names(MODEL_VIEW))
    for i, row in enumerate(X):
        if len(row) != expected:
            raise AnomalyError(
                "row %d has %d features, the anomaly view defines %d"
                % (i, len(row), expected)
            )
    return [-float(v) for v in model.score_samples(X)]


def score(features: dict):
    """Return (score, [indicator, ...]) for one sparse feature dict.

    The score is the raw anomaly score, NOT a probability and NOT calibrated to
    0..1: no threshold has been chosen for this stage, and rescaling an
    uncalibrated number into a familiar-looking range is how an advisory signal
    starts being read as a verdict.

    Indicators name the features that were actually measured, so a reader can
    see what the number was computed from rather than taking it on trust.
    """
    vector = V.model_input(MODEL_VIEW, features)
    value = score_matrix([vector["values"]])[0]

    measured = [
        name for name, missing in zip(vector["feature_names"], vector["missing_mask"])
        if not missing
    ]
    indicators = [{
        "code": "ANOMALY_SCORE",
        "score": value,
        "direction": SCORE_DIRECTION,
        "measured_feature_count": len(measured),
        "imputed_feature_count": len(vector["feature_names"]) - len(measured),
        "view": MODEL_VIEW,
    }]
    return value, indicators


def describe() -> dict:
    """What is loaded, for the response envelope and for debugging."""
    meta = sidecar()
    block = meta.get("model_view") if isinstance(meta, dict) else None
    return {
        "stage": ARTIFACT_NAME,
        "available": is_available(),
        "score_direction": SCORE_DIRECTION,
        "model_type": meta.get("model_type") if isinstance(meta, dict) else None,
        "trained_at": meta.get("trained_at") if isinstance(meta, dict) else None,
        "training_sample_count": (meta.get("training", {}) or {}).get("n_samples")
        if isinstance(meta, dict) else None,
        "model_view": block.get("view") if isinstance(block, dict) else None,
        "model_view_fingerprint": (block or {}).get("model_view_fingerprint")
        if isinstance(block, dict) else None,
        "feature_schema_fingerprint": meta.get("feature_schema_fingerprint")
        if isinstance(meta, dict) else None,
    }
