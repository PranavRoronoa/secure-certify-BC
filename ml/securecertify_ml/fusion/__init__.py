"""Stage 7 - evidence fusion.

Combines the three frozen base models into one advisory score. It fits nothing
about certificates: the only things it learns are three calibration curves and
they are learned from the validation split alone.

WHAT GOES IN - AND IT IS ONLY THIS
----------------------------------
Three numbers per sample:

    xgboost           P(manipulated) from the 45-feature fusion view
    efficientnet_b0   P(manipulated) from 224px pixels
    isolation_forest  raw outlier score, higher = more unusual

Nothing else. No SHA-256, no certificate status, no revocation state, no QR
token, no blockchain field, no provider identity, no id of any kind.
`assert_no_excluded_inputs` checks the input names against
`schema.EXCLUDED_INPUTS` on every call, so the claim is enforced rather than
documented. Those fields are authoritative state; a model that consumed them
would be laundering a database lookup into a probability.

WHY THE SCORES MUST BE CALIBRATED BEFORE THEY ARE ADDED
-------------------------------------------------------
The three numbers are not on the same scale and two of them are not
probabilities in any meaningful sense. XGBoost emits a genuine but uncalibrated
probability; the CNN emits a sigmoid compressed into roughly [0.41, 1.0] that
never says "clean"; Isolation Forest emits an unbounded outlier score that
happens to land near [0.39, 0.67]. Averaging those raw would not be evidence
fusion, it would be an arbitrary weighted sum of three different units - and
the CNN, whose scores are the highest and the least discriminative, would
dominate it.

So each base score is passed through its own one-dimensional logistic (Platt)
curve fitted on the VALIDATION split, which maps it to a comparable
P(manipulated), and the three are averaged with equal weights.

WHY EQUAL WEIGHTS
-----------------
Because a weight search on 960 validation rows selects noise. The three models
have genuinely different strengths - XGBoost on dates and names, the CNN on
partial replacement and copy-paste, Isolation Forest on almost nothing - and
the honest first experiment is to ask what plain evidence averaging does before
asking what a tuned combiner does. The weights are recorded in the artifact so
that a later phase changing them is a visible change.

WHAT THIS STAGE CANNOT FIX
--------------------------
Calibration is fitted on validation and validation holds 8 template families.
If a base model's score distribution shifts between layouts - and the CNN's
demonstrably does, its Phase 2C validation thresholds landing at 3.6x their
intended false-positive rate on test - then the calibration shifts with it, and
so does any threshold derived from it. Fusion averages the base scores; it does
not repair them. Whether the threshold transferred is measured and reported,
never assumed.

NOT A VERDICT
-------------
One advisory number. SHA-256 fingerprinting, the ledger record, revocation
state and access authorisation remain the only authoritative checks.
"""

from __future__ import annotations

import hashlib
import json
import math
import os

from ..features import schema as S
from ..features.schema import SchemaError

ARTIFACT_NAME = "fusion"
FUSION_MODEL_VERSION = "1.0.0"

SCORE_DIRECTION = "higher_is_more_likely_manipulated"

# The three inputs, in the fixed order every vector uses.
FUSION_INPUTS = ("xgboost", "efficientnet_b0", "isolation_forest")

# Which frozen stage produces each input.
INPUT_STAGES = {
    "xgboost": "classifier",
    "efficientnet_b0": "visual",
    "isolation_forest": "anomaly",
}

CALIBRATION_METHOD = "platt"
CALIBRATION_DESCRIPTION = (
    "one-dimensional logistic regression per base score, p = sigmoid(a*s + b), "
    "fitted on the validation split only"
)

FUSION_METHOD = "equal_weight_mean_of_calibrated_probabilities"

# Where this stage keeps its two files. Deliberately NOT routed through
# `artifacts.verify`: that function refuses any stage without a
# `views.ARTIFACT_VIEWS` mapping, and giving fusion one would mean editing the
# model-view layer, which Phase 2D forbids. Fusion consumes model OUTPUTS, not
# a feature view, so it has nothing to map to. It carries its own verification
# instead, and that verification is strictly stronger: it pins the SHA-256 of
# all three base artifacts.
_ML_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MODELS_DIR = os.path.join(_ML_DIR, "data", "models")
MODEL_PATH = os.path.join(MODELS_DIR, "fusion.model.json")
SIDECAR_PATH = os.path.join(MODELS_DIR, "fusion.json")


class FusionError(SchemaError):
    """The fusion artifact is missing, unreadable, or does not match."""


def assert_no_excluded_inputs(names) -> None:
    """Refuse any input name on the authoritative-state list.

    `schema.EXCLUDED_INPUTS` names the fields that must never become a model
    feature: certificate status, SHA-256, QR token, revocation state,
    blockchain fields, provider identity, and every id. Checked here as well as
    in the extractor because this stage builds its vector from a different
    source and would not otherwise be covered by the extractor's allow-list.
    """
    offending = sorted(S.EXCLUDED_INPUTS.intersection(set(names)))
    if offending:
        raise FusionError(
            "forbidden inputs in the fusion vector: %s. These are "
            "authoritative state, not evidence." % ", ".join(offending))
    unexpected = [n for n in names if n not in FUSION_INPUTS]
    if unexpected:
        raise FusionError(
            "fusion consumes exactly %s; got unexpected %s"
            % (", ".join(FUSION_INPUTS), ", ".join(map(str, unexpected))))


def sigmoid(x):
    # Split by sign so neither branch overflows on an extreme score.
    if x >= 0:
        return 1.0 / (1.0 + math.exp(-x))
    e = math.exp(x)
    return e / (1.0 + e)


def calibrate(score, params) -> float:
    """One base score -> P(manipulated) under its fitted Platt curve."""
    return sigmoid(params["a"] * float(score) + params["b"])


def fuse(calibrated, weights) -> float:
    """Weighted mean of the calibrated probabilities, in FUSION_INPUTS order."""
    total = sum(weights[name] for name in FUSION_INPUTS)
    if total <= 0:
        raise FusionError("fusion weights must sum to a positive number")
    return sum(weights[name] * calibrated[name] for name in FUSION_INPUTS) / total


def model_fingerprint(model) -> str:
    """SHA-256 over the fusion parameters themselves.

    Separate from the artifact file's digest: this identifies the MATHS - the
    calibration coefficients, the weights and the threshold - independently of
    how the JSON happens to be formatted.
    """
    payload = {
        "calibration_method": model.get("calibration_method"),
        "calibration": model.get("calibration"),
        "weights": model.get("weights"),
        "threshold": model.get("threshold"),
        "inputs": list(FUSION_INPUTS),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"))
        .encode("utf-8")).hexdigest()


def file_sha256(path):
    if not os.path.isfile(path):
        return None
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def exists() -> bool:
    return os.path.isfile(MODEL_PATH) and os.path.isfile(SIDECAR_PATH)


def sidecar() -> dict:
    if not os.path.isfile(SIDECAR_PATH):
        return {}
    try:
        with open(SIDECAR_PATH, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def read_model() -> dict:
    if not os.path.isfile(MODEL_PATH):
        raise FusionError("no fusion model on disk")
    try:
        with open(MODEL_PATH, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as exc:
        raise FusionError("fusion model could not be read: %s" % exc) from exc


def verify() -> None:
    """Raise unless the fusion artifact matches this build AND its base models.

    Four checks:

      1. The canonical feature-schema fingerprint, as every other stage does.
      2. The fusion parameters hash to what the sidecar recorded - so an edited
         coefficient cannot pass unnoticed.
      3. Each base artifact is still on disk and still has the SHA-256 the
         fusion was built against.
      4. Each base model view fingerprint still matches.

    Check 3 is the one that matters and the one no other stage can make.
    A fusion is a function OF three models. Retrain any one of them and the
    calibration curves fitted against the old score distribution are silently
    wrong - the artifact still loads, still returns numbers, and every number is
    meaningless. So a changed base artifact makes the fusion unloadable rather
    than merely stale.
    """
    from .. import artifacts as A

    if not exists():
        raise FusionError("no fusion artifact on disk")

    meta = sidecar()
    if not isinstance(meta, dict) or not meta:
        raise FusionError("fusion sidecar is missing or unreadable")

    S.assert_compatible(meta)

    model = read_model()
    recorded = meta.get("fusion_fingerprint")
    if not recorded:
        raise FusionError("fusion artifact records no fusion_fingerprint")
    if recorded != model_fingerprint(model):
        raise FusionError(
            "fusion parameters do not match the fingerprint the artifact "
            "recorded; the model file has been edited since it was written")

    bases = meta.get("base_models")
    if not isinstance(bases, dict) or set(bases) != set(FUSION_INPUTS):
        raise FusionError(
            "fusion artifact must record all three base models; found %s"
            % sorted(bases or []))

    for name, block in sorted(bases.items()):
        stage = INPUT_STAGES[name]
        current = A.digest(stage)
        if current is None:
            raise FusionError(
                "base model %r (%s) is no longer on disk; refusing to load the "
                "fusion built on it" % (name, stage))
        if current != block.get("artifact_sha256"):
            raise FusionError(
                "base model %r changed since the fusion was built (%s... on "
                "disk, %s... recorded). The calibration was fitted against the "
                "old score distribution and is not valid for the new one. "
                "Rebuild the fusion."
                % (name, current[:12], str(block.get("artifact_sha256"))[:12]))

        view = (A.sidecar(stage).get("model_view") or {})
        if view.get("model_view_fingerprint") != block.get("model_view_fingerprint"):
            raise FusionError(
                "base model %r now reports model view %s..., the fusion "
                "recorded %s..."
                % (name, str(view.get("model_view_fingerprint"))[:12],
                   str(block.get("model_view_fingerprint"))[:12]))


def is_available() -> bool:
    try:
        verify()
    except Exception:
        return False
    return True


_CACHE = {}


def load(force=False):
    """Return (fusion model, sidecar) after verifying both."""
    verify()
    key = (MODEL_PATH, os.path.getmtime(MODEL_PATH))
    if not force and key in _CACHE:
        return _CACHE[key], sidecar()
    model = read_model()
    _CACHE.clear()
    _CACHE[key] = model
    return model, sidecar()


def predict_one(scores, model=None) -> dict:
    """One dict of base scores -> the fused probability and its parts.

    The parts are returned alongside the total deliberately. A fused number
    with no breakdown is unreviewable: a human asking "why was this flagged"
    needs to see which model contributed, especially when the three disagree.
    """
    if model is None:
        model, _meta = load()
    assert_no_excluded_inputs(list(scores))

    missing = [n for n in FUSION_INPUTS if n not in scores]
    if missing:
        raise FusionError("missing base score(s): %s" % ", ".join(missing))

    calibrated = {n: calibrate(scores[n], model["calibration"][n])
                  for n in FUSION_INPUTS}
    value = fuse(calibrated, model["weights"])
    return {
        "fused_probability": value,
        "calibrated": calibrated,
        "raw": {n: float(scores[n]) for n in FUSION_INPUTS},
        "weights": dict(model["weights"]),
        "direction": SCORE_DIRECTION,
        "threshold": model.get("threshold"),
        "threshold_note": model.get("threshold_note"),
    }


def predict_matrix(X, model=None):
    """List of [xgboost, efficientnet_b0, isolation_forest] -> probabilities."""
    if model is None:
        model, _meta = load()
    out = []
    for i, row in enumerate(X):
        if len(row) != len(FUSION_INPUTS):
            raise FusionError(
                "row %d has %d scores, fusion consumes %d"
                % (i, len(row), len(FUSION_INPUTS)))
        out.append(predict_one(dict(zip(FUSION_INPUTS, row)), model=model)
                   ["fused_probability"])
    return out


def describe() -> dict:
    meta = sidecar()
    if not isinstance(meta, dict):
        meta = {}
    return {
        "stage": ARTIFACT_NAME,
        "available": is_available(),
        "score_direction": SCORE_DIRECTION,
        "fusion_method": meta.get("fusion_method"),
        "calibration_method": meta.get("calibration_method"),
        "inputs": list(FUSION_INPUTS),
        "model_version": meta.get("model_version"),
        "trained_at": meta.get("trained_at"),
        "artifact_sha256": meta.get("artifact_sha256"),
        "fusion_fingerprint": meta.get("fusion_fingerprint"),
        "feature_schema_fingerprint": meta.get("feature_schema_fingerprint"),
        "base_models": {
            n: (meta.get("base_models") or {}).get(n, {}).get("artifact_sha256")
            for n in FUSION_INPUTS
        },
        "threshold": (meta.get("operating_point") or {}).get("threshold"),
        "threshold_production_safe": (
            meta.get("operating_point") or {}).get("production_safe"),
        "serving_implemented": False,
    }


def analyze(base_scores):
    """Production entry point. Not wired up.

    Serving fusion needs all three base stages to run inside
    `inference.analyze()`, and the visual stage cannot: Stage 1 preprocessing
    is not implemented. Offline scoring goes through `predict_one`.
    """
    raise NotImplementedError(
        "Fusion serving needs all three base stages running in the request "
        "path. The visual stage cannot run there yet - Stage 1 preprocessing "
        "is not implemented - so a served fusion would silently be a two-model "
        "average, which is not the model that was evaluated."
    )
