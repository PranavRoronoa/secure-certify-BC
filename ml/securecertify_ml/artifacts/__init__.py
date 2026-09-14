"""Stage 6 - model artifacts.

Locates trained models on disk and reports what is loaded. Artifacts live in
ml/models/, which is gitignored: a trained model is a build product of a
dataset, not source, and committing one makes the repository unreviewable.

Every artifact is expected to sit beside a small JSON sidecar recording the
version, when it was trained, the feature-schema it was trained against, and
the MODEL VIEW it consumes. Loading a model whose feature schema no longer
matches `features.FEATURE_NAMES` produces silently wrong scores - the worst
failure mode available to this module - so `describe()` reports both and the
loader refuses on mismatch of either.

Build the sidecar's compatibility half with `features.view_compatibility(view)`;
it emits exactly what `verify()` checks.

There is no artifact today, and `exists()` correctly returns False for all of
them. That is what drives the honest `model_status: "unavailable"` response.
"""

from __future__ import annotations

import hashlib
import json
import os

from ..features.schema import SchemaError

# Resolved from this file so neither path depends on the cwd Node happens to
# spawn the process with.
_ML_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# ml/models/ - the original location, kept working.
MODELS_DIR = os.path.join(_ML_DIR, "models")

# ml/data/models/ - where trained artifacts are written from Phase 2A onward,
# so a model sits beside the corpus it was fitted on rather than in a separate
# tree. Both are gitignored.
DATA_MODELS_DIR = os.path.join(_ML_DIR, "data", "models")

# Search order. data/models wins, so a freshly trained artifact is preferred
# over a stale one left in the legacy directory rather than silently shadowed
# by it.
MODEL_DIRS = (DATA_MODELS_DIR, MODELS_DIR)

# Logical name -> filename stem. Extensions vary by framework, so the lookup
# tolerates any suffix.
KNOWN_ARTIFACTS = ("visual", "anomaly", "classifier")


def _candidates(name: str):
    found = []
    for directory in MODEL_DIRS:
        if not os.path.isdir(directory):
            continue
        found.extend(
            os.path.join(directory, f)
            for f in sorted(os.listdir(directory))
            if f == name or f.startswith(name + ".")
        )
    return found


def exists(name: str) -> bool:
    """Is there a trained artifact file for this stage?

    Existence only. Whether it may actually be USED is `is_loadable`, which
    also checks the feature schema it was trained against.
    """
    return bool([p for p in _candidates(name) if not p.endswith(".json")])


def verify(name: str) -> None:
    """Raise SchemaError unless this artifact matches the current schema AND view.

    This is the check that stops the module's worst failure mode: a model
    trained on an older feature vector still loads, still returns numbers, and
    every number is wrong, with nothing visibly broken. Comparing the schema
    FINGERPRINT rather than the version string is deliberate - the mistake
    being guarded against is a contributor editing a feature and forgetting to
    bump the version.

    The schema check alone is not enough. A model view can narrow without the
    48-feature schema moving at all - that is exactly what Phase 1H did, taking
    the anomaly input from 46 features to 43 - and an artifact trained on the
    wider view passes every schema check, then gets handed a shorter vector.
    So the VIEW fingerprint is checked too, and an artifact that recorded no
    view is refused rather than assumed to match.
    """
    from ..features import views as V

    if not exists(name):
        raise SchemaError("no trained artifact for stage %r" % name)

    meta = sidecar(name)
    expected_view = V.ARTIFACT_VIEWS.get(name)
    if expected_view is None:
        # An artifact stage nobody mapped to a view. Refusing is the only safe
        # answer: there is no definition to check it against.
        raise SchemaError(
            "stage %r has no model view mapping; refusing to load it" % name
        )
    V.assert_view_compatible(meta, expected_view)


def is_loadable(name: str) -> bool:
    """True only if the artifact exists AND matches the current schema.

    Stage `is_available()` checks call this. A schema mismatch therefore
    surfaces as model_status "unavailable" - no score at all - rather than as
    a plausible-looking number from a stale model.
    """
    try:
        verify(name)
    except Exception:
        return False
    return True


def path_for(name: str):
    files = [p for p in _candidates(name) if not p.endswith(".json")]
    return files[0] if files else None


def sidecar(name: str) -> dict:
    """Read <name>.json beside the artifact. Absent sidecar -> empty dict.

    Searched in the same order as the artifact itself, so a model and its
    sidecar can never be read from two different directories.
    """
    for directory in MODEL_DIRS:
        meta_path = os.path.join(directory, name + ".json")
        if not os.path.isfile(meta_path):
            continue
        try:
            with open(meta_path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return {}
    return {}


def digest(name: str):
    """SHA-256 of the artifact file, recorded in response metadata.

    This identifies which model produced a score - it is provenance for the
    advisory output, and has nothing to do with certificate integrity, which
    server/fileAccess.cjs owns.
    """
    p = path_for(name)
    if not p:
        return None
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def describe(primary=None, served=None) -> dict:
    """Model metadata for the response envelope.

    `primary` names the stage whose provenance should be reported - the model
    that actually produced the score. Without it the first artifact in
    `KNOWN_ARTIFACTS` wins, which is an arbitrary order: once the Phase 2C
    visual artifact existed it started describing itself as the model behind a
    score produced by XGBoost. A response that misattributes its own model is
    a provenance failure, so the caller says which stage it served.

    `served` lists the stages that actually ran, which is not the same as the
    artifacts present on disk. The visual model is on disk and is deliberately
    not served; reporting it as a pipeline stage would overstate what the
    number behind the response was computed from.
    """
    from ..contract import empty_model_metadata

    loaded = [n for n in KNOWN_ARTIFACTS if exists(n)]
    if not loaded:
        return empty_model_metadata()

    if primary and primary in loaded:
        chosen = primary
    elif primary:
        # The caller named a stage with no artifact. Reporting a different
        # model's provenance would be worse than reporting none.
        return empty_model_metadata()
    else:
        chosen = loaded[0]

    meta = empty_model_metadata()
    info = sidecar(chosen)
    primary = chosen
    meta.update(
        {
            "name": info.get("name") or primary,
            "version": info.get("version"),
            "artifact_sha256": digest(primary),
            "trained_at": info.get("trained_at"),
            "pipeline_stages": list(served) if served is not None else loaded,
            "feature_schema_version": info.get("feature_schema_version"),
            "feature_schema_fingerprint": info.get("feature_schema_fingerprint"),
        }
    )
    # Which input definition this artifact recorded. Provenance for the score,
    # and the first thing worth looking at when one disagrees with the rules.
    block = info.get("model_view")
    if isinstance(block, dict):
        meta["model_view"] = {
            "view": block.get("view"),
            "model_view_version": block.get("model_view_version"),
            "model_view_fingerprint": block.get("model_view_fingerprint"),
            "feature_count": block.get("feature_count"),
        }
    return meta
