"""Model training views over the canonical feature schema.

THREE LAYERS, DELIBERATELY DISTINCT
-----------------------------------
1. The CANONICAL SCHEMA (`schema.py`) - 48 features, fixed order, fingerprinted.
   It describes everything the pipeline can compute about a certificate. It is
   the contract for extraction, provenance and storage, and it does not change
   here.

2. The CANONICAL VIEWS (`schema.ANOMALY_FEATURES`, `schema.FUSION_FEATURES`) -
   which features each model architecture is *capable* of consuming. 46 and 48.
   These are part of `schema_fingerprint()` and are likewise unchanged.

3. The MODEL TRAINING VIEWS, defined here - which features a model is actually
   trained on and scored with. 43 and 45. This layer exists because "can be
   consumed" and "should be learned from" are different questions, and the
   second one depends on the corpus.

Layer 3 is separate rather than an edit to layer 2 because `schema._canonical()`
hashes the canonical views INTO the schema fingerprint. Narrowing
`ANOMALY_FEATURES` in place would change `schema_fingerprint()`, invalidate every
artifact ever trained against it, and silently redefine what "the anomaly view"
means for code that has already been written against it. A new, separately
versioned layer changes nothing that exists and says exactly what it is.

WHY THREE FEATURES ARE EXCLUDED
-------------------------------
Phase 1G measured the 6,000-sample corpus and found three features with ZERO
variance across all 6,000 rows:

    ocr_status               always "completed"
    file_type_ocr_supported  always True
    file_extension           always "png"

A constant carries no information, so excluding it costs nothing. That is not
the reason to exclude it. The reason is that these three are constant *in the
corpus* and emphatically NOT constant *in production*:

    ocr_status               can be missing / unsupported_format / failed
    file_type_ocr_supported  is False for every PDF upload
    file_extension           can be jpg, jpeg, pdf, or other

A model trained on this corpus would see one value of each, learn nothing about
them, and then be handed a different value at serving time. Whatever it does
with that is undefined - not conservative, not safe, undefined. Keeping a
feature whose training distribution has one point and whose serving
distribution has four is how a model comes to behave arbitrarily on exactly the
inputs nobody tested.

THE PRODUCTION LIMITATION THIS DOES NOT FIX
-------------------------------------------
Excluding them stops the model from keying on a value it never varied over. It
does NOT make the model valid on those inputs.

    A score computed for a PDF, for a JPEG, or for a certificate whose OCR
    failed is NOT equivalent to a score computed for a successfully-OCR'd PNG.
    The corpus contains no such sample, so nothing about the model's behaviour
    there has been measured.

The three features are still extracted, still carried in the sparse dict, still
recorded in provenance, and still available to the rule layer and to any caller
that wants to gate on them. They are pipeline and provenance signals. They are
not model signals. A caller that needs to act on "this was a PDF" should read
the feature and decide; it must not expect the model to have accounted for it.

This is a limitation of the CORPUS, not of the schema, and the honest fix is a
corpus containing PDFs, JPEGs and failed OCR - not a model view that pretends
one exists.
"""

from __future__ import annotations

import hashlib
import json

from . import schema as S

# Bumped when the composition of any model view changes. Independent of
# FEATURE_SCHEMA_VERSION: the schema can stay still while the view narrows, and
# a view change must invalidate artifacts without pretending the schema moved.
MODEL_VIEW_VERSION = "1.0.0"

# Excluded from every tabular model view. Present in the canonical schema,
# extracted on every sample, absent from what any model learns from.
MODEL_EXCLUDED_FEATURES = (
    "ocr_status",
    "file_type_ocr_supported",
    "file_extension",
)

# Why each one, recorded next to the exclusion so the decision travels with it
# rather than living only in a phase report nobody reads again.
MODEL_EXCLUSION_REASON = {
    "ocr_status": (
        'constant "completed" across all 6,000 corpus samples; production also '
        "produces missing, unsupported_format and failed"
    ),
    "file_type_ocr_supported": (
        "constant True across the corpus, which contains only PNG; False for "
        "every PDF upload in production"
    ),
    "file_extension": (
        'constant "png" across the corpus; production accepts jpg, jpeg, pdf '
        "and other"
    ),
}


class ViewError(S.SchemaError):
    """A model view is malformed, or an artifact does not match one."""


def _project(base_names):
    """Drop the excluded features from a canonical view, order preserved."""
    return tuple(n for n in base_names if n not in MODEL_EXCLUDED_FEATURES)


# --- the views --------------------------------------------------------------
#
# `allow_missing` mirrors the argument each model needs from `to_vector`, and is
# part of the view because it is part of what the model was trained on: an
# artifact fitted on imputed vectors cannot be scored with NaN-bearing ones.

_ANOMALY_NAMES = _project(S.ANOMALY_FEATURES)
_FUSION_NAMES = _project(S.FUSION_FEATURES)

MODEL_VIEWS = {
    "anomaly": {
        "consumer": "isolation_forest",
        "base_view": "anomaly",
        "feature_names": _ANOMALY_NAMES,
        # Isolation Forest cannot take NaN: absences take the schema's
        # per-feature imputation and the mask records which they were.
        "allow_missing": False,
        "emits_missing_mask": True,
        "produces": "anomaly_iforest_score",
    },
    "fusion": {
        "consumer": "xgboost",
        "base_view": "fusion",
        "feature_names": _FUSION_NAMES,
        # XGBoost splits on missingness itself; the absence stays in the values.
        "allow_missing": True,
        "emits_missing_mask": False,
        "produces": "fraud_probability",
    },
    "visual": {
        "consumer": "efficientnet_b0",
        "base_view": None,
        # The CNN reads pixels. Recorded as an explicit empty view rather than
        # omitted, so "consumes no tabular feature" is a stated fact that can be
        # asserted against, not an absence somebody has to infer.
        "feature_names": (),
        "allow_missing": None,
        "emits_missing_mask": False,
        "produces": "visual_cnn_score",
    },
}

MODEL_VIEW_NAMES = tuple(sorted(MODEL_VIEWS))

# Which trained artifact consumes which view. `artifacts.KNOWN_ARTIFACTS` uses
# "classifier" for the fusion stage.
ARTIFACT_VIEWS = {
    "visual": "visual",
    "anomaly": "anomaly",
    "classifier": "fusion",
}


def _require(name):
    if name not in MODEL_VIEWS:
        raise ViewError(
            "unknown model view %r; known views are %s"
            % (name, ", ".join(MODEL_VIEW_NAMES))
        )
    return MODEL_VIEWS[name]


def feature_names(name):
    """The feature names this view consumes, in canonical schema order."""
    return tuple(_require(name)["feature_names"])


def feature_indices(name):
    """Positions of this view's features in the canonical 48-length vector.

    Indices, not just names, because a training script that slices a dense
    canonical vector needs the positions, and re-deriving them at each call site
    is how a view and its slice drift apart.
    """
    return tuple(S.FEATURE_INDEX[n] for n in _require(name)["feature_names"])


def excluded_from(name):
    """Canonical-view features this model view deliberately does not consume."""
    view = _require(name)
    if view["base_view"] is None:
        return ()
    base = {"anomaly": S.ANOMALY_FEATURES, "fusion": S.FUSION_FEATURES}[view["base_view"]]
    consumed = set(view["feature_names"])
    return tuple(n for n in base if n not in consumed)


def model_view(name) -> dict:
    """Complete, self-describing input definition for one model.

    This is the block a training script should record and a loader should check.
    It names the features, their canonical indices, the densification mode they
    were fitted under, and what was deliberately left out and why.
    """
    view = _require(name)
    dropped = excluded_from(name)
    return {
        "view": name,
        "consumer": view["consumer"],
        "model_view_version": MODEL_VIEW_VERSION,
        "model_view_fingerprint": model_view_fingerprint(name),
        "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
        "feature_schema_fingerprint": S.schema_fingerprint(),
        "canonical_feature_count": S.FEATURE_COUNT,
        "base_view": view["base_view"],
        "feature_names": list(view["feature_names"]),
        "feature_indices": list(feature_indices(name)),
        "feature_count": len(view["feature_names"]),
        "allow_missing": view["allow_missing"],
        "emits_missing_mask": view["emits_missing_mask"],
        "produces": view["produces"],
        "excluded_features": list(dropped),
        "excluded_reasons": {n: MODEL_EXCLUSION_REASON.get(n, "") for n in dropped},
    }


def all_model_views() -> dict:
    return {name: model_view(name) for name in MODEL_VIEW_NAMES}


# --- fingerprint ------------------------------------------------------------

def _canonical(name=None) -> str:
    """Semantic content of one view, or of all of them.

    The schema fingerprint is folded in deliberately, so the view fingerprint
    changes when EITHER the view narrows or the schema underneath it moves. A
    view that named the same 43 features over a different schema would otherwise
    hash identically while meaning something else entirely.
    """
    names = [name] if name else list(MODEL_VIEW_NAMES)
    payload = {
        "model_view_version": MODEL_VIEW_VERSION,
        "feature_schema_fingerprint": S.schema_fingerprint(),
        "excluded": list(MODEL_EXCLUDED_FEATURES),
        "views": {
            n: {
                "consumer": MODEL_VIEWS[n]["consumer"],
                "base_view": MODEL_VIEWS[n]["base_view"],
                "features": list(MODEL_VIEWS[n]["feature_names"]),
                "indices": [S.FEATURE_INDEX[f]
                            for f in MODEL_VIEWS[n]["feature_names"]],
                "allow_missing": MODEL_VIEWS[n]["allow_missing"],
                "emits_missing_mask": MODEL_VIEWS[n]["emits_missing_mask"],
                "produces": MODEL_VIEWS[n]["produces"],
            }
            for n in names
        },
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def model_view_fingerprint(name=None) -> str:
    """SHA-256 over one view's definition, or over all views together."""
    return hashlib.sha256(_canonical(name).encode("utf-8")).hexdigest()


def view_compatibility(name) -> dict:
    """The block a trained artifact's sidecar must carry to be loadable."""
    return {
        "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
        "feature_schema_fingerprint": S.schema_fingerprint(),
        "feature_count": S.FEATURE_COUNT,
        "model_view": {
            "view": name,
            "model_view_version": MODEL_VIEW_VERSION,
            "model_view_fingerprint": model_view_fingerprint(name),
            "feature_count": len(feature_names(name)),
            "feature_names": list(feature_names(name)),
            "feature_indices": list(feature_indices(name)),
        },
    }


# --- artifact validation ----------------------------------------------------

def assert_view_compatible(sidecar: dict, name=None) -> None:
    """Refuse an artifact whose recorded input definition is not this one.

    `schema.assert_compatible` already refuses a mismatched SCHEMA. This refuses
    a mismatched VIEW, which the schema check cannot see: narrowing a view leaves
    the 48-feature schema and its fingerprint untouched, so an artifact trained
    on 46 features would pass every schema check and then be handed 43. It would
    load, it would score, and every score would be wrong - the exact failure the
    artifacts module calls its worst.

    A sidecar with no `model_view` block is refused rather than assumed. A model
    that did not record what it consumes cannot be shown to consume this.
    """
    if not isinstance(sidecar, dict):
        raise ViewError("artifact sidecar is missing or unreadable")

    S.assert_compatible(sidecar)

    block = sidecar.get("model_view")
    if not isinstance(block, dict):
        raise ViewError(
            "artifact records no model_view block; refusing to load it. Retrain "
            "with views.view_compatibility(<view>) recorded in the sidecar."
        )

    recorded = block.get("view")
    if name is not None and recorded != name:
        raise ViewError(
            "artifact records view %r but %r was requested" % (recorded, name)
        )
    if recorded not in MODEL_VIEWS:
        raise ViewError(
            "artifact records unknown view %r; known views are %s"
            % (recorded, ", ".join(MODEL_VIEW_NAMES))
        )

    expected = model_view_fingerprint(recorded)
    found = block.get("model_view_fingerprint")
    if not found:
        raise ViewError(
            "artifact records no model_view_fingerprint; refusing to load it"
        )
    if found != expected:
        raise ViewError(
            "artifact was trained against model view %r version %s (%s...); this "
            "build defines %s (%s...). Retrain, or load a matching artifact."
            % (
                recorded,
                block.get("model_view_version", "unknown"),
                str(found)[:12],
                MODEL_VIEW_VERSION,
                expected[:12],
            )
        )

    count = block.get("feature_count")
    expected_names = feature_names(recorded)
    if count is not None and int(count) != len(expected_names):
        raise ViewError(
            "artifact expects %s features in view %r, this build defines %d"
            % (count, recorded, len(expected_names))
        )

    # Names, when recorded, are checked exactly. The fingerprint already covers
    # this; comparing the list turns "something changed" into "these changed",
    # which is the difference between a usable error and a puzzle.
    names = block.get("feature_names")
    if names is not None and tuple(names) != expected_names:
        missing = [n for n in expected_names if n not in set(names)]
        extra = [n for n in names if n not in set(expected_names)]
        raise ViewError(
            "artifact view %r does not match this build: %d missing (%s), "
            "%d unexpected (%s)%s"
            % (
                recorded, len(missing), ", ".join(missing[:4]) or "-",
                len(extra), ", ".join(extra[:4]) or "-",
                "" if (missing or extra) else "; same names, different order",
            )
        )


def is_view_compatible(sidecar: dict, name=None) -> bool:
    try:
        assert_view_compatible(sidecar, name)
    except Exception:
        return False
    return True


# --- densification through the model views ---------------------------------
#
# Thin wrappers over `schema.to_vector`, exactly like the canonical helpers in
# `extractor.py`. The ordering and the imputation values live in the schema; a
# second implementation of either would be a second thing to keep in sync.

def model_input(name, sparse) -> dict:
    """Densify a sparse feature dict into what this model actually consumes."""
    view = _require(name)
    names = view["feature_names"]
    if not names:
        # The visual view takes pixels. Returning an empty vector is correct and
        # is not the same as failing.
        return {
            "view": name,
            "feature_names": [],
            "values": [],
            "note": "this model consumes pixels, not tabular features",
        }

    out = {
        "view": name,
        "feature_names": list(names),
        "feature_indices": list(feature_indices(name)),
        "values": S.to_vector(sparse, names, allow_missing=view["allow_missing"]),
    }
    if view["emits_missing_mask"]:
        out["missing_mask"] = S.missing_mask(sparse, names)
    return out


def anomaly_model_input(sparse) -> dict:
    """Isolation Forest input: dense, imputed, with the mask that records it."""
    return model_input("anomaly", sparse)


def fusion_model_input(sparse) -> dict:
    """XGBoost input: unimputed, absences left as None for the learner."""
    return model_input("fusion", sparse)
