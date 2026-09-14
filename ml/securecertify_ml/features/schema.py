"""Versioned feature schema for certificate fraud analysis.

This module is the single source of truth for what a feature vector contains,
in what order, with what meaning. Nothing else may define a feature.

Determinism is the whole point. A trained model is a function of this exact
ordering; if the vector silently changes shape or meaning underneath it, the
model keeps returning numbers and every one of them is wrong. That is the worst
failure mode available to this package, because it is invisible. So:

  * Features live in one ordered tuple. Index == position in the vector.
  * `schema_fingerprint()` hashes the semantic content of every spec.
  * Artifacts record the fingerprint they were trained against, and the loader
    refuses to run on a mismatch (see securecertify_ml.artifacts).

A fingerprint is used rather than trusting the version string alone, because
the failure this guards against is precisely a contributor who edits a feature
and forgets to bump the version.

AVAILABILITY
------------
Every feature is tagged with whether it can be computed *today*:

  AVAILABLE_NOW   derivable from data the platform already produces - the
                  stored OCR JSON (server/ocr.cjs), the certificates row, the
                  owner's profile name, and os.stat on the file.
  FUTURE_DERIVED  requires image decoding (Pillow/OpenCV), a PDF rasteriser,
                  or a trained model. Specified here so the schema is complete
                  and reviewable, but NOT computable in this environment.

Nothing in the FUTURE_DERIVED set is claimed to work today. `extract()` omits
what it cannot compute; it never fabricates a value.
"""

from __future__ import annotations

import collections
import hashlib
import json

# --- version --------------------------------------------------------------

# MAJOR.MINOR.PATCH, with meanings defined in ml/DATASET.md:
#   MAJOR - any change to names, order, dtype, semantics, or preprocessing.
#   MINOR - a feature appended at the end (still retrains; vector length moves).
#   PATCH - description/documentation only; fingerprint is unaffected.
FEATURE_SCHEMA_VERSION = "1.0.0"

# --- vocabulary -----------------------------------------------------------

GROUP_VISUAL = "visual"          # pixels, file container, layout geometry
GROUP_OCR = "ocr"                # what server/ocr.cjs extracted
GROUP_CONSISTENCY = "consistency"  # document content vs trusted record
GROUP_DERIVED = "derived"        # produced by an upstream model

GROUPS = (GROUP_VISUAL, GROUP_OCR, GROUP_CONSISTENCY, GROUP_DERIVED)

AVAILABLE_NOW = "available_now"
FUTURE_DERIVED = "future_derived"

AVAILABILITIES = (AVAILABLE_NOW, FUTURE_DERIVED)

DTYPES = ("float", "int", "bool", "categorical")


FeatureSpec = collections.namedtuple(
    "FeatureSpec",
    [
        "name",          # stable identifier; renaming is a MAJOR change
        "group",
        "availability",
        "dtype",
        "minimum",       # inclusive, None for unbounded / categorical
        "maximum",
        "categories",    # ordered tuple for dtype 'categorical'; index is the encoding
        "nullable",      # may be absent from the sparse dict
        "imputation",    # dense-vector fill for models that cannot take NaN
        "description",
    ],
)


def _f(name, group, availability, dtype, description, minimum=None, maximum=None,
       categories=None, nullable=True, imputation=None):
    return FeatureSpec(name, group, availability, dtype, minimum, maximum,
                       categories, nullable, imputation, description)


# --- inputs that are forbidden as features --------------------------------

# These are authoritative state or secrets. Feeding them to the model would be
# wrong three times over:
#   1. Leakage - the model would learn "revoked implies fraud" and appear to
#      detect something it was simply told.
#   2. Circularity - a reviewer acting on a score that was derived from the
#      revocation they are trying to decide about.
#   3. Disclosure - qr_token is a bearer credential; it must never enter a
#      feature store, a training set, or a model artifact.
# Enforced by assert_no_excluded_inputs().
EXCLUDED_INPUTS = frozenset(
    {
        "status", "certificate_status", "revoked_at", "revoked_by", "revocation_reason",
        "sha256_hash", "qr_token",
        "blockchain_status", "blockchain_tx_hash", "blockchain_anchored_at",
        "blockchain_reference",
        "provider_id", "student_id", "student_uid", "id",
        "certificate_ai_analysis", "certificate_ai_status",
    }
)


class SchemaError(Exception):
    """Raised on a malformed schema or an incompatible artifact."""


def assert_no_excluded_inputs(raw: dict) -> None:
    """Refuse a raw record that carries authoritative state or secrets."""
    offending = sorted(EXCLUDED_INPUTS.intersection(raw or {}))
    if offending:
        raise SchemaError(
            "these fields must never reach feature extraction: %s" % ", ".join(offending)
        )


# --- the schema -----------------------------------------------------------
#
# ORDER IS THE CONTRACT. Append only, and only with a version bump.

FEATURES = (
    # ---------------- OCR / structured (all AVAILABLE_NOW) ----------------
    # Sourced from certificates.certificate_ocr_data, which stores exactly the
    # object server/ocr.cjs returns: nine nullable fields, a per-field
    # confidence map, overallConfidence, and rawTextLength.
    _f("ocr_status", GROUP_OCR, AVAILABLE_NOW, "categorical",
       "OCR pipeline outcome for this file.",
       categories=("missing", "unsupported_format", "failed", "completed"),
       nullable=False, imputation="missing"),
    _f("ocr_overall_confidence", GROUP_OCR, AVAILABLE_NOW, "float",
       "Tesseract document-level confidence, rescaled to 0-1.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("ocr_raw_text_length", GROUP_OCR, AVAILABLE_NOW, "int",
       "Characters of text recovered. Near-zero on a scan too poor to read.",
       minimum=0, imputation=0),
    _f("ocr_fields_present_count", GROUP_OCR, AVAILABLE_NOW, "int",
       "How many of the nine extractable fields were found.",
       minimum=0, maximum=9, imputation=0),
    _f("ocr_fields_missing_count", GROUP_OCR, AVAILABLE_NOW, "int",
       "Nine minus the above. Kept explicitly so tree splits can use either.",
       minimum=0, maximum=9, imputation=9),
    _f("ocr_mean_field_confidence", GROUP_OCR, AVAILABLE_NOW, "float",
       "Mean confidence across the fields that were found.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("ocr_min_field_confidence", GROUP_OCR, AVAILABLE_NOW, "float",
       "Weakest field confidence; a single edited field drags this down.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("ocr_conf_student_name", GROUP_OCR, AVAILABLE_NOW, "float",
       "Per-field confidence for studentName - a prime tampering target.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("ocr_conf_certificate_name", GROUP_OCR, AVAILABLE_NOW, "float",
       "Per-field confidence for certificateName.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("ocr_conf_institution", GROUP_OCR, AVAILABLE_NOW, "float",
       "Per-field confidence for institution.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("ocr_conf_issue_date", GROUP_OCR, AVAILABLE_NOW, "float",
       "Per-field confidence for the first detected date.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("ocr_conf_certificate_number", GROUP_OCR, AVAILABLE_NOW, "float",
       "Per-field confidence for the reference/roll number.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("ocr_conf_grade", GROUP_OCR, AVAILABLE_NOW, "float",
       "Per-field confidence for grade/CGPA/percentage.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("ocr_conf_course", GROUP_OCR, AVAILABLE_NOW, "float",
       "Per-field confidence for course/programme/branch.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("ocr_has_student_id", GROUP_OCR, AVAILABLE_NOW, "bool",
       "A USR-XXXXXXXX string is printed on the document.",
       nullable=False, imputation=False),
    _f("ocr_has_completion_date", GROUP_OCR, AVAILABLE_NOW, "bool",
       "A second date was detected.",
       nullable=False, imputation=False),

    # ---------------- consistency / semantic (all AVAILABLE_NOW) ----------
    # Document content compared against the trusted database record. These
    # quantify what server/certificateAnalysis.cjs already checks as booleans.
    _f("name_word_overlap_ratio", GROUP_CONSISTENCY, AVAILABLE_NOW, "float",
       "Word overlap between OCR studentName and profiles.full_name.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("name_mismatch", GROUP_CONSISTENCY, AVAILABLE_NOW, "bool",
       "No word overlap at all. The existing rule, kept as a discrete signal.",
       nullable=False, imputation=False),
    _f("certificate_name_overlap_ratio", GROUP_CONSISTENCY, AVAILABLE_NOW, "float",
       "Overlap between OCR certificateName and certificates.certificate_name.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("issue_date_parseable", GROUP_CONSISTENCY, AVAILABLE_NOW, "bool",
       "The detected issue date parsed as a real date.",
       nullable=False, imputation=False),
    _f("issue_date_delta_days", GROUP_CONSISTENCY, AVAILABLE_NOW, "float",
       "Signed days between the printed date and certificates.issued_at. "
       "issued_at is trusted metadata, not a verdict.",
       imputation=0.0),
    _f("date_order_violation", GROUP_CONSISTENCY, AVAILABLE_NOW, "bool",
       "Completion date falls after the issue date.",
       nullable=False, imputation=False),
    _f("student_uid_printed_matches", GROUP_CONSISTENCY, AVAILABLE_NOW, "categorical",
       "Printed USR- id vs the row's student_uid. Comparison only - a printed "
       "id NEVER resolves an account (see the note in server/ocr.cjs).",
       categories=("absent", "match", "mismatch"), nullable=False, imputation="absent"),
    _f("certificate_number_wellformed", GROUP_CONSISTENCY, AVAILABLE_NOW, "bool",
       "The reference number contains alphanumerics, as a real one would.",
       nullable=False, imputation=False),
    _f("grade_parseable", GROUP_CONSISTENCY, AVAILABLE_NOW, "bool",
       "The detected grade parsed as a number or a known grade token.",
       nullable=False, imputation=False),
    _f("file_type_ocr_supported", GROUP_CONSISTENCY, AVAILABLE_NOW, "bool",
       "File type OCR can read at all (jpg/jpeg/png today; PDF cannot).",
       nullable=False, imputation=False),

    # ---------------- visual / document ------------------------------------
    _f("file_size_bytes", GROUP_VISUAL, AVAILABLE_NOW, "int",
       "Size on disk. Available without decoding the image.",
       minimum=0, imputation=0),
    _f("file_extension", GROUP_VISUAL, AVAILABLE_NOW, "categorical",
       "Container format as recorded on the certificates row.",
       categories=("jpg", "jpeg", "png", "pdf", "other"),
       nullable=False, imputation="other"),
    _f("image_width_px", GROUP_VISUAL, FUTURE_DERIVED, "int",
       "Decoded pixel width.", minimum=0, imputation=0),
    _f("image_height_px", GROUP_VISUAL, FUTURE_DERIVED, "int",
       "Decoded pixel height.", minimum=0, imputation=0),
    _f("image_aspect_ratio", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Width over height. Off-template ratios suggest a crop or a paste.",
       minimum=0.0, imputation=0.0),
    _f("image_megapixels", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Total pixels in millions.", minimum=0.0, imputation=0.0),
    _f("bytes_per_pixel", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Compression proxy. Unusually low suggests heavy re-encoding.",
       minimum=0.0, imputation=0.0),
    _f("jpeg_quality_estimate", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Quality recovered from the quantisation tables.",
       minimum=0.0, maximum=100.0, imputation=0.0),
    _f("recompression_ela_score", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Error-level-analysis energy. An edited region compresses differently "
       "from the page it was pasted onto.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("noise_residual_uniformity", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Uniformity of the sensor/scan noise field. Splices break it.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("edge_density", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Fraction of edge pixels. Separates dense scans from sparse templates.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("skew_angle_deg", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Dominant text skew before deskewing.",
       minimum=-45.0, maximum=45.0, imputation=0.0),
    _f("text_baseline_drift", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Deviation of text baselines from the page's dominant baseline. "
       "Replaced text rarely lands on the original baseline.",
       minimum=0.0, imputation=0.0),
    _f("glyph_spacing_variance", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Variance in inter-glyph spacing. Retyped text spaces differently.",
       minimum=0.0, imputation=0.0),
    _f("margin_asymmetry", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Left/right and top/bottom margin imbalance.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("color_mode", GROUP_VISUAL, FUTURE_DERIVED, "categorical",
       "Decoded colour mode.",
       categories=("grayscale", "rgb", "rgba", "cmyk", "unknown"),
       nullable=False, imputation="unknown"),
    _f("exif_present", GROUP_VISUAL, FUTURE_DERIVED, "bool",
       "The container carries EXIF metadata.", nullable=False, imputation=False),
    _f("exif_software_mismatch", GROUP_VISUAL, FUTURE_DERIVED, "bool",
       "EXIF names an image editor rather than a scanner or camera. Weak on "
       "its own - plenty of legitimate scans pass through an editor.",
       nullable=False, imputation=False),
    _f("copy_move_similarity", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Strongest self-similarity between distinct regions. Detects a seal or "
       "signature cloned from elsewhere on the same page.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("block_dct_inconsistency", GROUP_VISUAL, FUTURE_DERIVED, "float",
       "Disagreement in the 8x8 DCT grid alignment across the page - a strong "
       "signal for partial replacement of a JPEG.",
       minimum=0.0, maximum=1.0, imputation=0.0),

    # ---------------- derived (model outputs, for fusion only) -------------
    # Produced by upstream stages and consumed ONLY by the fusion classifier.
    # Never inputs to the models that produce them; see ANOMALY_FEATURES.
    _f("visual_cnn_score", GROUP_DERIVED, FUTURE_DERIVED, "float",
       "EfficientNet-B0 manipulation score for the page image.",
       minimum=0.0, maximum=1.0, imputation=0.0),
    _f("anomaly_iforest_score", GROUP_DERIVED, FUTURE_DERIVED, "float",
       "Isolation Forest outlier score over the tabular subset, normalised.",
       minimum=0.0, maximum=1.0, imputation=0.0),
)


# --- integrity of the schema itself ---------------------------------------

def _validate():
    seen = set()
    for index, spec in enumerate(FEATURES):
        if spec.name in seen:
            raise SchemaError("duplicate feature name: %s" % spec.name)
        seen.add(spec.name)
        if spec.group not in GROUPS:
            raise SchemaError("%s: bad group %r" % (spec.name, spec.group))
        if spec.availability not in AVAILABILITIES:
            raise SchemaError("%s: bad availability %r" % (spec.name, spec.availability))
        if spec.dtype not in DTYPES:
            raise SchemaError("%s: bad dtype %r" % (spec.name, spec.dtype))
        if spec.dtype == "categorical":
            if not spec.categories:
                raise SchemaError("%s: categorical needs categories" % spec.name)
            if spec.imputation not in spec.categories:
                raise SchemaError("%s: imputation not among categories" % spec.name)
        if spec.name in EXCLUDED_INPUTS:
            raise SchemaError("%s is on the excluded-input list" % spec.name)
        del index


_validate()


FEATURE_NAMES = tuple(spec.name for spec in FEATURES)
FEATURE_INDEX = {name: i for i, name in enumerate(FEATURE_NAMES)}
FEATURE_COUNT = len(FEATURES)

BY_NAME = {spec.name: spec for spec in FEATURES}


def names_for(group=None, availability=None):
    """Feature names filtered by group and/or availability, in schema order."""
    return tuple(
        s.name for s in FEATURES
        if (group is None or s.group == group)
        and (availability is None or s.availability == availability)
    )


# --- per-model views -------------------------------------------------------

# Isolation Forest cannot take NaN and degrades in high dimensions, so it gets
# a dense, low-dimensional tabular subset. Crucially it excludes GROUP_DERIVED:
# an anomaly score must not be an input to the anomaly model that produces it.
ANOMALY_FEATURES = tuple(
    s.name for s in FEATURES
    if s.group in (GROUP_OCR, GROUP_CONSISTENCY, GROUP_VISUAL)
    and s.group != GROUP_DERIVED
)

# XGBoost handles missing values natively, so it takes everything, including
# the two upstream model scores it fuses.
FUSION_FEATURES = FEATURE_NAMES

# EfficientNet-B0 consumes NO tabular feature. It reads the preprocessed image
# tensor and emits `visual_cnn_score`. Recorded here so the distinction is not
# lost: features are for the tabular models; the CNN is fed pixels.
IMAGE_INPUT = {
    "architecture": "efficientnet_b0",
    "input_size": (224, 224),
    "channels": 3,
    "colour_space": "RGB",
    # ImageNet statistics, since the intent is to fine-tune pretrained weights.
    "normalize_mean": (0.485, 0.456, 0.406),
    "normalize_std": (0.229, 0.224, 0.225),
    "produces": "visual_cnn_score",
}


# --- densification ---------------------------------------------------------

def to_vector(sparse: dict, feature_names=None, allow_missing=True):
    """Densify a sparse feature dict into an ordered list.

    `extract()` omits what it could not compute, because 0.0 is a legitimate
    value for most of these and zero-filling would quietly corrupt the vector.
    Densification is therefore an explicit, model-specific step:

      * XGBoost  - pass allow_missing=True; absences become None (NaN), which
                   the learner handles natively and can split on.
      * IForest  - pass allow_missing=False; absences take the documented
                   per-feature `imputation` value.

    Categoricals encode to their index in `categories`, which is why that tuple
    is part of the fingerprint: reordering it silently remaps every value.
    """
    names = feature_names or FEATURE_NAMES
    out = []
    for name in names:
        spec = BY_NAME.get(name)
        if spec is None:
            raise SchemaError("unknown feature %r" % name)
        if name in sparse:
            value = sparse[name]
            if spec.dtype == "categorical":
                if value not in spec.categories:
                    raise SchemaError(
                        "%s: %r not in %r" % (name, value, spec.categories)
                    )
                value = spec.categories.index(value)
            elif spec.dtype == "bool":
                value = bool(value)
            out.append(value)
        elif allow_missing:
            out.append(None)
        else:
            fill = spec.imputation
            if spec.dtype == "categorical":
                fill = spec.categories.index(fill)
            elif spec.dtype == "bool":
                fill = bool(fill)
            out.append(fill)
    return out


def missing_mask(sparse: dict, feature_names=None):
    """Companion mask for imputed vectors: 1 where a value was imputed.

    Without this, a model trained on imputed data cannot tell "confidence was
    genuinely 0.0" from "confidence was unknown".
    """
    names = feature_names or FEATURE_NAMES
    return [0 if name in sparse else 1 for name in names]


# --- fingerprint + compatibility ------------------------------------------

def _canonical() -> str:
    """Semantic content of the schema, excluding prose descriptions.

    Descriptions are deliberately outside the hash so a documentation fix is a
    PATCH and does not invalidate every trained artifact.
    """
    payload = {
        "version": FEATURE_SCHEMA_VERSION,
        "features": [
            {
                "i": i,
                "name": s.name,
                "group": s.group,
                "availability": s.availability,
                "dtype": s.dtype,
                "min": s.minimum,
                "max": s.maximum,
                "categories": list(s.categories) if s.categories else None,
                "nullable": s.nullable,
                "imputation": s.imputation,
            }
            for i, s in enumerate(FEATURES)
        ],
        "views": {
            "anomaly": list(ANOMALY_FEATURES),
            "fusion": list(FUSION_FEATURES),
            "image_input": {k: list(v) if isinstance(v, tuple) else v
                            for k, v in sorted(IMAGE_INPUT.items())},
        },
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def schema_fingerprint() -> str:
    """SHA-256 over the canonical schema. Recorded in every model artifact."""
    return hashlib.sha256(_canonical().encode("utf-8")).hexdigest()


def compatibility() -> dict:
    """The block an artifact sidecar must carry to be loadable."""
    return {
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_schema_fingerprint": schema_fingerprint(),
        "feature_count": FEATURE_COUNT,
    }


def assert_compatible(sidecar: dict) -> None:
    """Refuse an artifact trained against a different schema.

    Checks the fingerprint, not just the version string, because the mistake
    being guarded against is editing a feature and forgetting the bump. Raises
    SchemaError; callers turn that into MODEL_UNAVAILABLE rather than scoring.
    """
    if not isinstance(sidecar, dict):
        raise SchemaError("artifact sidecar is missing or unreadable")

    expected = schema_fingerprint()
    found = sidecar.get("feature_schema_fingerprint")
    if not found:
        raise SchemaError(
            "artifact records no feature_schema_fingerprint; refusing to load it"
        )
    if found != expected:
        raise SchemaError(
            "artifact was trained against feature schema %s (%s...); this build "
            "is %s (%s...). Retrain, or load a matching artifact."
            % (
                sidecar.get("feature_schema_version", "unknown"),
                str(found)[:12],
                FEATURE_SCHEMA_VERSION,
                expected[:12],
            )
        )

    count = sidecar.get("feature_count")
    if count is not None and int(count) != FEATURE_COUNT:
        raise SchemaError(
            "artifact expects %s features, schema defines %d" % (count, FEATURE_COUNT)
        )
