"""Stage 2 - feature extraction.

Builds the feature vector the anomaly detector and the fusion classifier both
consume. The vector's shape, order, meaning and version live in `schema.py`,
which is the single source of truth; this module only computes values.

Sources, in order of trustworthiness:

  * The stored OCR result (server/ocr.cjs), passed in the request.
  * The certificates row: file_type, certificate_name, issued_at.
  * The owner's on-file name, passed in `context` exactly as Node already
    passes it to the rule-based layer.
  * The image file itself, for the 18 image-forensic features (Pillow/OpenCV).

Nothing here reads the database, and authoritative state never enters: see
schema.EXCLUDED_INPUTS for what is forbidden and why.

The 28 AVAILABLE_NOW features are implemented in `extractor.py`. Of the 20
FUTURE_DERIVED ones, the 18 in the `visual` group are implemented in
`imaging.py` (Phase 2E) and computed from the image file on every request. The
remaining two - `visual_cnn_score` and `anomaly_iforest_score` - are upstream
MODEL OUTPUTS, and populating them here would be fusion rather than extraction.

Nothing is faked either way: `extract()` omits what it cannot compute, so a
PDF, an undecodable file or a page with no text yields absence rather than a
zero. See `imaging.py` for which features can legitimately be unavailable and
why.

WHICH VECTOR DOES A MODEL GET?
------------------------------
Three layers, and the difference matters:

  * the canonical 48-feature schema             - `schema.py`
  * the canonical per-architecture views, 46/48 - `schema.ANOMALY_FEATURES`,
                                                  `schema.FUSION_FEATURES`
  * the MODEL TRAINING views, 43/45             - `views.py`

`extractor.anomaly_input` / `fusion_input` build the CANONICAL views. They are
what the pipeline validation and provenance use. A model is trained and scored
on the MODEL views - `views.anomaly_model_input` / `fusion_model_input` - which
drop three features that are constant in the corpus but variable in production.
`views.py` explains why, and states the limitation that follows.
"""

from __future__ import annotations

from .extractor import (
    ExtractionError,
    anomaly_input,
    extract,
    extract_detailed,
    fusion_input,
    provenance,
)
from .views import (
    ARTIFACT_VIEWS,
    MODEL_EXCLUDED_FEATURES,
    MODEL_EXCLUSION_REASON,
    MODEL_VIEW_NAMES,
    MODEL_VIEW_VERSION,
    MODEL_VIEWS,
    ViewError,
    all_model_views,
    anomaly_model_input,
    assert_view_compatible,
    fusion_model_input,
    is_view_compatible,
    model_input,
    model_view,
    model_view_fingerprint,
    view_compatibility,
)
from .schema import (  # re-exported so callers need one import
    ANOMALY_FEATURES,
    AVAILABLE_NOW,
    FEATURE_COUNT,
    FEATURE_INDEX,
    FEATURE_NAMES,
    FEATURE_SCHEMA_VERSION,
    FEATURES,
    FUSION_FEATURES,
    FUTURE_DERIVED,
    IMAGE_INPUT,
    SchemaError,
    assert_compatible,
    assert_no_excluded_inputs,
    compatibility,
    missing_mask,
    names_for,
    schema_fingerprint,
    to_vector,
)

__all__ = [
    "ANOMALY_FEATURES", "ARTIFACT_VIEWS", "AVAILABLE_NOW", "FEATURES",
    "FEATURE_COUNT", "FEATURE_INDEX", "FEATURE_NAMES", "FEATURE_SCHEMA_VERSION",
    "FUSION_FEATURES", "FUTURE_DERIVED", "IMAGE_INPUT",
    "MODEL_EXCLUDED_FEATURES", "MODEL_EXCLUSION_REASON", "MODEL_VIEWS",
    "MODEL_VIEW_NAMES", "MODEL_VIEW_VERSION", "ExtractionError", "SchemaError",
    "ViewError", "all_model_views", "anomaly_input", "anomaly_model_input",
    "assert_compatible", "assert_no_excluded_inputs", "assert_view_compatible",
    "compatibility", "extract", "extract_detailed",
    "fusion_input", "fusion_model_input", "is_view_compatible", "missing_mask",
    "model_input", "model_view", "model_view_fingerprint", "names_for",
    "provenance", "schema_fingerprint", "to_vector", "view_compatibility",
]


def is_available() -> bool:
    """True when extraction can run.

    It always can: the AVAILABLE_NOW set is computed from the stored OCR JSON,
    the certificates row, the owner's name and `os.stat`. Nothing in that set
    needs a trained model, an image decoder or a PDF rasteriser - which is
    precisely what "available now" was defined to mean in schema.py.

    The image-forensic features added in Phase 2E DO need Pillow and OpenCV,
    but their absence is not a reason to report extraction as unavailable: the
    sparse contract already covers it, and those features simply stay missing.
    Reporting False here would disable the 28 features that still work.
    """
    return True
