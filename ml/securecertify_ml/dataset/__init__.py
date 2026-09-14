"""Dataset manifest schema, identity rules, and validation.

No dataset exists. This package defines how one will be described and how it
will be checked, so the rules are in code before there is any data to bend
them around.

    from securecertify_ml.dataset import (
        validate_manifest, assert_valid, sample_id_for, split_for,
    )

See ml/DATASET.md for the acquisition strategy and ml/data/README.md for the
directory layout.
"""

from . import generate, render, sidtd, tamper, templates
from .loaders import (
    ProvenanceError,
    license_files,
    read_provenance,
    require_provenance,
    scan_archive,
    scan_directory,
    sha256_file,
    to_manifest_rows,
    verify_archive,
)
from .manifest import (
    DOCUMENT_TYPES,
    FIELD_NAMES,
    FIELDS,
    LABELS,
    MANIFEST_SCHEMA_VERSION,
    MANIPULATION_TYPES,
    ManifestError,
    SEVERITIES,
    SPLITS,
    assert_valid,
    manifest_fingerprint,
    sample_id_for,
    split_for,
    validate_manifest,
)

__all__ = [
    "ProvenanceError", "license_files", "read_provenance",
    "require_provenance", "scan_archive", "scan_directory", "sha256_file",
    "to_manifest_rows", "verify_archive", "sidtd",
    "generate", "render", "tamper", "templates",
    "DOCUMENT_TYPES", "FIELDS", "FIELD_NAMES", "LABELS",
    "MANIFEST_SCHEMA_VERSION", "MANIPULATION_TYPES", "ManifestError",
    "SEVERITIES", "SPLITS", "assert_valid", "manifest_fingerprint",
    "sample_id_for", "split_for", "validate_manifest",
]
