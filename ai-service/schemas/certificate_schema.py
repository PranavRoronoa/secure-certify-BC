"""Structured schema for certificate extraction results.

The service's ONLY job is to READ a document and report structured text. It is
advisory input to the Node backend's matching stage, never an authority. The
schema therefore deliberately contains NO authenticity, integrity, validity,
revocation, authorization or ledger field. The Node bridge
(server/services/aiExtraction.js) enforces the same allow-list again on its
side of the boundary.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

# The exact fields the extractor may report. Must stay in sync with
# ALLOWED_FIELDS in server/services/aiExtraction.js.
ALLOWED_FIELDS: List[str] = [
    "certificate_id",
    "student_name",
    "student_uid",
    "institution_name",
    "certificate_name",
    "course_name",
    "registration_number",
    "issue_date",
    "valid_until",
    "grade",
    "marks",
    "issuer_name",
]

# Keys the extractor must NEVER emit. Mirrors FORBIDDEN_KEYS in the Node bridge.
FORBIDDEN_KEYS = {
    "verified", "valid", "is_valid", "authentic", "authenticity", "integrity",
    "sha256", "sha256_hash", "hash_match", "fingerprint",
    "revoked", "revoked_at", "revocation", "certificate_status",
    "authorized", "permission", "permissions", "access", "role",
    "blockchain", "blockchain_status", "qr_token", "ledger", "anchor",
}


def empty_fields() -> Dict[str, Optional[str]]:
    return {f: None for f in ALLOWED_FIELDS}


def build_response(
    *,
    status: str,
    fields: Dict[str, Optional[str]],
    confidence: Optional[float],
    extracted_text: str = "",
    suspicious_observations: Optional[List[str]] = None,
    warnings: Optional[List[str]] = None,
    model: Optional[Dict[str, Any]] = None,
    error: Optional[Dict[str, Any]] = None,
    request_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Assembles a schema-valid response, refusing to include any forbidden key.

    A programming mistake that tried to attach an authoritative field raises,
    so such a response can never be built rather than being silently sent.
    """
    clean_fields = empty_fields()
    for key, value in (fields or {}).items():
        if key in FORBIDDEN_KEYS:
            raise ValueError(f"forbidden field key in extraction: {key}")
        if key in clean_fields:
            if value is None:
                clean_fields[key] = None
            else:
                clean_fields[key] = str(value).strip()[:500] or None

    missing = [f for f, v in clean_fields.items() if not v]

    response: Dict[str, Any] = {
        "schema_version": "1.0",
        "request_id": request_id,
        "status": status,  # ok | degraded | invalid_json | error
        "fields": clean_fields,
        "confidence": None if confidence is None else max(0.0, min(1.0, float(confidence))),
        "missing_fields": missing,
        "suspicious_observations": list(suspicious_observations or [])[:50],
        "extracted_text": (extracted_text or "")[:20000],
        "warnings": list(warnings or [])[:50],
        "model": model,
        "error": error,
        "advisory": True,
        "authoritative": False,
        "disclaimer": (
            "Advisory extraction only. This service reads text from the document; "
            "it does not verify authenticity, integrity, validity or revocation. "
            "The backend's record match, SHA-256 integrity, ledger and lifecycle "
            "checks are the only authorities."
        ),
    }

    # Final guard: nothing forbidden may appear at the top level either.
    for key in list(response.keys()):
        if key in FORBIDDEN_KEYS:
            raise ValueError(f"forbidden top-level key in extraction: {key}")

    return response
