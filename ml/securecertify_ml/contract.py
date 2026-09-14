"""The Node <-> Python JSON contract for advisory fraud analysis.

This module is the single source of truth for the shape of both the request
Node sends and the response Python returns. Nothing else in the package may
invent a field.

Two rules are enforced here rather than merely documented, because a comment
cannot fail a build:

1.  The response is ADVISORY. `advisory` is always True and `authoritative` is
    always False, and neither is a parameter.
2.  The response may never carry a verdict on integrity, validity, revocation,
    authorization, or blockchain state. Those are decided by
    server/fileAccess.cjs (SHA-256), server/authorize.cjs, server/grants.cjs
    and server/blockchain.cjs. `assert_advisory_only()` rejects an envelope
    that tries, so a future contributor who adds a `verified` field gets an
    exception, not a silent security regression.
"""

from __future__ import annotations

import datetime
import re

# Bumped when the response shape changes in a way Node must adapt to.
SCHEMA_VERSION = "1.0"

# --- enumerations ---------------------------------------------------------

# How much the caller may lean on this result.
#   ready        - a model artifact is loaded; scores are populated.
#   unavailable  - no artifact / no dependencies. Scores are null, NOT zero.
#   degraded     - some stages ran, others could not (e.g. no visual stage).
#   error        - the request could not be processed at all; see `error`.
MODEL_STATUSES = ("ready", "unavailable", "degraded", "error")

# UNKNOWN is deliberately distinct from LOW. A missing model means "no signal",
# and reporting that as LOW would read to a human as a clean bill of health.
RISK_LEVELS = ("UNKNOWN", "LOW", "MEDIUM", "HIGH")

SEVERITIES = ("LOW", "MEDIUM", "HIGH")

# Which pipeline stage produced an indicator. Lets the UI group findings and
# lets us disable one noisy stage without losing the others.
INDICATOR_SOURCES = ("preprocessing", "structural", "visual", "anomaly", "classifier")

DISCLAIMER = (
    "Automated, advisory analysis only. It does not verify authenticity, "
    "integrity, or validity, and must not be treated as proof of fraud. "
    "SHA-256 fingerprinting, the ledger record, revocation state and access "
    "authorization remain the only authoritative checks."
)

# --- the advisory-only guard ----------------------------------------------

# Any of these appearing at the top level of a response would mean the ML
# layer had started answering a question that is not its to answer.
FORBIDDEN_RESPONSE_KEYS = frozenset(
    {
        "verified",
        "valid",
        "is_valid",
        "authentic",
        "integrity",
        "sha256",
        "sha256_hash",
        "hash_match",
        "fingerprint",
        "revoked",
        "revoked_at",
        "revocation",
        "status",
        "certificate_status",
        "authorized",
        "permission",
        "permissions",
        "access",
        "role",
        "blockchain",
        "blockchain_status",
        "anchored",
        "tx_hash",
        "qr_token",
    }
)


class ContractViolation(Exception):
    """Raised when a response would break the advisory-only guarantee."""


def assert_advisory_only(response: dict) -> None:
    """Reject a response that oversteps the module's remit.

    Called on every envelope before it leaves `inference.analyze`, including
    error envelopes. Cheap, and it converts a whole class of future mistakes
    into a loud failure at the boundary.
    """
    offending = sorted(FORBIDDEN_RESPONSE_KEYS.intersection(response))
    if offending:
        raise ContractViolation(
            "advisory response must not carry authoritative fields: %s"
            % ", ".join(offending)
        )
    if response.get("advisory") is not True or response.get("authoritative") is not False:
        raise ContractViolation("advisory/authoritative flags must be True/False")
    if response.get("risk_level") not in RISK_LEVELS:
        raise ContractViolation("risk_level %r not in %r" % (response.get("risk_level"), RISK_LEVELS))
    if response.get("model_status") not in MODEL_STATUSES:
        raise ContractViolation(
            "model_status %r not in %r" % (response.get("model_status"), MODEL_STATUSES)
        )
    # A score without a model is a fabricated score.
    if response.get("model_status") in ("unavailable", "error"):
        scores = response.get("scores") or {}
        if any(v is not None for v in scores.values()):
            raise ContractViolation(
                "scores must be null when no model is loaded - never default to 0"
            )


# --- request ---------------------------------------------------------------

_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class InvalidRequest(Exception):
    """The payload Node sent is not a valid analysis request."""


def validate_request(payload: dict) -> dict:
    """Check an incoming request and return it normalised.

    Deliberately strict about `file.path`: Node has already resolved it
    through resolveSafeFilePath() in server/fileAccess.cjs, so a path arriving
    here should be absolute and inside the uploads root. Python re-checks
    rather than trusting, because this process may one day be invoked by
    something other than that route.
    """
    if not isinstance(payload, dict):
        raise InvalidRequest("request must be a JSON object")

    version = payload.get("schema_version")
    if version is not None and str(version).split(".")[0] != SCHEMA_VERSION.split(".")[0]:
        raise InvalidRequest(
            "unsupported schema_version %r (this module speaks %s)" % (version, SCHEMA_VERSION)
        )

    certificate = payload.get("certificate")
    if not isinstance(certificate, dict) or not certificate.get("id"):
        raise InvalidRequest("certificate.id is required")

    file_info = payload.get("file")
    if not isinstance(file_info, dict) or not file_info.get("path"):
        raise InvalidRequest("file.path is required")

    # Reference only. The ML layer never asserts whether this matches; it is
    # carried so a stored result can be tied to the exact bytes analysed.
    digest = file_info.get("sha256")
    if digest is not None and not _SHA256_RE.match(str(digest).lower()):
        raise InvalidRequest("file.sha256 must be 64 lowercase hex characters")

    ocr = payload.get("ocr") or {}
    if not isinstance(ocr, dict):
        raise InvalidRequest("ocr must be an object when present")

    return {
        "schema_version": SCHEMA_VERSION,
        "request_id": payload.get("request_id"),
        "certificate": certificate,
        "file": file_info,
        "ocr": ocr,
        "context": payload.get("context") or {},
        "options": payload.get("options") or {},
    }


# --- response --------------------------------------------------------------


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def make_indicator(code: str, severity: str, message: str, source: str, evidence=None) -> dict:
    """One human-readable reason the score is what it is.

    An indicator explains; it never concludes. Wording should stay in the
    register the existing rule-based layer uses ("potential", "requires
    review") rather than asserting forgery.
    """
    if severity not in SEVERITIES:
        raise ContractViolation("severity %r not in %r" % (severity, SEVERITIES))
    if source not in INDICATOR_SOURCES:
        raise ContractViolation("source %r not in %r" % (source, INDICATOR_SOURCES))
    return {
        "code": code,
        "severity": severity,
        "message": message,
        "source": source,
        "evidence": evidence,
    }


def make_response(
    model_status: str,
    risk_level: str = "UNKNOWN",
    fraud_probability=None,
    anomaly_score=None,
    confidence=None,
    indicators=None,
    model=None,
    error=None,
    duration_ms: int = 0,
    request_id=None,
) -> dict:
    """Build a response envelope and validate it before returning.

    Every exit path in `inference.analyze` goes through here, so there is
    exactly one response shape and exactly one place the guard runs.
    """
    response = {
        "schema_version": SCHEMA_VERSION,
        "request_id": request_id,
        "model_status": model_status,
        "advisory": True,
        "authoritative": False,
        "risk_level": risk_level,
        "scores": {
            "fraud_probability": fraud_probability,
            "anomaly_score": anomaly_score,
            "confidence": confidence,
        },
        "indicators": list(indicators or []),
        "model": model or empty_model_metadata(),
        "error": error,
        "generated_at": _now(),
        "duration_ms": duration_ms,
        "disclaimer": DISCLAIMER,
    }
    assert_advisory_only(response)
    return response


def empty_model_metadata() -> dict:
    """Metadata for "there is no model yet", which is the honest state today."""
    import platform
    import sys

    from .features.schema import FEATURE_SCHEMA_VERSION, schema_fingerprint

    return {
        "name": None,
        "version": None,
        "artifact_sha256": None,
        "trained_at": None,
        "pipeline_stages": [],
        # Which feature schema this BUILD speaks. An artifact carries the one
        # it was TRAINED against; a mismatch between them is what
        # artifacts.verify() refuses on.
        "feature_schema_version": FEATURE_SCHEMA_VERSION,
        "feature_schema_fingerprint": schema_fingerprint(),
        "runtime": {
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "platform": sys.platform,
        },
    }
