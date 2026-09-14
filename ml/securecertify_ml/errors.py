"""Typed error / unavailable states.

The ML layer fails often and legitimately: no model trained yet, torch not
installed, a PDF it cannot rasterise. None of those are exceptional, and none
of them may be papered over with a fabricated score. Each gets an explicit
code so Node can decide what to show and whether retrying is worthwhile.

This mirrors how server/ocr.cjs already reports 'unsupported_format' vs
'failed' instead of returning empty data and letting the caller guess.
"""

from __future__ import annotations


class ErrorCode:
    # No trained artifact on disk. Expected until the model exists.
    MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
    # torch / opencv / xgboost not installed in ml/.venv.
    DEPENDENCY_MISSING = "DEPENDENCY_MISSING"
    # File type the visual stages cannot read (PDF today, as with OCR).
    UNSUPPORTED_FORMAT = "UNSUPPORTED_FORMAT"
    # Path resolved but nothing there - the file moved or was deleted.
    FILE_NOT_FOUND = "FILE_NOT_FOUND"
    # Path escaped the permitted root. A bug or an attack; either way, refuse.
    FILE_OUTSIDE_ROOT = "FILE_OUTSIDE_ROOT"
    # Malformed request from the caller.
    INVALID_REQUEST = "INVALID_REQUEST"
    # Analysis exceeded its budget.
    TIMEOUT = "TIMEOUT"
    # Anything unanticipated. Never leaks a traceback to the caller.
    INTERNAL = "INTERNAL"


# Whether the same request could succeed later without a code change.
_RECOVERABLE = {
    ErrorCode.MODEL_UNAVAILABLE: False,
    ErrorCode.DEPENDENCY_MISSING: False,
    ErrorCode.UNSUPPORTED_FORMAT: False,
    ErrorCode.FILE_NOT_FOUND: False,
    ErrorCode.FILE_OUTSIDE_ROOT: False,
    ErrorCode.INVALID_REQUEST: False,
    ErrorCode.TIMEOUT: True,
    ErrorCode.INTERNAL: True,
}


def make_error(code: str, message: str) -> dict:
    """Build the `error` object carried in a response envelope.

    `message` is shown to a user, so it must stay free of paths, stack traces
    and internal identifiers.
    """
    return {
        "code": code,
        "message": message,
        "recoverable": _RECOVERABLE.get(code, False),
    }


class AnalysisError(Exception):
    """Raised inside the pipeline; converted to an envelope at the boundary."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message
