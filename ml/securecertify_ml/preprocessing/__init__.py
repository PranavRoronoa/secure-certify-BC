"""Stage 1 - preprocessing.

Turns an uploaded certificate file into a normalised in-memory image the later
stages can work on: deskew, denoise, resize, colour-space normalisation.

Two invariants this stage must keep, both of which exist because the file is
untrusted input and its SHA-256 is the authoritative record of it:

  * It NEVER writes to the uploaded file. Every operation works on a copy in
    memory. The fingerprint in the database describes the bytes on disk, and
    a preprocessing step that rewrote them would silently invalidate it.
  * It NEVER computes or reports an integrity verdict. The digest carried in
    the request is context, not something to check here.

Not implemented - the architecture is defined, the model is not built.
"""

from __future__ import annotations

import os

from ..errors import AnalysisError, ErrorCode

# Formats the visual stages can read. Matches server/ocr.cjs, which also
# excludes PDF for want of a rasteriser rather than pretending to support it.
SUPPORTED_EXTENSIONS = frozenset({"jpg", "jpeg", "png"})

# Set by the Node caller. Defence in depth: Node has already resolved the path
# through resolveSafeFilePath(), but this process re-checks containment so it
# is not one refactor away from reading arbitrary files.
FILE_ROOT_ENV = "SECURECERTIFY_ML_FILE_ROOT"


def is_available() -> bool:
    """True once opencv/Pillow are installed in ml/.venv."""
    try:
        import cv2  # noqa: F401
        import PIL  # noqa: F401
    except ImportError:
        return False
    return True


def resolve_and_check(path: str) -> str:
    """Return the real path, refusing anything outside the permitted root.

    Implemented now (rather than stubbed) because it is a security check, and
    a security check that arrives later than the code it guards tends not to
    arrive at all.
    """
    real = os.path.realpath(path)

    root = os.environ.get(FILE_ROOT_ENV)
    if root:
        real_root = os.path.realpath(root)
        # commonpath, not startswith: "/uploads-evil" must not pass for
        # a root of "/uploads".
        try:
            shared = os.path.commonpath([real, real_root])
        except ValueError:  # different drives on Windows
            shared = None
        if shared != real_root:
            raise AnalysisError(
                ErrorCode.FILE_OUTSIDE_ROOT,
                "Certificate file is outside the permitted storage directory.",
            )

    if not os.path.isfile(real):
        raise AnalysisError(
            ErrorCode.FILE_NOT_FOUND, "Certificate file could not be found on disk."
        )
    return real


def supported(file_type: str) -> bool:
    return (file_type or "").lower().lstrip(".") in SUPPORTED_EXTENSIONS


def prepare(path: str, file_type: str):
    """Load and normalise the image. Returns an opaque handle for later stages.

    Raises AnalysisError(UNSUPPORTED_FORMAT | DEPENDENCY_MISSING).
    """
    if not supported(file_type):
        raise AnalysisError(
            ErrorCode.UNSUPPORTED_FORMAT,
            "Visual analysis supports JPG and PNG certificates only.",
        )
    resolve_and_check(path)
    if not is_available():
        raise AnalysisError(
            ErrorCode.DEPENDENCY_MISSING,
            "Image processing libraries are not installed in this environment.",
        )
    raise AnalysisError(
        ErrorCode.MODEL_UNAVAILABLE, "Preprocessing pipeline is not implemented yet."
    )
