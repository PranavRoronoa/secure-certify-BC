#!/usr/bin/env python
"""CLI boundary: JSON on stdin, JSON on stdout.

This is how Node will invoke the analyser - a short-lived child process, not a
service. No HTTP listener, no port, no long-running daemon. That choice is
deliberate:

  * Nothing new is exposed on the network. A FastAPI/Flask process would be a
    second, unauthenticated attack surface next to an Express app whose
    authorization was hardened at length; a stdin/stdout child inherits the
    caller's trust boundary instead of creating one.
  * A wedged or memory-hungry model dies with its process. server/ocr.cjs
    already caps OCR at 30s for exactly this reason.
  * Untrusted files get parsed by large C/C++ libraries (OpenCV, libjpeg).
    Process isolation means a crash there cannot take the API down.

Usage:
    python ml/analyze.py < request.json
    python ml/analyze.py --selftest       # contract demo, no input needed

Exit codes:
    0  a response envelope was written (INCLUDING an error envelope - the
       analysis ran and reported honestly)
    2  stdin was not valid JSON; nothing could be written
"""

from __future__ import annotations

import json
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from securecertify_ml import analyze  # noqa: E402


SELFTEST_REQUEST = {
    "schema_version": "1.0",
    "request_id": "selftest",
    "certificate": {
        "id": "00000000-0000-0000-0000-000000000000",
        "file_type": "png",
        "certificate_name": "Example Certificate",
    },
    "file": {
        "path": "uploads/certificates/EXAMPLE/0.png",
        "sha256": "0" * 64,
        "size_bytes": 0,
    },
    "ocr": {"status": "completed", "data": {"overallConfidence": 0.91}},
    "context": {"owner_full_name": "Example Student"},
    "options": {"timeout_ms": 30000},
}


def main(argv) -> int:
    if "--selftest" in argv:
        payload = SELFTEST_REQUEST
    else:
        raw = sys.stdin.read()
        try:
            payload = json.loads(raw) if raw.strip() else {}
        except ValueError as exc:
            # Cannot produce a response envelope without a request, so this is
            # the one path that reports through the exit code instead.
            sys.stderr.write("invalid JSON on stdin: %s\n" % exc)
            return 2

    # analyze() is total - a failure is a valid envelope, not an exception.
    sys.stdout.write(json.dumps(analyze(payload), indent=2))
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
