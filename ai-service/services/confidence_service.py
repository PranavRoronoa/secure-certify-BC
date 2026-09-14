"""Derives an overall extraction confidence in [0, 1].

The confidence reflects how much the service TRUSTS its own reading — it is not
a statement about the certificate's authenticity (that is the backend's job).
It blends:

  * OCR mean confidence (if any engine ran),
  * how many of the key fields were found,
  * a bonus when a real VLM produced the fields (vs the heuristic fallback).

With no OCR and no VLM, confidence is low and the result is flagged degraded, so
the backend routes it to manual review rather than trusting it.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

KEY_FIELDS = ["certificate_id", "student_name", "certificate_name", "issue_date"]


def compute_confidence(
    *,
    fields: Dict[str, Any],
    ocr_confidence: Optional[float],
    used_vlm: bool,
    ocr_available: bool,
) -> float:
    found_key = sum(1 for f in KEY_FIELDS if fields.get(f))
    key_ratio = found_key / len(KEY_FIELDS)

    # Base signal: OCR confidence if we have it, else a modest floor when text
    # was read at all.
    if ocr_confidence is not None:
        base = ocr_confidence
    elif ocr_available:
        base = 0.4
    else:
        base = 0.15

    # Weighted blend of read quality and completeness.
    conf = 0.5 * base + 0.4 * key_ratio
    if used_vlm:
        conf += 0.1  # a real VLM read is worth a little more than the heuristic

    return max(0.0, min(1.0, round(conf, 3)))


def status_for(confidence: float, ocr_available: bool, used_vlm: bool) -> str:
    """'ok' when we read the document with a real engine; 'degraded' otherwise."""
    if (ocr_available or used_vlm) and confidence >= 0.35:
        return "ok"
    return "degraded"
