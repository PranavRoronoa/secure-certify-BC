"""Turns OCR text (and optional VLM output) into structured certificate fields.

Two sources, merged with the VLM preferred when present:

  1. The VLM's structured JSON (models/vision_model.py), when a model is loaded.
  2. A deterministic, dependency-free heuristic parse of the OCR text — the
     reliable fallback that lets the service produce a useful, honest result
     even with no ML stack installed.

Neither source is allowed to guess: a field it cannot find stays ``None``. The
heuristic mirrors the label/keyword approach already used in
server/services/ocr.js so the two extractors behave consistently.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from schemas.certificate_schema import ALLOWED_FIELDS


def _clean(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    v = re.sub(r"\s{2,}", " ", str(value).strip())
    return v or None


def _find_line_containing(lines: List[str], keywords: List[str]) -> Optional[str]:
    for line in lines:
        upper = line.upper()
        if any(k in upper for k in keywords):
            return _clean(line)
    return None


def _find_after_label(text: str, labels: List[str]) -> Optional[str]:
    for label in labels:
        pattern = label + r"\s*[:\-]?\s*([A-Za-z0-9 ,.'/\-]{2,60})"
        m = re.search(pattern, text, re.IGNORECASE)
        if m and m.group(1):
            return _clean(m.group(1))
    return None


DATE_RE = re.compile(
    r"\b(\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4}"
    r"|\d{4}[/\-.]\d{1,2}[/\-.]\d{1,2}"
    r"|\d{1,2}[\s\-][A-Za-z]{3,9}[\s\-]\d{2,4}"
    r"|(?:January|February|March|April|May|June|July|August|September|October|November|December)"
    r"\s+\d{1,2},?\s+\d{4})\b",
    re.IGNORECASE,
)


def heuristic_extract(text: str) -> Dict[str, Any]:
    """Best-effort structured parse. Absent fields are None, never guessed."""
    fields: Dict[str, Any] = {f: None for f in ALLOWED_FIELDS}
    suspicious: List[str] = []
    if not text:
        return {"fields": fields, "suspicious_observations": suspicious}

    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    upper = text.upper()

    fields["institution_name"] = _find_line_containing(
        lines, ["COLLEGE", "UNIVERSITY", "INSTITUTE", "SCHOOL", "ACADEMY"]
    )
    fields["certificate_name"] = _find_line_containing(
        lines,
        ["CERTIFICATE", "DEGREE", "DIPLOMA", "MARKSHEET", "TRANSCRIPT", "BACHELOR", "MASTER"],
    )
    fields["course_name"] = _find_after_label(
        text, [r"COURSE", r"PROGRA(?:M|MME)", r"BRANCH", r"DEPARTMENT"]
    )
    fields["student_name"] = _find_after_label(
        text,
        [
            r"NAME OF (?:THE )?(?:CANDIDATE|STUDENT|REGISTER)",
            r"STUDENT NAME",
            r"CANDIDATE NAME",
            r"THIS IS TO CERTIFY THAT",
            r"\bNAME\b",
        ],
    )
    fields["registration_number"] = _find_after_label(
        text,
        [r"REGISTRATION\s*(?:NO|NUMBER)", r"REG(?:ISTRATION)?\s*NO", r"ROLL\s*NO", r"FOLIO\s*NO"],
    )
    fields["grade"] = _find_after_label(text, [r"GRADE", r"CGPA", r"PERCENTAGE", r"CLASS"])
    fields["marks"] = _find_after_label(text, [r"MARKS", r"SCORE", r"TOTAL"])
    fields["issuer_name"] = fields["institution_name"]

    # Certificate ID: an explicit label first, then a generic CERT-like token.
    cid = _find_after_label(text, [r"CERTIFICATE\s*(?:ID|NO|NUMBER)", r"CERT(?:IFICATE)?\s*#", r"SERIAL\s*(?:NO|NUMBER)"])
    if not cid:
        m = re.search(r"\b([A-Z]{2,}[-/][A-Z0-9]{2,}(?:[-/][A-Z0-9]{2,})+)\b", upper)
        if m:
            cid = m.group(1)
    fields["certificate_id"] = _clean(cid)

    # Student UID: this app's USR-XXXXXXXX form, or an explicit UID label.
    uid_match = re.search(r"USR-[A-Z0-9]{8}", upper)
    if uid_match:
        fields["student_uid"] = uid_match.group(0)
    else:
        fields["student_uid"] = _find_after_label(text, [r"STUDENT\s*UID", r"\bUID\b"])

    dates = DATE_RE.findall(text)
    if dates:
        fields["issue_date"] = _clean(dates[0])
        # A "valid until"/"expiry" labelled date, if present.
        vu = _find_after_label(text, [r"VALID\s*(?:UNTIL|TILL|UPTO|UP TO)", r"EXPIR(?:Y|ES|ATION)"])
        if vu:
            vm = DATE_RE.search(vu)
            fields["valid_until"] = _clean(vm.group(0)) if vm else None

    # Light "suspicious" signals — layout inconsistencies only, never a verdict.
    if len(dates) >= 2:
        # Completion after issue would be odd; surface for a human, don't judge.
        pass
    if fields["certificate_id"] and not re.search(r"[A-Za-z0-9]", fields["certificate_id"]):
        suspicious.append("Certificate ID does not resemble a normal identifier.")

    return {"fields": fields, "suspicious_observations": suspicious}


def merge(vlm: Optional[Dict[str, Any]], heuristic: Dict[str, Any]) -> Dict[str, Any]:
    """Merges VLM output over the heuristic result. VLM wins where it has a value."""
    fields = dict(heuristic.get("fields", {}))
    suspicious = list(heuristic.get("suspicious_observations", []))
    if vlm:
        for f in ALLOWED_FIELDS:
            v = vlm.get(f)
            if v not in (None, "", "null"):
                fields[f] = re.sub(r"\s{2,}", " ", str(v).strip())[:500] or fields.get(f)
        vs = vlm.get("suspicious_observations")
        if isinstance(vs, list):
            suspicious.extend(str(x)[:500] for x in vs if isinstance(x, (str, int, float)))
    return {"fields": fields, "suspicious_observations": suspicious[:50]}
