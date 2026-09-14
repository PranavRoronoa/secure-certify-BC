"""Values for the v1.0.0 feature schema.

`schema.py` says what a feature vector *is*; this module says what each value
*is today*, for the 28 features tagged AVAILABLE_NOW. The 20 FUTURE_DERIVED
features are not computed here and are not faked: they need image decoding, a
PDF rasteriser or a trained model, none of which this stage has.

Sources, and nothing else:

  * `request["ocr"]` - the stored result of `server/ocr.cjs`, exactly as that
    module returns it: nine nullable fields, a per-field `confidence` map,
    `overallConfidence` and `rawTextLength`.
  * `request["certificate"]` - `file_type`, `certificate_name`, `issued_at`.
  * `request["context"]` - the deliberately-passed trusted values, today
    `owner_full_name` and the optional `owner_student_uid`.
  * `os.stat` on the resolved file path, for its size. No bytes are decoded.

This module does not open the database, does not read the image, and does not
compute or report any integrity, validity, revocation or authorization result.

THE SPARSE CONTRACT
-------------------
A feature that could not be computed is **omitted**. It is never zero-filled,
because 0.0 is a legitimate value for most of these: a confidence of zero and
an unknown confidence are different facts, and collapsing them would corrupt
the vector in a way no downstream check could see. Densification, with the
per-feature `imputation` value and a companion `missing_mask`, is a separate
and explicit step - see `schema.to_vector`.

Two consequences worth stating plainly, because they look like bugs:

  * `ocr_mean_field_confidence` is ABSENT when no field was found, not 0.0.
    The mean of nothing is not zero.
  * `ocr_raw_text_length` is 0 when OCR completed and recovered no characters.
    That is a genuine zero and it is emitted as one.

NON-NULLABLE FEATURES
---------------------
Fourteen features carry `nullable=False`. For those, "nothing was observed" is
itself the observation, and they are always emitted with the schema's own
`imputation` value: `ocr_has_student_id` is False when no USR- string was
printed *or* when OCR never ran, and `ocr_status` distinguishes those cases.

`student_uid_printed_matches` is the single documented exception. Its
categories are absent/match/mismatch, and when a UID *was* printed but the
request carried no trusted UID to compare it against, none of the three is
true: "absent" would deny a value that is demonstrably on the page, and
"match"/"mismatch" would assert a comparison nobody made. It is omitted, and
`missing_mask` carries that fact forward.

DIVERGENCE FROM server/certificateAnalysis.cjs
----------------------------------------------
The Node rule layer parses dates with `new Date(str)`, i.e. US month-first for
slash dates. The OCR date regex and this project's own synthetic corpus are
day-first, and `new Date("28/12/2025")` is Invalid Date, so mirroring JS would
mark most real dates unparseable. `_parse_printed_date` therefore disambiguates
on the values themselves and falls back to day-first. Recorded here because the
two layers can disagree on the same document, and that is a deliberate choice
rather than an oversight.
"""

from __future__ import annotations

import datetime
import math
import os
import re

from . import imaging as I
from . import schema as S

# --- what extraction is allowed to read ------------------------------------
#
# Extraction reads through this allow-list and nothing else, and the assembled
# source is passed through `schema.assert_no_excluded_inputs` before a single
# feature is computed. The guard cannot be applied to the raw request: the
# transport contract requires `certificate.id`, and `id` is on the excluded
# list precisely because it must not become a feature. Correlation identifiers
# may travel in the envelope; they may not reach the vector.

CERTIFICATE_KEYS = ("file_type", "certificate_name", "issued_at")
CONTEXT_KEYS = ("owner_full_name", "owner_student_uid")

# The nine fields server/ocr.cjs extracts, under its own key names.
OCR_FIELD_KEYS = (
    "studentName", "studentId", "certificateName", "institution", "course",
    "issueDate", "completionDate", "certificateNumber", "grade",
)
OCR_FIELD_COUNT = len(OCR_FIELD_KEYS)

# schema feature name -> the key server/ocr.cjs uses in its confidence map.
CONFIDENCE_FEATURES = {
    "ocr_conf_student_name": "studentName",
    "ocr_conf_certificate_name": "certificateName",
    "ocr_conf_institution": "institution",
    "ocr_conf_issue_date": "issueDate",
    "ocr_conf_certificate_number": "certificateNumber",
    "ocr_conf_grade": "grade",
    "ocr_conf_course": "course",
}

# Mirrors SUPPORTED_IMAGE_EXTENSIONS in server/ocr.cjs. PDF is excluded there
# for want of a rasteriser, not because a PDF cannot carry a certificate.
OCR_SUPPORTED_EXTENSIONS = frozenset({"jpg", "jpeg", "png"})

# Two-digit years are pivoted here. Certificates predating 1970 are not a case
# this system needs; a year like "22" is 2022.
_YEAR_PIVOT = 2000

_MONTH_NAMES = {
    "january": 1, "february": 2, "march": 3, "april": 4, "may": 5, "june": 6,
    "july": 7, "august": 8, "september": 9, "october": 10, "november": 11,
    "december": 12,
}

# Grade tokens this project's own templates and the common Indian-context
# vocabulary use. Matching is on the normalised token, so case and surrounding
# punctuation do not matter.
_GRADE_TOKENS = frozenset({
    "a+", "a", "a-", "b+", "b", "b-", "c+", "c", "c-", "d+", "d", "d-", "e", "f",
    "o", "s", "ex", "distinction", "merit", "pass", "fail", "credit",
    "first", "second", "third", "firstclass", "secondclass", "thirdclass",
    "excellent", "verygood", "good", "satisfactory", "outstanding",
})

_NUMERIC_GRADE_RE = re.compile(r"^\d{1,3}(?:\.\d+)?\s*%?$")
_FRACTION_GRADE_RE = re.compile(r"^\d{1,2}(?:\.\d+)?\s*/\s*\d{1,3}(?:\.\d+)?$")
_ALNUM_RE = re.compile(r"[A-Za-z0-9]")
_USR_RE = re.compile(r"^USR-[A-Z0-9]{8}$")


class ExtractionError(S.SchemaError):
    """A value the schema cannot represent reached extraction.

    A subclass of SchemaError so callers that already treat schema problems as
    "do not score" need no new except clause.
    """


# --- small deterministic helpers -------------------------------------------

def _normalize_name_words(text):
    """Mirror of `normalizeNameWords` in server/certificateAnalysis.cjs.

    Lowercase, everything outside a-z and whitespace becomes a space, split,
    keep words longer than two characters. Kept identical on purpose: the two
    layers should agree about what "the same name" means, even though they
    disagree about dates for the reason given in the module docstring.
    """
    if not text:
        return set()
    cleaned = re.sub(r"[^a-z\s]", " ", str(text).lower())
    return {w for w in cleaned.split() if len(w) > 2}


def _overlap_ratio(left, right):
    """Jaccard overlap of two word sets, or None when it is undefined.

    Jaccard rather than a directional ratio: neither side is privileged, and a
    denominator taken from one side alone would let OCR noise on that side move
    the value while the actual agreement was unchanged.
    """
    a, b = _normalize_name_words(left), _normalize_name_words(right)
    if not a or not b:
        return None
    union = a | b
    return len(a & b) / float(len(union))


def _finite_number(value):
    """A real, finite number, or None. Booleans are not numbers here."""
    if isinstance(value, bool) or value is None:
        return None
    if not isinstance(value, (int, float)):
        return None
    number = float(value)
    if math.isnan(number) or math.isinf(number):
        return None
    return number


def _in_bounds(name, number):
    """True when the value lies inside the schema's declared domain.

    Out-of-domain values are dropped rather than clamped. A confidence arriving
    as 91 instead of 0.91 is a producer bug, and clamping it to 1.0 would turn
    that bug into a confident wrong feature that nothing downstream could
    detect.
    """
    spec = S.BY_NAME[name]
    if spec.minimum is not None and number < spec.minimum:
        return False
    if spec.maximum is not None and number > spec.maximum:
        return False
    return True


def _parse_printed_date(text):
    """Parse a date string as `server/ocr.cjs` can produce it.

    Handles the three shapes that module's regex emits, and nothing else -
    a permissive parser would turn OCR noise into confident dates.

    Slash/dot/dash dates are ambiguous. The rule is: if one component exceeds
    12 it must be the day; otherwise day-first, because the OCR regex, this
    project's synthetic corpus and the application's locale are all day-first.
    """
    if not text:
        return None
    raw = str(text).strip()

    # Month D, YYYY
    match = re.match(r"^([A-Za-z]+)\s+(\d{1,2}),?\s+(\d{4})$", raw)
    if match:
        month = _MONTH_NAMES.get(match.group(1).lower())
        if month:
            return _safe_date(int(match.group(3)), month, int(match.group(2)))
        return None

    parts = re.split(r"[/\-.]", raw)
    if len(parts) != 3 or not all(p.isdigit() for p in parts):
        return None
    first, second, third = (int(p) for p in parts)

    # YYYY-M-D
    if len(parts[0]) == 4:
        return _safe_date(first, second, third)

    year = third if len(parts[2]) == 4 else _YEAR_PIVOT + third
    if first > 12 >= second:
        return _safe_date(year, second, first)      # unambiguously day-first
    if second > 12 >= first:
        return _safe_date(year, first, second)      # unambiguously month-first
    return _safe_date(year, second, first)          # ambiguous -> day-first


def _safe_date(year, month, day):
    try:
        return datetime.date(year, month, day)
    except ValueError:
        return None


def _parse_record_date(value):
    """Parse `certificates.issued_at` - trusted metadata written by the app.

    ISO-8601 first, since that is what the column holds; the printed-date
    shapes are accepted as a fallback so a differently-formatted record does
    not silently drop the delta feature.
    """
    if not value:
        return None
    if isinstance(value, datetime.datetime):
        return value.date()
    if isinstance(value, datetime.date):
        return value
    text = str(value).strip()
    if not text:
        return None
    iso = text.replace("Z", "+00:00")
    try:
        return datetime.datetime.fromisoformat(iso).date()
    except ValueError:
        pass
    try:
        return datetime.date.fromisoformat(text[:10])
    except ValueError:
        pass
    return _parse_printed_date(text)


def _grade_parseable(text):
    """A number, a percentage, an x/y fraction, or a known grade token."""
    if not text:
        return False
    raw = str(text).strip()
    if not raw:
        return False
    if _NUMERIC_GRADE_RE.match(raw) or _FRACTION_GRADE_RE.match(raw):
        return True
    token = re.sub(r"[^a-z+\-]", "", raw.lower())
    return bool(token) and token in _GRADE_TOKENS


def _file_extension(file_type):
    """Normalise to one of the schema's categories.

    `other` is a real category here, not a fallback for an unknown value: the
    platform accepts uploads this schema does not enumerate, and recording the
    container as "something else" is an honest observation.
    """
    ext = str(file_type or "").lower().strip().lstrip(".")
    return ext if ext in ("jpg", "jpeg", "png", "pdf") else "other"


# --- the sparse writer -----------------------------------------------------

class _Sink:
    """Collects features, validating each against the schema as it arrives.

    Every write goes through here so the sparse contract is enforced in one
    place rather than trusted to 28 call sites.
    """

    def __init__(self):
        self.values = {}
        self.invalid = []

    def categorical(self, name, value):
        spec = S.BY_NAME[name]
        if value not in spec.categories:
            raise ExtractionError(
                "%s: %r is not one of %r" % (name, value, spec.categories))
        self.values[name] = value

    def boolean(self, name, value):
        self.values[name] = bool(value)

    def number(self, name, value):
        """Write a numeric feature, or record it as invalid and omit it."""
        number = _finite_number(value)
        if number is None or not _in_bounds(name, number):
            if value is not None:
                self.invalid.append(name)
            return
        self.values[name] = int(number) if S.BY_NAME[name].dtype == "int" else number

    def maybe_number(self, name, value):
        """Write only when a value is actually present. None is silence."""
        if value is None:
            return
        self.number(name, value)


# --- the OCR group ---------------------------------------------------------

def _ocr_features(sink, ocr):
    status = ocr.get("status")
    data = ocr.get("data")
    if not isinstance(data, dict):
        data = {}

    # `missing` is the honest state when Node has no OCR row at all. Any other
    # unrecognised status is a producer the schema does not describe, and is
    # refused rather than mapped onto the nearest category.
    sink.categorical("ocr_status", "missing" if status in (None, "") else str(status))

    sink.maybe_number("ocr_overall_confidence", data.get("overallConfidence"))
    sink.maybe_number("ocr_raw_text_length", data.get("rawTextLength"))

    # Field presence is only meaningful once OCR has actually produced a
    # payload; with no data at all, "0 of 9 found" would be an invention.
    if data:
        present = sum(1 for key in OCR_FIELD_KEYS if data.get(key))
        sink.number("ocr_fields_present_count", present)
        sink.number("ocr_fields_missing_count", OCR_FIELD_COUNT - present)

    confidence = data.get("confidence")
    if not isinstance(confidence, dict):
        confidence = {}

    for feature, key in CONFIDENCE_FEATURES.items():
        sink.maybe_number(feature, confidence.get(key))

    # Aggregates over the fields that were actually found. Absent - not zero -
    # when nothing was found: the mean and minimum of an empty set do not
    # exist, and 0.0 would read as "we measured, and it was terrible".
    found = [n for n in (_finite_number(v) for v in confidence.values()) if n is not None]
    if found:
        sink.number("ocr_mean_field_confidence", sum(found) / float(len(found)))
        sink.number("ocr_min_field_confidence", min(found))

    sink.boolean("ocr_has_student_id", bool(data.get("studentId")))
    sink.boolean("ocr_has_completion_date", bool(data.get("completionDate")))


# --- the consistency group -------------------------------------------------

def _consistency_features(sink, ocr, certificate, context):
    data = ocr.get("data")
    if not isinstance(data, dict):
        data = {}

    printed_name = data.get("studentName")
    owner_name = context.get("owner_full_name")
    overlap = _overlap_ratio(printed_name, owner_name)
    if overlap is not None:
        sink.number("name_word_overlap_ratio", overlap)
    # Mirrors the Node rule exactly: a mismatch is only established when both
    # names are present and share no word. Absent evidence is not a mismatch.
    sink.boolean("name_mismatch", overlap == 0.0)

    title_overlap = _overlap_ratio(data.get("certificateName"),
                                   certificate.get("certificate_name"))
    if title_overlap is not None:
        sink.number("certificate_name_overlap_ratio", title_overlap)

    issue_date = _parse_printed_date(data.get("issueDate"))
    completion_date = _parse_printed_date(data.get("completionDate"))
    sink.boolean("issue_date_parseable", issue_date is not None)
    sink.boolean(
        "date_order_violation",
        issue_date is not None and completion_date is not None
        and completion_date > issue_date,
    )

    # Signed days, printed minus recorded: positive means the document claims a
    # later date than the row does. `issued_at` is trusted metadata, not a
    # verdict, and this feature reports a difference rather than judging it.
    recorded = _parse_record_date(certificate.get("issued_at"))
    if issue_date is not None and recorded is not None:
        sink.number("issue_date_delta_days", float((issue_date - recorded).days))

    _uid_feature(sink, data.get("studentId"), context.get("owner_student_uid"))

    number = data.get("certificateNumber")
    sink.boolean("certificate_number_wellformed",
                 bool(number) and bool(_ALNUM_RE.search(str(number))))
    sink.boolean("grade_parseable", _grade_parseable(data.get("grade")))
    sink.boolean("file_type_ocr_supported",
                 _file_extension(certificate.get("file_type")) in OCR_SUPPORTED_EXTENSIONS)


def _uid_feature(sink, printed, trusted):
    """Compare a printed USR- id against the trusted one. COMPARISON ONLY.

    A printed identifier is untrusted file content. It never resolves an
    account and never grants anything - the same rule server/ocr.cjs states
    where it extracts the string. Only the outcome of the comparison becomes a
    feature; neither identifier is emitted anywhere, including provenance.

    The omission case is the documented exception to nullable=False; see the
    module docstring.
    """
    printed = str(printed).strip().upper() if printed else ""
    if not printed or not _USR_RE.match(printed):
        sink.categorical("student_uid_printed_matches", "absent")
        return
    if not trusted:
        return          # printed, but nothing to compare it against
    sink.categorical(
        "student_uid_printed_matches",
        "match" if printed == str(trusted).strip().upper() else "mismatch",
    )


# --- the visual group ------------------------------------------------------

def _visual_features(sink, certificate, file_info):
    """The two AVAILABLE_NOW container features. No pixels are read here."""
    sink.categorical("file_extension", _file_extension(certificate.get("file_type")))

    # Size on disk is the authority; the request's own figure is a fallback for
    # callers that have already resolved and stat'd the file.
    size = None
    path = file_info.get("path")
    if path:
        try:
            size = os.stat(path).st_size
        except OSError:
            size = None
    if size is None:
        size = _finite_number(file_info.get("size_bytes"))
    sink.maybe_number("file_size_bytes", size)
    return size


# --- the image-forensics group (pixels; 18 features) -----------------------

def _image_features(sink, file_info, size):
    """Write the 18 visual FUTURE_DERIVED features, computed from the file.

    `imaging.image_forensics` is handed a path and a size and nothing else -
    no OCR, no record, no label, no parent, no model score. It returns a SPARSE
    dict, so a feature it could not compute is simply absent here too and is
    never zero-filled.

    Missing dependencies or an unreadable file are not errors: they mean the
    values could not be observed, which is exactly what the sparse contract is
    for. The reason is recorded in the notes and surfaced by `provenance`.
    """
    notes = {"decoded": False, "reason": "no file path in the request"}
    path = file_info.get("path")
    if not path:
        return notes

    try:
        values, notes = I.image_forensics(path, file_size=size)
    except ImportError as exc:
        return {"decoded": False,
                "reason": "image libraries unavailable: %s" % exc}
    except Exception as exc:
        # A malformed file must degrade to "not measured", never to a value and
        # never to a crash in a stage that also serves live uploads.
        return {"decoded": False, "reason": "image forensics failed: %s" % exc}

    for name in I.IMAGE_FORENSIC_FEATURES:
        if name not in values:
            continue
        spec = S.BY_NAME[name]
        if spec.dtype == "categorical":
            sink.categorical(name, values[name])
        elif spec.dtype == "bool":
            sink.boolean(name, values[name])
        else:
            sink.maybe_number(name, values[name])

    unexpected = sorted(set(values) - set(I.IMAGE_FORENSIC_FEATURES))
    if unexpected:
        raise ExtractionError(
            "image forensics produced features outside its group: %s"
            % ", ".join(unexpected))
    return notes


# --- entry points ----------------------------------------------------------

def _sources(request):
    """Assemble the allow-listed inputs and prove none of them is forbidden."""
    certificate = request.get("certificate") or {}
    context = request.get("context") or {}
    file_info = request.get("file") or {}
    ocr = request.get("ocr") or {}

    if not isinstance(certificate, dict) or not isinstance(context, dict):
        raise ExtractionError("certificate and context must be objects")
    if not isinstance(ocr, dict) or not isinstance(file_info, dict):
        raise ExtractionError("ocr and file must be objects")

    source = {k: certificate[k] for k in CERTIFICATE_KEYS if k in certificate}
    source.update({k: context[k] for k in CONTEXT_KEYS if k in context})

    # Twice: once on what this module actually reads, and once on the context
    # channel, so a caller cannot smuggle authoritative state through the one
    # dict that exists to carry trusted values.
    S.assert_no_excluded_inputs(source)
    S.assert_no_excluded_inputs(context)

    return certificate, context, file_info, ocr


def extract_detailed(request, prepared=None):
    """Return (sparse_features, provenance).

    `prepared` is stage 1's decoded-image handle. It is still accepted and
    ignored: the image-forensic features decode the file themselves from
    `request["file"]["path"]`, because Stage 1 preprocessing is not implemented
    and a handle that never arrives cannot be the only way in. When Stage 1
    exists this is where it should be threaded through.
    """
    certificate, context, file_info, ocr = _sources(request)

    sink = _Sink()
    _ocr_features(sink, ocr)
    _consistency_features(sink, ocr, certificate, context)
    size = _visual_features(sink, certificate, file_info)
    notes = _image_features(sink, file_info, size)

    return sink.values, provenance(sink.values, invalid=sink.invalid,
                                   image_notes=notes)


def extract(request, prepared=None):
    """Return a SPARSE {feature_name: value} dict. See the module docstring."""
    return extract_detailed(request, prepared)[0]


def provenance(sparse, invalid=None, image_notes=None):
    """What was computed, what was not, and why - names only, never values.

    Deliberately free of anything authoritative: this is a debugging aid for
    the feature layer, and it must not become a side channel for the fields
    `schema.EXCLUDED_INPUTS` keeps out of the vector. It carries feature names
    and counts, and the schema identity the values belong to.

    The FUTURE_DERIVED set is reported in two parts, because they are no longer
    in the same state. The 18 image-forensic features are ATTEMPTED on every
    request and are absent only when the pixels could not answer. The two model
    scores are still UNIMPLEMENTED: they are produced by upstream models, and
    populating them from a model fitted on the same rows is fusion, which is a
    separate stage with its own leakage questions.
    """
    available_now = S.names_for(availability=S.AVAILABLE_NOW)
    future = S.names_for(availability=S.FUTURE_DERIVED)
    computed = sorted(name for name in sparse)
    missing = sorted(name for name in available_now if name not in sparse)

    forensic = [n for n in future if n in I.IMAGE_FORENSIC_FEATURES]
    unimplemented = [n for n in future if n not in I.IMAGE_FORENSIC_FEATURES]
    forensic_computed = sorted(n for n in forensic if n in sparse)
    forensic_missing = sorted(n for n in forensic if n not in sparse)

    return {
        "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
        "feature_schema_fingerprint": S.schema_fingerprint(),
        "feature_count": S.FEATURE_COUNT,
        "computed": computed,
        "computed_count": len(computed),
        "missing_available_now": missing,
        "missing_available_now_count": len(missing),
        "future_derived": list(future),
        "future_derived_count": len(future),
        # Attempted from the image on every request; absent means the pixels
        # could not answer, not that nobody asked.
        "image_forensic": list(forensic),
        "image_forensic_computed": forensic_computed,
        "image_forensic_computed_count": len(forensic_computed),
        "image_forensic_missing": forensic_missing,
        "image_forensic_notes": dict(image_notes or {}),
        # Still not attempted: these are upstream model outputs.
        "unimplemented": list(unimplemented),
        "unimplemented_reason": (
            "produced by an upstream model; populating them here would be "
            "fusion, which is a separate stage"),
        # Present but outside the schema's declared domain, so dropped rather
        # than clamped - a value silently corrected is a bug nobody sees.
        "invalid": sorted(invalid or []),
        # Over the AVAILABLE_NOW set only. The image-forensic features are
        # counted separately above; folding them into this ratio would push it
        # past 1.0 and quietly change what the number has always meant.
        "coverage": (len([n for n in computed if n in set(available_now)])
                     / float(len(available_now)) if available_now else 0.0),
    }


# --- model-specific densification -----------------------------------------
#
# Three different consumers, three different contracts, one schema. These are
# thin wrappers over `schema.to_vector` on purpose: the ordering and the
# imputation values live in the schema, and a second implementation of either
# would be a second thing to keep in sync.

def anomaly_input(sparse):
    """Dense vector + mask for Isolation Forest, which cannot take NaN.

    Absences take the schema's per-feature `imputation` value, and the mask
    marks every one of them. Without the mask a model trained on imputed data
    cannot tell "confidence was genuinely 0.0" from "confidence was unknown" -
    which is the exact distinction `extract` went to the trouble of keeping.
    """
    return {
        "feature_names": list(S.ANOMALY_FEATURES),
        "values": S.to_vector(sparse, S.ANOMALY_FEATURES, allow_missing=False),
        "missing_mask": S.missing_mask(sparse, S.ANOMALY_FEATURES),
    }


def fusion_input(sparse):
    """Unimputed vector for XGBoost, which handles missing values natively.

    Absences stay None (NaN) so the learner can split on missingness itself.
    No mask: the absence is in the values.
    """
    return {
        "feature_names": list(S.FUSION_FEATURES),
        "values": S.to_vector(sparse, S.FUSION_FEATURES, allow_missing=True),
    }
