#!/usr/bin/env python
"""Feature-extraction tests: the sparse contract, and the schema it serves.

    ml/.venv/Scripts/python.exe ml/tests/test_features.py

Exit 0 only when every assertion passes. Same convention as
test_generator.py and the Node security suites.

The assertions that matter most here are the ones about ABSENCE. A feature
extractor that returns plausible numbers for everything is easy to write and
impossible to audit: the whole design rests on 0.0 and "unknown" staying
distinct all the way from server/ocr.cjs to the model input, and nothing
downstream can recover that distinction once it is lost.
"""

from __future__ import annotations

import copy
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from securecertify_ml import features as F                     # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.dataset import templates as T            # noqa: E402

PASSED = 0
FAILED = 0


def check(label, condition, detail=""):
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print("  PASS  %s" % label)
    else:
        FAILED += 1
        print("  FAIL  %s %s" % (label, detail))


def section(name):
    print("\n=== %s ===" % name)


def raises(exc_type, fn, *args, **kwargs):
    try:
        fn(*args, **kwargs)
    except exc_type:
        return True
    except Exception:
        return False
    return False


# The fingerprint this build was written against. Pinned as a literal on
# purpose: if someone edits a feature's dtype, bounds, categories or order,
# this line fails before any model is trained against the changed schema.
FINGERPRINT = "f05735f4fe195441ae029a6d5478638bea9afaabd2068d4fc95caa9f89b4d4f0"

AVAILABLE = S.names_for(availability=S.AVAILABLE_NOW)
FUTURE = S.names_for(availability=S.FUTURE_DERIVED)


def full_request():
    """A request with every AVAILABLE_NOW input present."""
    return {
        "schema_version": "1.0",
        "certificate": {
            "id": "c-1",
            "file_type": "png",
            "certificate_name": "Statement of Attainment",
            "issued_at": "2022-01-08",
        },
        "file": {"path": "/uploads/none.png", "sha256": "a" * 64, "size_bytes": 123456},
        "ocr": {
            "status": "completed",
            "data": {
                "studentName": "Halcyon Jarrow",
                "studentId": "USR-G38KFEB3",
                "certificateName": "Statement of Attainment",
                "institution": "Gildenhall Institute of Applied Study",
                "course": "Database Engineering",
                "issueDate": "08/01/2022",
                "completionDate": "04/01/2022",
                "certificateNumber": "GIL-2022-47218",
                "grade": "B",
                "confidence": {
                    "studentName": 0.92, "certificateName": 0.81,
                    "institution": 0.77, "issueDate": 0.64,
                    "certificateNumber": 0.70, "grade": 0.55, "course": 0.88,
                },
                "overallConfidence": 0.79,
                "rawTextLength": 412,
            },
        },
        "context": {
            "owner_full_name": "Halcyon Jarrow",
            "owner_student_uid": "USR-G38KFEB3",
        },
    }


# --- the schema is untouched -----------------------------------------------

section("the schema this build speaks is unchanged")

check("fingerprint matches the pinned value", S.schema_fingerprint() == FINGERPRINT,
      S.schema_fingerprint())
check("version is 1.0.0", S.FEATURE_SCHEMA_VERSION == "1.0.0", S.FEATURE_SCHEMA_VERSION)
check("48 features", S.FEATURE_COUNT == 48, S.FEATURE_COUNT)
check("28 available_now", len(AVAILABLE) == 28, len(AVAILABLE))
check("20 future_derived", len(FUTURE) == 20, len(FUTURE))
check("anomaly view is 46 (no derived group)", len(S.ANOMALY_FEATURES) == 46,
      len(S.ANOMALY_FEATURES))
check("fusion view is all 48", len(S.FUSION_FEATURES) == 48, len(S.FUSION_FEATURES))
check("fingerprint is stable across calls",
      S.schema_fingerprint() == S.schema_fingerprint())
check("compatibility block carries the fingerprint",
      S.compatibility()["feature_schema_fingerprint"] == FINGERPRINT)

# --- everything currently available is computed ----------------------------

section("every available_now feature is computed from a full request")

sparse, prov = F.extract_detailed(full_request())

missing = [n for n in AVAILABLE if n not in sparse]
check("all 28 available_now features present", not missing, missing)
check("coverage reported as 1.0", prov["coverage"] == 1.0, prov["coverage"])
# This request points at a path that does not exist, so no pixel can be read.
# Since Phase 2E the 18 image-forensic features are ATTEMPTED on every request,
# and the correct outcome here is that all of them stay absent except
# `color_mode`, which is non-nullable and whose schema provides "unknown" as
# the honest category for "the container could not be examined".
emitted_future = [n for n in FUTURE if n in sparse]
check("the only future_derived feature emitted without a readable image is "
      "color_mode", emitted_future == ["color_mode"], str(emitted_future))
check("and it takes the schema's own 'unknown' category, not a guess",
      sparse.get("color_mode") == "unknown")
check("no pixel measurement is invented when there are no pixels",
      not [n for n in FUTURE
           if n in sparse and S.BY_NAME[n].dtype in ("int", "float")])
check("the two upstream model scores are never invented",
      "visual_cnn_score" not in sparse and "anomaly_iforest_score" not in sparse)
check("provenance reports them as attempted and records why they are absent",
      prov["image_forensic_computed_count"] == 1
      and prov["image_forensic_notes"].get("decoded") is False
      and "not found" in (prov["image_forensic_notes"].get("reason") or ""))
check("provenance still lists the two model scores as unimplemented",
      prov["unimplemented"] == ["visual_cnn_score", "anomaly_iforest_score"])
check("no unknown key in the sparse dict",
      not [n for n in sparse if n not in S.FEATURE_NAMES])
check("nothing was rejected as out-of-domain", not prov["invalid"], prov["invalid"])

expected = {
    "ocr_status": "completed",
    "ocr_overall_confidence": 0.79,
    "ocr_raw_text_length": 412,
    "ocr_fields_present_count": 9,
    "ocr_fields_missing_count": 0,
    "ocr_min_field_confidence": 0.55,
    "ocr_conf_student_name": 0.92,
    "ocr_conf_grade": 0.55,
    "ocr_has_student_id": True,
    "ocr_has_completion_date": True,
    "name_word_overlap_ratio": 1.0,
    "name_mismatch": False,
    "issue_date_parseable": True,
    "issue_date_delta_days": 0.0,
    "date_order_violation": False,
    "student_uid_printed_matches": "match",
    "certificate_number_wellformed": True,
    "grade_parseable": True,
    "file_type_ocr_supported": True,
    "file_extension": "png",
    "file_size_bytes": 123456,
    "certificate_name_overlap_ratio": 1.0,
}
for name, want in sorted(expected.items()):
    check("%s == %r" % (name, want), sparse.get(name) == want, sparse.get(name))

check("mean field confidence is the mean of the seven found",
      abs(sparse["ocr_mean_field_confidence"] - (0.92 + 0.81 + 0.77 + 0.64 + 0.70
                                                 + 0.55 + 0.88) / 7.0) < 1e-9,
      sparse["ocr_mean_field_confidence"])

# Every value must satisfy the schema's own declared domain.
out_of_domain = []
for name, value in sparse.items():
    spec = S.BY_NAME[name]
    if spec.dtype == "categorical" and value not in spec.categories:
        out_of_domain.append(name)
    elif spec.dtype in ("float", "int"):
        if spec.minimum is not None and value < spec.minimum:
            out_of_domain.append(name)
        if spec.maximum is not None and value > spec.maximum:
            out_of_domain.append(name)
    elif spec.dtype == "bool" and not isinstance(value, bool):
        out_of_domain.append(name)
check("every emitted value is inside its declared domain", not out_of_domain,
      out_of_domain)

# --- determinism -----------------------------------------------------------

section("extraction is deterministic")

check("same request -> identical dict",
      all(F.extract(full_request()) == sparse for _ in range(5)))
check("a deep copy extracts identically", F.extract(copy.deepcopy(full_request())) == sparse)

reordered = full_request()
reordered["ocr"]["data"]["confidence"] = dict(
    reversed(list(reordered["ocr"]["data"]["confidence"].items())))
check("key order in the OCR payload does not change the result",
      F.extract(reordered) == sparse)

# The synthetic generator as a fixture: real field values, no rendering.
drift = []
for tpl in T.TEMPLATES[:12]:
    rec = T.synthetic_record(tpl, random.Random(17))
    req = full_request()
    req["certificate"]["certificate_name"] = rec["certificate_name"]
    req["context"]["owner_full_name"] = rec["student_name"]
    req["context"]["owner_student_uid"] = rec["student_uid"]
    req["ocr"]["data"].update({
        "studentName": rec["student_name"], "studentId": rec["student_uid"],
        "certificateName": rec["certificate_name"], "institution": rec["institution"],
        "course": rec["course"], "issueDate": rec["issue_date"],
        "certificateNumber": rec["certificate_number"], "grade": rec["grade"],
    })
    once, twice = F.extract(req), F.extract(copy.deepcopy(req))
    if once != twice:
        drift.append(tpl.slug)
    if once.get("student_uid_printed_matches") != "match":
        drift.append("%s: uid" % tpl.slug)
    if not once.get("grade_parseable"):
        drift.append("%s: grade %r" % (tpl.slug, rec["grade"]))
    if not once.get("issue_date_parseable"):
        drift.append("%s: date %r" % (tpl.slug, rec["issue_date"]))
check("generator records extract deterministically and parse", not drift, drift[:4])

# --- missing OCR data ------------------------------------------------------

section("missing OCR data is reported, not invented")

no_ocr = full_request()
no_ocr["ocr"] = {}
bare, bare_prov = F.extract_detailed(no_ocr)

check("ocr_status is 'missing'", bare.get("ocr_status") == "missing", bare.get("ocr_status"))
check("no confidence is invented",
      not [n for n in F.extractor.CONFIDENCE_FEATURES if n in bare])
check("overall confidence absent", "ocr_overall_confidence" not in bare)
check("raw text length absent", "ocr_raw_text_length" not in bare)
check("field counts absent with no payload at all",
      "ocr_fields_present_count" not in bare and "ocr_fields_missing_count" not in bare)
check("mean/min confidence absent",
      "ocr_mean_field_confidence" not in bare and "ocr_min_field_confidence" not in bare)

# Non-nullable features still answer, because "nothing observed" IS the answer.
non_nullable = [s.name for s in S.FEATURES
                if not s.nullable and s.availability == S.AVAILABLE_NOW
                and s.name != "student_uid_printed_matches"]
absent_non_nullable = [n for n in non_nullable if n not in bare]
check("every non-nullable available feature is still emitted",
      not absent_non_nullable, absent_non_nullable)
check("ocr_has_student_id is False, not missing", bare.get("ocr_has_student_id") is False)
check("name_mismatch is False when there is no name to compare",
      bare.get("name_mismatch") is False)
check("issue_date_parseable is False with no date", bare.get("issue_date_parseable") is False)
check("provenance lists the gaps", bare_prov["missing_available_now_count"] > 0
      and bare_prov["coverage"] < 1.0, bare_prov["coverage"])

failed_ocr = full_request()
failed_ocr["ocr"] = {"status": "failed", "data": None}
check("a failed OCR run keeps its status",
      F.extract(failed_ocr).get("ocr_status") == "failed")
unsupported = full_request()
unsupported["ocr"] = {"status": "unsupported_format", "data": None}
unsupported["certificate"]["file_type"] = "pdf"
pdf_sparse = F.extract(unsupported)
check("a PDF is recorded as unsupported for OCR",
      pdf_sparse.get("ocr_status") == "unsupported_format"
      and pdf_sparse.get("file_extension") == "pdf"
      and pdf_sparse.get("file_type_ocr_supported") is False)

# --- genuine zero vs missing ----------------------------------------------

section("a genuine zero is not a missing value")

zeros = full_request()
zeros["ocr"]["data"]["overallConfidence"] = 0.0
zeros["ocr"]["data"]["rawTextLength"] = 0
zeros["ocr"]["data"]["confidence"] = {"studentName": 0.0}
zsparse = F.extract(zeros)

check("confidence 0.0 is present and zero",
      "ocr_overall_confidence" in zsparse and zsparse["ocr_overall_confidence"] == 0.0)
check("raw text length 0 is present and zero",
      "ocr_raw_text_length" in zsparse and zsparse["ocr_raw_text_length"] == 0)
check("a per-field confidence of 0.0 is present",
      zsparse.get("ocr_conf_student_name") == 0.0)
check("mean of one zero is zero, and present",
      zsparse.get("ocr_mean_field_confidence") == 0.0)
check("confidences not in the map stay absent",
      "ocr_conf_grade" not in zsparse and "ocr_conf_course" not in zsparse)

empty_conf = full_request()
empty_conf["ocr"]["data"]["confidence"] = {}
esparse = F.extract(empty_conf)
check("the mean of NO fields is absent, not 0.0",
      "ocr_mean_field_confidence" not in esparse)
check("the minimum of NO fields is absent, not 0.0",
      "ocr_min_field_confidence" not in esparse)

all_null = full_request()
for key in F.extractor.OCR_FIELD_KEYS:
    all_null["ocr"]["data"][key] = None
nsparse = F.extract(all_null)
check("zero fields found is a genuine 0, because the payload existed",
      nsparse.get("ocr_fields_present_count") == 0
      and nsparse.get("ocr_fields_missing_count") == 9)

# The mask is what carries this distinction into an imputed vector.
i_zero = S.FEATURE_INDEX["ocr_overall_confidence"]
mask_zero = S.missing_mask(zsparse)
mask_gone = S.missing_mask(bare)
check("mask marks a genuine 0.0 as present", mask_zero[i_zero] == 0)
check("mask marks an unknown confidence as missing", mask_gone[i_zero] == 1)
check("both densify to 0.0, and only the mask tells them apart",
      S.to_vector(zsparse, allow_missing=False)[i_zero]
      == S.to_vector(bare, allow_missing=False)[i_zero] == 0.0)

# --- out-of-domain numbers -------------------------------------------------

section("out-of-domain values are dropped, never clamped")

bad = full_request()
bad["ocr"]["data"]["overallConfidence"] = 91          # 0-100 instead of 0-1
bad["ocr"]["data"]["rawTextLength"] = -5
bsparse, bprov = F.extract_detailed(bad)
check("a confidence of 91 is not clamped to 1.0", "ocr_overall_confidence" not in bsparse)
check("a negative length is refused", "ocr_raw_text_length" not in bsparse)
check("provenance names what was rejected",
      set(bprov["invalid"]) == {"ocr_overall_confidence", "ocr_raw_text_length"},
      bprov["invalid"])

nonsense = full_request()
nonsense["ocr"]["data"]["overallConfidence"] = "high"
check("a non-numeric confidence is refused",
      "ocr_overall_confidence" not in F.extract(nonsense))
check("a boolean is not accepted as a number",
      "ocr_overall_confidence" not in F.extract(
          dict(full_request(), ocr={"status": "completed",
                                    "data": {"overallConfidence": True}})))

# --- invalid categorical values -------------------------------------------

section("categorical values are validated against the schema")

weird = full_request()
weird["ocr"]["status"] = "weird_new_state"
check("an unrecognised ocr_status is refused, not mapped to the nearest",
      raises(F.ExtractionError, F.extract, weird))
check("ExtractionError is a SchemaError",
      issubclass(F.ExtractionError, S.SchemaError))
check("to_vector refuses a categorical outside its categories",
      raises(S.SchemaError, S.to_vector, {"ocr_status": "nope"}))
check("to_vector refuses an unknown feature name",
      raises(S.SchemaError, S.to_vector, {}, ["not_a_feature"]))

odd_ext = full_request()
odd_ext["certificate"]["file_type"] = "tiff"
check("an unenumerated extension becomes the declared 'other' category",
      F.extract(odd_ext).get("file_extension") == "other")
check("every categorical the extractor emits is a declared category",
      all(sparse[n] in S.BY_NAME[n].categories
          for n in sparse if S.BY_NAME[n].dtype == "categorical"))

# --- the student-UID comparison -------------------------------------------

section("the printed UID is compared, never trusted")

uid_mismatch = full_request()
uid_mismatch["ocr"]["data"]["studentId"] = "USR-AAAAAAAA"
check("a differing printed UID is a mismatch",
      F.extract(uid_mismatch).get("student_uid_printed_matches") == "mismatch")

uid_absent = full_request()
uid_absent["ocr"]["data"]["studentId"] = None
check("no printed UID is 'absent'",
      F.extract(uid_absent).get("student_uid_printed_matches") == "absent")

uid_malformed = full_request()
uid_malformed["ocr"]["data"]["studentId"] = "USR-SHORT"
check("a malformed printed UID is 'absent', not a mismatch",
      F.extract(uid_malformed).get("student_uid_printed_matches") == "absent")

no_trusted = full_request()
del no_trusted["context"]["owner_student_uid"]
nt = F.extract(no_trusted)
check("a printed UID with nothing to compare against is OMITTED",
      "student_uid_printed_matches" not in nt)
check("the omission is carried by the mask",
      S.missing_mask(nt)[S.FEATURE_INDEX["student_uid_printed_matches"]] == 1)

# --- forbidden inputs ------------------------------------------------------

section("forbidden inputs cannot reach the vector")

check("no feature is named after an excluded input",
      not S.EXCLUDED_INPUTS.intersection(S.FEATURE_NAMES),
      sorted(S.EXCLUDED_INPUTS.intersection(S.FEATURE_NAMES)))

for field, value in (("sha256_hash", "b" * 64), ("revoked_at", "2024-01-01"),
                     ("qr_token", "secret-bearer-token"), ("status", "revoked"),
                     ("blockchain_status", "anchored"), ("provider_id", "p-1"),
                     ("student_uid", "USR-G38KFEB3")):
    poisoned = full_request()
    poisoned["context"][field] = value
    check("context carrying %s is refused" % field,
          raises(S.SchemaError, F.extract, poisoned))

poisoned_cert = full_request()
poisoned_cert["certificate"]["revoked_at"] = "2024-01-01"
poisoned_cert["certificate"]["qr_token"] = "secret"
check("authoritative fields on the certificate row never reach a feature",
      not (set(F.extract(poisoned_cert)) - set(S.FEATURE_NAMES))
      and F.extract(poisoned_cert) == sparse)

check("certificate.id is allowed in the envelope but is not a feature",
      "id" not in F.extract(full_request()))

# file.sha256 is carried for correlation. It must not influence a value.
changed_hash = full_request()
changed_hash["file"]["sha256"] = "c" * 64
check("changing file.sha256 changes no feature", F.extract(changed_hash) == sparse)

values_as_text = " ".join(str(v) for v in sparse.values())
check("no secret or identifier appears among the values",
      "a" * 64 not in values_as_text and "USR-G38KFEB3" not in values_as_text)

# --- provenance ------------------------------------------------------------

section("provenance describes availability, and nothing else")

prov_text = repr(prov)
check("provenance carries no forbidden key",
      not S.EXCLUDED_INPUTS.intersection(prov))
check("provenance leaks no identifier or secret",
      "USR-G38KFEB3" not in prov_text and "a" * 64 not in prov_text
      and "Halcyon" not in prov_text)
check("provenance names the schema it belongs to",
      prov["feature_schema_fingerprint"] == FINGERPRINT
      and prov["feature_schema_version"] == "1.0.0")
check("provenance lists all 20 future_derived as not attempted",
      prov["future_derived_count"] == 20 and set(prov["future_derived"]) == set(FUTURE))
check("computed count agrees with the sparse dict",
      prov["computed_count"] == len(sparse) == len(prov["computed"]))
check("provenance is deterministic", F.provenance(sparse) == F.provenance(sparse))

# --- vector length, order and densification -------------------------------

section("densification: length, order, imputation, mask")

vec_missing = S.to_vector(sparse, allow_missing=True)
vec_dense = S.to_vector(sparse, allow_missing=False)
check("vector length is the feature count", len(vec_missing) == S.FEATURE_COUNT == 48)
check("dense vector is the same length", len(vec_dense) == S.FEATURE_COUNT)
check("mask length matches", len(S.missing_mask(sparse)) == S.FEATURE_COUNT)

check("position follows schema order, not dict order",
      vec_missing[S.FEATURE_INDEX["ocr_raw_text_length"]] == 412
      and vec_missing[S.FEATURE_INDEX["file_size_bytes"]] == 123456)
check("future_derived features are None in the unimputed vector",
      all(vec_missing[S.FEATURE_INDEX[n]] is None
          for n in FUTURE if n != "color_mode"))
check("color_mode is present as its 'unknown' category index, not None",
      vec_missing[S.FEATURE_INDEX["color_mode"]]
      == S.BY_NAME["color_mode"].categories.index("unknown"))
check("future_derived features take their imputation when densified",
      all(vec_dense[S.FEATURE_INDEX[n]] is not None for n in FUTURE))

i_status = S.FEATURE_INDEX["ocr_status"]
check("a categorical encodes to its index in categories",
      vec_missing[i_status] == S.BY_NAME["ocr_status"].categories.index("completed"))
i_colour = S.FEATURE_INDEX["color_mode"]
check("an absent categorical densifies to its imputation index",
      vec_dense[i_colour] == S.BY_NAME["color_mode"].categories.index("unknown"))
check("a bool densifies to a bool",
      vec_dense[S.FEATURE_INDEX["exif_present"]] is False)

mask = S.missing_mask(sparse)
check("mask is 1 exactly where the sparse dict has no value",
      all(bit == (0 if name in sparse else 1)
          for name, bit in zip(S.FEATURE_NAMES, mask)))
check("mask is 0 for every computed feature",
      all(mask[S.FEATURE_INDEX[n]] == 0 for n in sparse))
check("mask sums to the number of absent features",
      sum(mask) == S.FEATURE_COUNT - len(sparse))

# --- per-model views -------------------------------------------------------

section("each model gets the contract it needs")

anom = F.anomaly_input(sparse)
fus = F.fusion_input(sparse)

check("anomaly input is dense: no None anywhere",
      len(anom["values"]) == 46 and not [v for v in anom["values"] if v is None])
check("anomaly input carries its own mask",
      len(anom["missing_mask"]) == 46)
check("anomaly view excludes the derived group",
      not [n for n in anom["feature_names"]
           if S.BY_NAME[n].group == S.GROUP_DERIVED])
check("anomaly feature order matches the schema view",
      anom["feature_names"] == list(S.ANOMALY_FEATURES))
check("fusion input is all 48 and keeps absences as None",
      len(fus["values"]) == 48
      and fus["values"][S.FEATURE_INDEX["visual_cnn_score"]] is None)
check("fusion feature order matches the schema view",
      fus["feature_names"] == list(S.FUSION_FEATURES))
check("fusion includes the two derived scores the anomaly view excludes",
      set(S.FUSION_FEATURES) - set(S.ANOMALY_FEATURES)
      == {"visual_cnn_score", "anomaly_iforest_score"})
check("densification wrappers agree with schema.to_vector",
      anom["values"] == S.to_vector(sparse, S.ANOMALY_FEATURES, allow_missing=False)
      and fus["values"] == S.to_vector(sparse, S.FUSION_FEATURES, allow_missing=True))

# --- consistency semantics -------------------------------------------------

section("consistency features mirror the rules the app already applies")

mismatch = full_request()
mismatch["context"]["owner_full_name"] = "Torin Ibbetson"
msparse = F.extract(mismatch)
check("no shared word is a mismatch", msparse.get("name_mismatch") is True
      and msparse.get("name_word_overlap_ratio") == 0.0)

partial = full_request()
partial["context"]["owner_full_name"] = "Halcyon Ibbetson"
psparse = F.extract(partial)
check("a partial name overlap is neither 0 nor 1",
      0.0 < psparse["name_word_overlap_ratio"] < 1.0,
      psparse["name_word_overlap_ratio"])
check("a partial overlap is not a mismatch", psparse.get("name_mismatch") is False)

no_name = full_request()
no_name["ocr"]["data"]["studentName"] = None
nnsparse = F.extract(no_name)
check("with no printed name the ratio is absent, not zero",
      "name_word_overlap_ratio" not in nnsparse)
check("with no printed name there is no mismatch to report",
      nnsparse.get("name_mismatch") is False)

order = full_request()
order["ocr"]["data"]["issueDate"] = "04/01/2022"
order["ocr"]["data"]["completionDate"] = "08/01/2022"
check("a completion date after the issue date is a violation",
      F.extract(order).get("date_order_violation") is True)

delta = full_request()
delta["ocr"]["data"]["issueDate"] = "18/01/2022"
check("the date delta is signed, printed minus recorded",
      F.extract(delta).get("issue_date_delta_days") == 10.0,
      F.extract(delta).get("issue_date_delta_days"))

no_issued_at = full_request()
del no_issued_at["certificate"]["issued_at"]
check("no recorded date means no delta, not a delta of zero",
      "issue_date_delta_days" not in F.extract(no_issued_at))

unparseable = full_request()
unparseable["ocr"]["data"]["issueDate"] = "not a date"
usparse = F.extract(unparseable)
check("an unparseable date is reported as such",
      usparse.get("issue_date_parseable") is False
      and "issue_date_delta_days" not in usparse)

check("a day-first date beyond 12 parses (JS new Date would not)",
      F.extractor._parse_printed_date("28/12/2025").isoformat() == "2025-12-28")
check("an unambiguous month-first date still parses",
      F.extractor._parse_printed_date("12/28/2025").isoformat() == "2025-12-28")
check("an ISO date parses as written",
      F.extractor._parse_printed_date("2025-12-28").isoformat() == "2025-12-28")
check("a named month parses",
      F.extractor._parse_printed_date("March 4, 2021").isoformat() == "2021-03-04")
check("an impossible date does not parse",
      F.extractor._parse_printed_date("31/02/2021") is None)
check("OCR noise does not become a date",
      F.extractor._parse_printed_date("Certificate No 12") is None)

bad_number = full_request()
bad_number["ocr"]["data"]["certificateNumber"] = "---"
check("a reference number with no alphanumerics is not well formed",
      F.extract(bad_number).get("certificate_number_wellformed") is False)

for grade, ok in (("A+", True), ("Distinction", True), ("78.4%", True),
                  ("8.7/10", True), ("Pass", True), ("qwerty", False), ("", False)):
    g = full_request()
    g["ocr"]["data"]["grade"] = grade
    check("grade %r parseable=%s" % (grade, ok),
          F.extract(g).get("grade_parseable") is ok)

# --- file size -------------------------------------------------------------

section("file size comes from disk when the file is there")

here = os.path.abspath(__file__)
on_disk = full_request()
on_disk["file"] = {"path": here, "size_bytes": 1}
check("os.stat wins over the request's own figure",
      F.extract(on_disk).get("file_size_bytes") == os.stat(here).st_size)

no_file = full_request()
no_file["file"] = {"path": "/definitely/not/here.png"}
check("an unreachable file with no declared size omits the feature",
      "file_size_bytes" not in F.extract(no_file))

print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
