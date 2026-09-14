#!/usr/bin/env python
"""Generator -> extractor integration tests.

    ml/.venv/Scripts/python.exe ml/tests/test_pipeline.py

Exit 0 only when every assertion passes. Same convention as test_generator.py
and test_features.py.

test_generator.py proves the generator produces what it claims. test_features.py
proves the extractor honours the sparse contract on hand-built dictionaries.
Neither proves the two COMPOSE - that a row the generator emitted, put through
the request the smoke test builds, yields the features the schema describes.
That seam is what this file covers, plus the smoke test's own checkers, because
a checker that cannot fail is worse than no checker at all.

HERMETIC BY DESIGN
------------------
No Node, no tesseract, no network. Real OCR needs a 5MB language model and a
second per page, which is right for a thousand-sample run and wrong for a test
suite. `_simulated_ocr` therefore stands in for server/ocr.cjs, shaped exactly
like its output. That is honest for what is being tested here - the WIRING
between generator and extractor - and it is deliberately not a claim about OCR
accuracy. The accuracy question is answered by ml/smoke_test.py running the
real `runOcr` over the real corpus; the last section here reads that run's
output when it is present.
"""

from __future__ import annotations

import os
import random
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import smoke_test as SM                                        # noqa: E402
from securecertify_ml import features as F                     # noqa: E402
from securecertify_ml.dataset import generate as G             # noqa: E402
from securecertify_ml.dataset import manifest as M             # noqa: E402
from securecertify_ml.dataset import templates as T            # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402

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


# The fingerprint this build was written against, pinned as a literal for the
# same reason test_features.py pins it: a smoke test that ran against a
# different schema than the one shipped proves nothing about the one shipped.
FINGERPRINT = "f05735f4fe195441ae029a6d5478638bea9afaabd2068d4fc95caa9f89b4d4f0"


def _simulated_ocr(record, confidence=0.9):
    """A server/ocr.cjs-shaped payload built from known field values.

    Stands in for real OCR so these tests stay hermetic. The SHAPE is what
    matters and it mirrors ocr.cjs exactly: nine nullable fields, a per-field
    confidence map covering only the fields that were found, `overallConfidence`
    and `rawTextLength`.
    """
    fields = {
        "studentName": record["student_name"],
        "studentId": record["student_uid"],
        "certificateName": record["certificate_name"],
        "institution": record["institution"],
        "course": record["course"],
        "issueDate": record["issue_date"],
        "completionDate": record.get("completion_date"),
        "certificateNumber": record["certificate_number"],
        "grade": record["grade"],
    }
    data = dict(fields)
    data["confidence"] = {k: confidence for k, v in fields.items() if v}
    data["overallConfidence"] = confidence
    data["rawTextLength"] = sum(len(str(v)) for v in fields.values() if v)
    return {"status": "completed", "data": data, "error": None}


# --- a real generated corpus, in a temp directory --------------------------

section("generate a small corpus and reconstruct its ground truth")

TMP = tempfile.mkdtemp(prefix="securecertify_pipeline_")
try:
    templates = T.TEMPLATES[:3]
    rows, files = G.generate(TMP, templates=templates, per_template=1,
                             tampered_per_genuine=1, include_benign=True,
                             master_seed=20260906,
                             unseen_templates=T.UNSEEN_TEMPLATES, write=True)

    check("3 templates x (genuine + tampered + benign) = 9 rows", len(rows) == 9,
          "got %d" % len(rows))
    check("every row was written to disk", len(files) == len(rows))
    check("the generated manifest validates", M.validate_manifest(rows) == [])

    records = SM.ground_truth(rows)
    check("every row got a reconstructed record", len(records) == len(rows))

    # The reconstruction must reproduce what the RENDERER actually drew, not
    # merely something well-formed. Derived independently here from the seed.
    parents = [r for r in rows if r["parent_sample_id"] is None]
    ok = True
    for row in parents:
        expected = T.synthetic_record(T.BY_ID[row["template_id"]],
                                      random.Random(row["generator_seed"]))
        if records[row["sample_id"]] != expected:
            ok = False
    check("a parent's reconstructed record matches the rendered one", ok)

    # A child's record must be its PARENT's. Its own generator_seed is the
    # tamper seed; using it would reconstruct a document nobody ever drew.
    by_id = {r["sample_id"]: r for r in rows}
    ok = True
    for row in rows:
        if row["parent_sample_id"]:
            if records[row["sample_id"]] != records[row["parent_sample_id"]]:
                ok = False
    check("a child inherits its parent's record, not its own seed's", ok)

    ok = all(records[r["sample_id"]] != T.synthetic_record(
        T.BY_ID[r["template_id"]], random.Random(r["generator_seed"]))
        for r in rows if r["parent_sample_id"])
    check("and that inherited record really differs from the child's own seed", ok)

    # --- the seam itself ---------------------------------------------------

    section("a generated row becomes a valid feature vector")

    sparse_by_id = {}
    for row in rows:
        record = records[row["sample_id"]]
        request = SM.build_request(row, record, _simulated_ocr(record), TMP)
        sparse, prov = F.extract_detailed(request)
        sparse_by_id[row["sample_id"]] = sparse

        problems = SM.validate_vectors(sparse, F.anomaly_input(sparse),
                                       F.fusion_input(sparse))
        if problems:
            check("vectors valid for %s" % row["sample_id"], False, str(problems[:2]))
            break
    else:
        check("every generated sample produces valid anomaly and fusion vectors", True)

    # The AVAILABLE_NOW set must be complete. The dict is LARGER than 28 since
    # Phase 2E - the 18 image-forensic features are attempted on every request
    # and 16 of them land on a PNG - so its length is not the thing to pin.
    available_now = set(S.names_for(availability=S.AVAILABLE_NOW))
    check("all 28 available_now features were computed",
          all(available_now <= set(s) for s in sparse_by_id.values()),
          "missing %s" % sorted(set().union(
              *[available_now - set(s) for s in sparse_by_id.values()]))[:4]
          if sparse_by_id else "no samples")
    check("the image-forensic features landed alongside them",
          all(len(s) > len(available_now) for s in sparse_by_id.values()),
          "sizes %s" % sorted({len(s) for s in sparse_by_id.values()}))
    check("nothing outside the schema appeared",
          all(set(s) <= set(S.FEATURE_NAMES) for s in sparse_by_id.values()))

    check("the request carries certificate.id but it never becomes a feature",
          all("id" not in s for s in sparse_by_id.values()))

    sample = rows[0]
    request = SM.build_request(sample, records[sample["sample_id"]],
                               _simulated_ocr(records[sample["sample_id"]]), TMP)
    check("extraction over a generated sample is deterministic",
          F.extract(request) == F.extract(request))

    check("file_size_bytes is read from the generated file on disk",
          sparse_by_id[sample["sample_id"]]["file_size_bytes"]
          == os.stat(files[sample["sample_id"]]).st_size)

    check("the smoke test's ISO conversion matches the renderer's DD/MM/YYYY",
          SM._iso("28/12/2025") == "2025-12-28")

    # --- the comparison a forgery is supposed to fail ----------------------

    section("a tampered value is compared against the parent's true record")

    record = records[sample["sample_id"]]
    forged = _simulated_ocr(record)
    forged["data"]["studentName"] = "Quillon Trethaway"      # shares no word
    tampered = F.extract(SM.build_request(sample, record, forged, TMP))
    check("a printed name sharing no word with the record is a mismatch",
          tampered["name_mismatch"] is True)
    check("and its overlap ratio is 0.0, not absent",
          tampered["name_word_overlap_ratio"] == 0.0)

    forged_uid = _simulated_ocr(record)
    forged_uid["data"]["studentId"] = "USR-ZZZZZZZZ"
    check("a printed UID that is not the trusted one is a mismatch",
          F.extract(SM.build_request(sample, record, forged_uid, TMP))
          ["student_uid_printed_matches"] == "mismatch")

    unchanged = F.extract(SM.build_request(sample, record,
                                           _simulated_ocr(record), TMP))
    check("an untampered record matches on both name and UID",
          unchanged["name_mismatch"] is False
          and unchanged["student_uid_printed_matches"] == "match")

    # The completion date exists so this feature has something to detect. On a
    # genuine record completion precedes issue, so the order is never violated.
    check("a genuine record carries a completion date that precedes issue",
          record["completion_date"] and unchanged["ocr_has_completion_date"] is True
          and unchanged["date_order_violation"] is False)

    reordered = _simulated_ocr(record)
    reordered["data"]["completionDate"] = "31/12/2099"
    check("a completion date after the issue date is a violation",
          F.extract(SM.build_request(sample, record, reordered, TMP))
          ["date_order_violation"] is True)

    # --- splits survive the round trip -------------------------------------

    section("split rules are unchanged by anything above")

    ok = all(by_id[r["parent_sample_id"]]["split"] == r["split"]
             for r in rows if r["parent_sample_id"])
    check("every child is in its parent's split", ok)
    check("the smoke test's leakage checker passes on a clean corpus",
          SM.leakage_checks(rows) == [])
    check("split_for is still a pure function of the template",
          all(M.split_for(r["template_id"],
                          unseen_templates=T.UNSEEN_TEMPLATES) == r["split"]
              for r in rows))

finally:
    shutil.rmtree(TMP, ignore_errors=True)


# --- the checkers must be able to fail -------------------------------------
#
# Every assertion above is worth exactly as much as these are. A validator that
# returns [] unconditionally would pass the entire suite above.

section("the smoke test's own checkers detect the faults they exist for")

def _minimal_sparse(**overrides):
    """The smallest sparse dict that satisfies the contract, plus overrides.

    Built from the schema rather than typed out, so adding a non-nullable
    feature later makes the FIXTURE follow the schema instead of making these
    tests fail for a reason that has nothing to do with what they check.
    """
    out = {}
    for spec in S.FEATURES:
        if spec.nullable or spec.availability != S.AVAILABLE_NOW:
            continue
        out[spec.name] = spec.imputation
    out.update({"ocr_raw_text_length": 0, "ocr_mean_field_confidence": 0.9,
                "ocr_min_field_confidence": 0.8})
    out.update(overrides)
    return out


good = _minimal_sparse()
ocr_with_confidence = {"status": "completed",
                       "data": {"confidence": {"studentName": 0.9},
                                "rawTextLength": 0}}

check("a clean sparse dict raises no zero-vs-missing problem",
      SM.zero_vs_missing(good, ocr_with_confidence) == [])

zero_filled = dict(good)
del zero_filled["ocr_mean_field_confidence"]
check("a mean confidence dropped while values were measured is caught",
      any("mean" in p for p in SM.zero_vs_missing(zero_filled, ocr_with_confidence)))

invented = dict(good)
check("a mean confidence invented where nothing was measured is caught",
      any("present" in p for p in SM.zero_vs_missing(
          invented, {"status": "completed", "data": {"confidence": {}}})))

check("a genuine zero dropped from the vector is caught",
      any("0 characters" in p for p in SM.zero_vs_missing(
          {"ocr_status": "completed"},
          {"status": "completed", "data": {"rawTextLength": 0, "confidence": {}}})))

check("a feature present with value None is caught",
      any("None" in p for p in SM.zero_vs_missing(
          {"ocr_status": None}, {"status": "completed", "data": {}})))

check("an omitted non-nullable feature is caught",
      any("non-nullable" in p for p in SM.zero_vs_missing(
          {}, {"status": "completed", "data": {"confidence": {}}})))

check("the documented UID exception is NOT reported as a contract break",
      not any(SM.NULLABLE_FALSE_EXCEPTION in p for p in SM.zero_vs_missing(
          {}, {"status": "completed", "data": {"confidence": {}}})))

# --- vector validation -----------------------------------------------------

clean = {"ocr_status": "completed", "ocr_overall_confidence": 0.9}
anomaly = F.anomaly_input(clean)
fusion = F.fusion_input(clean)
check("a correctly densified pair of vectors is accepted",
      SM.validate_vectors(clean, anomaly, fusion) == [])

short = {"feature_names": list(S.ANOMALY_FEATURES),
         "values": anomaly["values"][:-1],
         "missing_mask": anomaly["missing_mask"]}
check("a short anomaly vector is caught",
      any("length" in p for p in SM.validate_vectors(clean, short, fusion)))

nan_filled = {"feature_names": list(S.ANOMALY_FEATURES),
              "values": [None] + anomaly["values"][1:],
              "missing_mask": anomaly["missing_mask"]}
check("a None in the dense anomaly vector is caught",
      any("None" in p for p in SM.validate_vectors(clean, nan_filled, fusion)))

lying_mask = {"feature_names": list(S.ANOMALY_FEATURES),
              "values": anomaly["values"],
              "missing_mask": [0] * len(S.ANOMALY_FEATURES)}
check("a mask claiming everything was measured is caught",
      any("mask" in p for p in SM.validate_vectors(clean, lying_mask, fusion)))

dropped = {"feature_names": list(S.FUSION_FEATURES),
           "values": [None] * len(S.FUSION_FEATURES)}
check("a fusion vector that lost a computed value is caught",
      any("is None but the feature was computed" in p
          for p in SM.validate_vectors(clean, anomaly, dropped)))

invented_value = {"feature_names": list(S.FUSION_FEATURES),
                  "values": [0.5] * len(S.FUSION_FEATURES)}
check("a fusion vector carrying values the sparse dict lacks is caught",
      any("lacks" in p for p in SM.validate_vectors(clean, anomaly, invented_value)))

out_of_range = dict(anomaly)
idx = list(S.ANOMALY_FEATURES).index("ocr_overall_confidence")
values = list(anomaly["values"])
values[idx] = 7.5
check("a value outside the schema's declared bounds is caught",
      any("above maximum" in p for p in SM.validate_vectors(
          clean, {"feature_names": list(S.ANOMALY_FEATURES), "values": values,
                  "missing_mask": anomaly["missing_mask"]}, fusion)))

bool_idx = list(S.ANOMALY_FEATURES).index("name_mismatch")
check("a bool feature encoded as a bool is accepted, not flagged as non-numeric",
      isinstance(anomaly["values"][bool_idx], bool)
      and SM.validate_vectors(clean, anomaly, fusion) == [])

# --- dataset-level checkers ------------------------------------------------

section("duplicate, leakage and shortcut scans")

dup_rows = [
    {"sample_id": "a", "sample_sha256": "f" * 64, "source_sha256": "e" * 64,
     "source_id": "s1", "template_id": "t1", "split": "train",
     "parent_sample_id": None},
    {"sample_id": "b", "sample_sha256": "f" * 64, "source_sha256": "e" * 64,
     "source_id": "s1", "template_id": "t1", "split": "train",
     "parent_sample_id": None},
]
dups = SM.duplicate_hashes(dup_rows)
check("two samples with identical bytes are reported as a duplicate group",
      dups["duplicate_groups"] == 1 and dups["duplicated_samples"] == 2)

leaky = [dict(dup_rows[0]), dict(dup_rows[1])]
leaky[1]["split"] = "test"
problems = SM.leakage_checks(leaky)
check("a template spanning train and test is caught",
      any("template_id" in p for p in problems))
check("the same content hash in two splits is caught",
      any("sample_sha256" in p for p in problems))

orphan = [dict(dup_rows[0]),
          dict(dup_rows[1], sample_sha256="a" * 64, parent_sample_id="a",
               split="test")]
check("a child that drifted out of its parent's split is caught",
      any("parent" in p for p in SM.leakage_checks(orphan)))

held = T.UNSEEN_TEMPLATES[0]
misplaced = [dict(dup_rows[0], template_id=held, split="train")]
check("a holdout family sitting in train is caught",
      any("holdout" in p for p in SM.leakage_checks(misplaced)))

# A feature that separates a group perfectly must be found; one that overlaps
# must not be. Both directions, because a scanner that reports everything is
# as useless as one that reports nothing.
n = SM.MIN_OBSERVATIONS
scan_rows = ([{"sample_id": "hi%d" % i, "label": 0,
               "manipulation_type": "benign_recompression"} for i in range(n)]
             + [{"sample_id": "lo%d" % i, "label": 1,
                 "manipulation_type": "text_replacement"} for i in range(n)])
separated = {r["sample_id"]: {"file_size_bytes": 900000 if r["label"] == 0 else 1000}
             for r in scan_rows}
findings = SM.shortcut_scan(separated, scan_rows)
check("a perfectly separating feature is reported as a shortcut",
      any(f["feature"] == "file_size_bytes" for f in findings))

overlapping = {r["sample_id"]: {"file_size_bytes": 1000 + (i % 7) * 10}
               for i, r in enumerate(scan_rows)}
check("an overlapping feature is not reported",
      SM.shortcut_scan(overlapping, scan_rows) == [])

# --- the shortcut fix, guaranteed by construction ---------------------------
#
# The scan above is empirical: it can only report what a particular corpus
# happens to contain. These assert the property that makes the corpus come out
# right in the first place, so a future edit that reintroduces a private
# quality table fails here rather than a thousand samples later.

section("compression is a property of delivery, not of class")

from securecertify_ml.dataset import render as R                # noqa: E402
from securecertify_ml.dataset import tamper as TA               # noqa: E402
from securecertify_ml.dataset import generate as G              # noqa: E402

check("the lossy profiles are a subset of the full capture family",
      set(R.LOSSY_PROFILES).issubset(set(R.CAPTURE_PROFILES)))

benign_names = {n for pool in TA._BENIGN_CAPTURE.values() for n in pool}
check("every benign_recompression profile is one the full family also offers",
      benign_names.issubset({p.name for p in R.CAPTURE_PROFILES}),
      str(sorted(benign_names - {p.name for p in R.CAPTURE_PROFILES})))
check("and every one of them is lossy",
      benign_names.issubset({p.name for p in R.LOSSY_PROFILES}))
check("benign draws from a strict subset, so no threshold can isolate it",
      benign_names < {p.name for p in R.CAPTURE_PROFILES})

# The draw must depend on the page's seed and on nothing about its class.
seeds = [G.genuine_seed("synthcert:probe_v1", i, 20260906) for i in range(200)]
drawn = [R.choose_capture(random.Random(s ^ G._CAPTURE_STREAM)).name for s in seeds]
check("a genuine page can draw any profile in the family",
      set(drawn) == {p.name for p in R.CAPTURE_PROFILES},
      "missing %s" % sorted({p.name for p in R.CAPTURE_PROFILES} - set(drawn)))
check("including every profile benign_recompression can draw",
      benign_names.issubset(set(drawn)))
check("the same seed always draws the same profile",
      drawn == [R.choose_capture(random.Random(s ^ G._CAPTURE_STREAM)).name
                for s in seeds])

# A lossless page must stay lossless, and a lossy one must actually change.
probe = R.render(T.TEMPLATES[0], T.synthetic_record(T.TEMPLATES[0],
                                                    random.Random(3)), 3)[0]
lossless, params = R.apply_capture(probe, R.PROFILES_BY_NAME["archival_png"])
check("archival_png is a no-op on the pixels",
      lossless.tobytes() == probe.tobytes() and params["jpeg_quality"] is None)
lossy, params = R.apply_capture(probe, R.PROFILES_BY_NAME["photo_poor"])
check("a lossy profile changes the page and records how",
      lossy.tobytes() != probe.tobytes()
      and params["capture_profile"] == "photo_poor"
      and params["encoded_bytes"] > 0)

# --- date alterations stay in a range a real dispute could involve ---------

section("date alteration produces dates, not digit soup")

for severity in ("subtle", "moderate", "obvious"):
    rng = random.Random(20260906)
    results = [TA._shift_date("16/03/2022", rng, severity) for _ in range(200)]
    check("%s date alterations all parse as real dates" % severity,
          all(r is not None for r in results))
    years = {int(r.split("/")[2]) for r in results if r}
    check("%s stays inside a plausible year range (%s)" % (severity, sorted(years)[:1]),
          all(2010 <= y <= 2035 for y in years), str(sorted(years)))
    check("%s always changes the date" % severity,
          all(r != "16/03/2022" for r in results))

check("an unparseable date format is refused, not guessed at",
      TA._shift_date("March 3, 2022", random.Random(1), "subtle") is None)
check("separators and width are preserved",
      TA._shift_date("16-03-2022", random.Random(3), "moderate").count("-") == 2
      and len(TA._shift_date("16-03-2022", random.Random(3), "moderate")) == 10)


# --- schema identity -------------------------------------------------------

section("the schema this ran against is the schema that shipped")

check("feature schema fingerprint is unchanged",
      S.schema_fingerprint() == FINGERPRINT, S.schema_fingerprint())
check("still 48 features", S.FEATURE_COUNT == 48)
check("anomaly view is 46 features", len(S.ANOMALY_FEATURES) == 46)
check("fusion view is 48 features", len(S.FUSION_FEATURES) == 48)
check("28 available_now", len(S.names_for(availability=S.AVAILABLE_NOW)) == 28)
check("20 future_derived", len(S.names_for(availability=S.FUTURE_DERIVED)) == 20)

# --- opportunistic: the real run, if it is on disk -------------------------

section("the recorded real-OCR run, when present")

# Whichever corpus is current. The size is deliberately NOT pinned: the corpus
# grew from 1,000 to 6,000 between phases and will grow again, and a test that
# fails on the number of samples teaches nothing about whether the pipeline is
# sound. What is pinned are the properties that must hold at ANY size.
_PROCESSED = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "data", "processed")
report_path = None
for name in ("corpus6000.report.json", "smoke1000.report.json"):
    candidate = os.path.join(_PROCESSED, name)
    if os.path.exists(candidate):
        report_path = candidate
        break

if report_path is None:
    print("  SKIP  no corpus report on disk; run ml/smoke_test.py to produce one")
else:
    import json
    with open(report_path, "r", encoding="utf-8") as fh:
        report = json.load(fh)
    print("  ....  reading %s" % os.path.basename(report_path))
    total = report["corpus"]["total"]
    check("the recorded run used this exact schema",
          report["schema"]["feature_schema_fingerprint"] == FINGERPRINT)
    check("the corpus is non-empty (%d samples)" % total, total > 0)
    check("genuine and forged account for every sample",
          report["corpus"]["genuine"] + report["corpus"]["forged"] == total)
    check("the classes are balanced",
          report["corpus"]["genuine"] == report["corpus"]["forged"],
          "%d vs %d" % (report["corpus"]["genuine"], report["corpus"]["forged"]))
    check("every sample extracted", report["corpus"]["extracted"] == total)
    check("all 50 template families are present",
          report["corpus"]["template_families"] == 50)
    # The holdout is the only honest estimate of behaviour on an unseen layout,
    # and it is worth nothing if a family leaked into a trained split.
    families = report["corpus"]["split_counts"]
    check("the unseen-template holdout is populated",
          families.get("unseen_template", {}).get("template_families") == 10)
    check("train, val and test are all populated",
          all(families.get(k, {}).get("samples", 0) > 0
              for k in ("train", "val", "test")))
    check("no extraction errors", report["checks"]["extraction_error_count"] == 0)
    check("no invalid vectors", report["checks"]["invalid_vector_count"] == 0)
    check("no zero-vs-missing breaks",
          report["checks"]["zero_vs_missing_problem_count"] == 0)
    check("no leakage", report["checks"]["leakage_problem_count"] == 0)
    check("no manifest problems", report["checks"]["manifest_problem_count"] == 0)
    check("no duplicate content hashes",
          report["checks"]["duplicate_content_hashes"]["duplicate_groups"] == 0)
    check("nothing nondeterministic",
          report["checks"]["nondeterministic_samples"] == [])
    check("no forbidden field reached provenance",
          report["checks"]["forbidden_fields_in_provenance"] == [])
    check("real OCR completed on every sample",
          report["corpus"]["ocr_status_counts"].get("completed") == total)
    check("the run reports itself as passed", report["passed"] is True)
    # THE REGRESSION. Phase 1F-D found `file_size_bytes` separating
    # benign_recompression from every other class with no overlap; 1F-E removed
    # the cause. This asserts the whole class of failure is gone, not just that
    # one feature: ANY numeric feature that perfectly splits a label or a
    # manipulation type is a shortcut, and a corpus containing one is not fit
    # to train on. Failing loudly here is the point - the alternative is a
    # model that scores well by reading a byte count.
    check("no feature perfectly separates any label or manipulation",
          report["shortcut_findings"] == [],
          "; ".join("%s vs %s" % (f["feature"], f["group"])
                    for f in report["shortcut_findings"][:4]))
    check("file_size_bytes specifically is no longer a shortcut",
          not any(f["feature"] == "file_size_bytes"
                  for f in report["shortcut_findings"]))
    sizes = report["statistics"]["numeric"]["file_size_bytes"]
    check("and its genuine and forged ranges overlap",
          sizes["genuine"]["reported"] and sizes["forged"]["reported"]
          and sizes["genuine"]["min"] < sizes["forged"]["max"]
          and sizes["forged"]["min"] < sizes["genuine"]["max"])

print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
