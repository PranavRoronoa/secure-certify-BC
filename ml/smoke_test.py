#!/usr/bin/env python
"""Dataset -> feature pipeline smoke test.

    node ml/ocr_batch.cjs --manifest ... --images ... --out ...   # once
    ml/.venv/Scripts/python.exe ml/smoke_test.py         --images data/synthetic/corpus6000         --ocr data/processed/corpus6000.ocr.shard*.jsonl         --out data/processed/corpus6000.report.json

Takes a generated corpus and its real OCR output, runs the production feature
extractor over every sample, densifies each result through both model views,
and writes a machine-readable report.

WHAT THIS IS FOR
----------------
Everything between the generator and the model has so far been written on the
strength of unit tests over hand-built dictionaries. This runs the whole path
over the whole corpus at once, because the failures worth catching before
training are the ones that only appear at volume: a feature that is silently
absent on 94% of samples, a categorical the OCR heuristic emits that the schema
never enumerated, a vector that is the right length and full of the wrong kind
of nothing.

WHAT THIS IS NOT
----------------
No model is trained, loaded or scored, so there is no accuracy, F1 or ROC-AUC
here and there must not be. The per-label statistics below are DESCRIPTIVE:
they say what the feature values look like on each side of the label, which is
a property of the data. A metric would be a claim about a model, and there is
no model.

Nor is a separation visible here evidence that detection will work. These are
synthetic forgeries built by a generator this project also wrote, so the
features that separate them are largely the features it was told to disturb.
The number to distrust most is the one that looks best.

TRUSTED CONTEXT IS RECONSTRUCTED, NOT INVENTED
----------------------------------------------
The extractor compares what is PRINTED on the page against what the platform
holds on record. For a real upload that record is the certificates row; here it
is recovered by re-running `synthetic_record` on the lineage's genuine parent
seed, which reproduces the exact values the renderer drew. So a tampered child
is compared against its parent's true details - the same asymmetry a real
forgery has, and the reason `name_mismatch` can fire at all.

Reads only the generated corpus under data/. Touches no application file, no
database and no production upload.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import json
import math
import os
import random
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from securecertify_ml import dataset as D                      # noqa: E402
from securecertify_ml import features as F                     # noqa: E402
from securecertify_ml.dataset import templates as T            # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))

# Below this many observations on one side of the label, min/max/mean/std are
# not reported. A "mean" over four samples invites a conclusion the sample size
# cannot carry, and this report is read by people looking for exactly that.
MIN_OBSERVATIONS = 30

# The one feature the schema marks nullable=False that extraction may still
# omit: a UID printed on the page with no trusted UID to compare it against.
# Documented in extractor.py; asserted here rather than assumed.
NULLABLE_FALSE_EXCEPTION = "student_uid_printed_matches"


# --- loading ---------------------------------------------------------------

def load_manifest(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_ocr(paths):
    """Read one or more JSONL shards into {sample_id: ocr_result}."""
    out = {}
    for path in paths:
        with open(path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                out[row["sample_id"]] = {
                    "status": row.get("status"),
                    "data": row.get("data"),
                    "error": row.get("error"),
                }
    return out


def _iso(printed_date):
    """DD/MM/YYYY as the renderer draws it -> the ISO form the column holds."""
    day, month, year = printed_date.split("/")
    return "%s-%s-%s" % (year, month, day)


def ground_truth(rows):
    """Recover each sample's trusted record from its lineage's parent seed.

    A child's `generator_seed` is its tamper seed, not its record seed, so the
    record always comes from the genuine parent - which is precisely what makes
    the comparison meaningful.
    """
    by_id = {r["sample_id"]: r for r in rows}
    records = {}
    for row in rows:
        origin = by_id.get(row.get("parent_sample_id")) or row
        template = T.BY_ID.get(origin["template_id"])
        if template is None:
            continue
        records[row["sample_id"]] = T.synthetic_record(
            template, random.Random(origin["generator_seed"]))
    return records


def build_request(row, record, ocr, images_dir):
    """Assemble exactly what Node would send for this sample.

    `certificate.id` is included deliberately. It is a correlation identifier
    the transport contract requires and `schema.EXCLUDED_INPUTS` forbids as a
    feature; passing it here is what proves the extractor's allow-list keeps it
    out of the vector, rather than it merely never being handed one.
    """
    return {
        "certificate": {
            "id": row["sample_id"],
            "file_type": "png",
            "certificate_name": record["certificate_name"],
            "issued_at": _iso(record["issue_date"]),
        },
        "context": {
            "owner_full_name": record["student_name"],
            "owner_student_uid": record["student_uid"],
        },
        "file": {"path": os.path.join(images_dir, "%s.png" % row["sample_id"])},
        "ocr": ocr or {"status": None, "data": None},
    }


# --- vector validation -----------------------------------------------------

def _slot_problem(spec, value):
    """Why this value is not a valid encoding of this feature, or None.

    Checked against the feature's declared dtype rather than against "is it a
    number", because the answer differs per dtype and a blanket numeric test
    gets `bool` wrong: `to_vector` encodes a bool feature as a Python bool,
    which is a perfectly good 0/1 to both sklearn and XGBoost.
    """
    if spec.dtype == "bool":
        if not isinstance(value, bool) and value not in (0, 1):
            return "%s=%r is not a boolean" % (spec.name, value)
        return None

    if spec.dtype == "categorical":
        if isinstance(value, bool) or not isinstance(value, int):
            return "%s=%r is not a category index" % (spec.name, value)
        if not 0 <= value < len(spec.categories):
            return ("%s encodes to %r, outside its %d categories"
                    % (spec.name, value, len(spec.categories)))
        return None

    # int / float
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return "%s=%r is not a number" % (spec.name, value)
    if not math.isfinite(value):
        return "%s=%r is not finite" % (spec.name, value)
    if spec.minimum is not None and value < spec.minimum:
        return "%s=%r below minimum %r" % (spec.name, value, spec.minimum)
    if spec.maximum is not None and value > spec.maximum:
        return "%s=%r above maximum %r" % (spec.name, value, spec.maximum)
    return None


def validate_vectors(sparse, anomaly, fusion):
    """Every way a densified vector can be wrong, checked one at a time.

    Length is the easy half. The half that matters is whether the vector still
    carries the distinction the sparse dict went to the trouble of keeping: an
    imputed value the mask does not mark is indistinguishable from a measured
    one, and nothing downstream can recover the difference.
    """
    problems = []

    if len(anomaly["values"]) != len(S.ANOMALY_FEATURES):
        problems.append("anomaly vector length %d != %d"
                        % (len(anomaly["values"]), len(S.ANOMALY_FEATURES)))
    if len(anomaly["missing_mask"]) != len(S.ANOMALY_FEATURES):
        problems.append("anomaly mask length %d != %d"
                        % (len(anomaly["missing_mask"]), len(S.ANOMALY_FEATURES)))
    if len(fusion["values"]) != len(S.FUSION_FEATURES):
        problems.append("fusion vector length %d != %d"
                        % (len(fusion["values"]), len(S.FUSION_FEATURES)))
    if anomaly["feature_names"] != list(S.ANOMALY_FEATURES):
        problems.append("anomaly feature order differs from the schema")
    if fusion["feature_names"] != list(S.FUSION_FEATURES):
        problems.append("fusion feature order differs from the schema")
    if problems:
        return problems                      # nothing below can be trusted

    # Isolation Forest cannot take NaN: every slot must carry a real value, in
    # the domain the schema declares for that feature.
    for name, value in zip(S.ANOMALY_FEATURES, anomaly["values"]):
        if value is None:
            problems.append("anomaly %s is None; the dense view must be filled" % name)
            continue
        problem = _slot_problem(S.BY_NAME[name], value)
        if problem:
            problems.append("anomaly %s" % problem)

    # The mask is the only record of which of those values was measured.
    for i, name in enumerate(S.ANOMALY_FEATURES):
        expected = 0 if name in sparse else 1
        if anomaly["missing_mask"][i] != expected:
            problems.append("anomaly mask for %s says %d, sparse says %d"
                            % (name, anomaly["missing_mask"][i], expected))

    # XGBoost takes None for missing, and None must mean exactly that: the
    # unimputed view has to agree with the sparse dict slot for slot, or the
    # learner is splitting on a missingness that was never observed.
    for name, value in zip(S.FUSION_FEATURES, fusion["values"]):
        present = name in sparse
        if value is None and present:
            problems.append("fusion %s is None but the feature was computed" % name)
            continue
        if value is not None and not present:
            problems.append("fusion %s carries a value the sparse dict lacks" % name)
            continue
        if value is None:
            continue
        problem = _slot_problem(S.BY_NAME[name], value)
        if problem:
            problems.append("fusion %s" % problem)

    return problems


def zero_vs_missing(sparse, ocr):
    """The distinction the whole sparse contract exists to protect.

    Each of these is an invariant that fails loudly if a future change starts
    zero-filling. A mean confidence of 0.0 where no field was found would pass
    every length and bounds check above and quietly poison the model.
    """
    problems = []
    data = (ocr or {}).get("data")
    data = data if isinstance(data, dict) else {}
    confidence = data.get("confidence")
    confidence = confidence if isinstance(confidence, dict) else {}
    measured = [v for v in confidence.values()
                if isinstance(v, (int, float)) and not isinstance(v, bool)]

    for name in ("ocr_mean_field_confidence", "ocr_min_field_confidence"):
        if measured and name not in sparse:
            problems.append("%s absent though %d field confidences were measured"
                            % (name, len(measured)))
        if not measured and name in sparse:
            problems.append("%s present (%r) though no field confidence was measured"
                            % (name, sparse[name]))

    # The two aggregates share one condition, so one without the other means
    # that condition has drifted apart.
    if ("ocr_mean_field_confidence" in sparse) != ("ocr_min_field_confidence" in sparse):
        problems.append("mean and min field confidence disagree about availability")

    # A genuine zero must be PRESENT. This is the case that looks like a bug and
    # is not: OCR ran, recovered nothing, and 0 is the measurement.
    if data.get("rawTextLength") == 0 and "ocr_raw_text_length" not in sparse:
        problems.append("ocr_raw_text_length absent though OCR reported 0 characters")

    if "ocr_fields_present_count" in sparse and "ocr_fields_missing_count" in sparse:
        total = sparse["ocr_fields_present_count"] + sparse["ocr_fields_missing_count"]
        if total != 9:
            problems.append("field counts sum to %d, not 9" % total)

    # Non-nullable features are always emitted, with the single documented
    # exception. Anything else omitting one is a contract break.
    for spec in S.FEATURES:
        if spec.nullable or spec.availability != S.AVAILABLE_NOW:
            continue
        if spec.name in sparse or spec.name == NULLABLE_FALSE_EXCEPTION:
            continue
        problems.append("non-nullable %s was omitted" % spec.name)

    for name, value in sparse.items():
        if value is None:
            problems.append("%s is present with value None" % name)

    return problems


# --- statistics ------------------------------------------------------------

def describe(values):
    if len(values) < MIN_OBSERVATIONS:
        return {"n": len(values), "reported": False,
                "reason": "fewer than %d observations" % MIN_OBSERVATIONS}
    return {
        "n": len(values),
        "reported": True,
        "min": min(values),
        "max": max(values),
        "mean": statistics.fmean(values),
        # Sample standard deviation (n-1). These are a sample of what the
        # generator can produce, not a population of real certificates.
        "std": statistics.stdev(values) if len(values) > 1 else 0.0,
    }


def numeric_statistics(extracted, labels):
    """min/max/mean/std per numeric feature, split by label.

    Split by label because a feature whose genuine and forged distributions are
    identical carries no signal, and one that separates them perfectly is
    usually measuring the generator rather than the forgery.
    """
    out = {}
    for spec in S.FEATURES:
        if spec.dtype not in ("int", "float"):
            continue
        buckets = {0: [], 1: []}
        for sample_id, sparse in extracted.items():
            if spec.name in sparse:
                buckets[labels[sample_id]].append(float(sparse[spec.name]))
        out[spec.name] = {
            "dtype": spec.dtype,
            "availability": spec.availability,
            "genuine": describe(buckets[0]),
            "forged": describe(buckets[1]),
        }
    return out


def categorical_statistics(extracted, labels):
    """Value counts for bool and categorical features, split by label."""
    out = {}
    for spec in S.FEATURES:
        if spec.dtype not in ("bool", "categorical"):
            continue
        buckets = {0: collections.Counter(), 1: collections.Counter()}
        for sample_id, sparse in extracted.items():
            if spec.name in sparse:
                buckets[labels[sample_id]][str(sparse[spec.name])] += 1
        out[spec.name] = {
            "dtype": spec.dtype,
            "availability": spec.availability,
            "genuine": dict(buckets[0]),
            "forged": dict(buckets[1]),
        }
    return out


def shortcut_scan(extracted, rows):
    """Numeric features a single threshold separates perfectly.

    A feature whose values for one group never overlap the rest is not a
    finding about forgery - it is a finding about the GENERATOR. A model handed
    such a feature will learn the threshold, score well, and have learned
    nothing transferable, which is the failure mode this whole phase exists to
    catch before training rather than after.

    Reported, never fixed here: the split rules, taxonomy and generator are
    fixed inputs to this phase. Deciding what to do about an artifact is a
    separate, deliberate act.
    """
    labels = {r["sample_id"]: r["label"] for r in rows}
    manipulations = {r["sample_id"]: r["manipulation_type"] for r in rows}
    findings = []

    def separates(inside, outside):
        if len(inside) < MIN_OBSERVATIONS or len(outside) < MIN_OBSERVATIONS:
            return None
        if min(inside) > max(outside):
            return {"direction": "above", "gap": min(inside) - max(outside),
                    "threshold_between": [max(outside), min(inside)]}
        if max(inside) < min(outside):
            return {"direction": "below", "gap": min(outside) - max(inside),
                    "threshold_between": [max(inside), min(outside)]}
        return None

    for spec in S.FEATURES:
        if spec.dtype not in ("int", "float"):
            continue
        values = {sid: float(s[spec.name])
                  for sid, s in extracted.items() if spec.name in s}
        if not values:
            continue

        for group_name, members in (
            ("label=1 (forged)", {s for s in values if labels[s] == 1}),
            ("label=0 (genuine)", {s for s in values if labels[s] == 0}),
        ):
            result = separates([values[s] for s in members],
                               [values[s] for s in values if s not in members])
            if result:
                findings.append(dict(feature=spec.name, group=group_name,
                                     n_inside=len(members), **result))

        for manipulation in sorted(set(manipulations.values())):
            members = {s for s in values if manipulations[s] == manipulation}
            result = separates([values[s] for s in members],
                               [values[s] for s in values if s not in members])
            if result:
                findings.append(dict(feature=spec.name,
                                     group="manipulation=%s" % manipulation,
                                     n_inside=len(members), **result))
    return findings


# --- dataset-level checks --------------------------------------------------

def duplicate_hashes(rows):
    """Two samples with identical bytes are one sample counted twice.

    Reported overall and by split: a duplicate inside one split inflates a
    class, while the same hash in two splits is leakage and is caught below.
    """
    by_hash = collections.defaultdict(list)
    for row in rows:
        by_hash[row["sample_sha256"]].append(row["sample_id"])
    groups = {h: sorted(ids) for h, ids in by_hash.items() if len(ids) > 1}
    return {
        "distinct_sample_sha256": len(by_hash),
        "duplicate_groups": len(groups),
        "duplicated_samples": sum(len(v) for v in groups.values()),
        "examples": sorted(groups.items())[:5],
    }


def leakage_checks(rows):
    """A grouping key in two evaluated splits, or a child away from its parent.

    Written out here rather than imported from generate_certificates.py on
    purpose: this is the check that decides whether any reported number means
    anything, and it should not be able to pass because the module it shares
    an implementation with changed.
    """
    by_id = {r["sample_id"]: r for r in rows}
    evaluated = set(D.manifest.DISJOINT_SPLITS)
    problems = []

    for key in ("template_id", "source_id", "source_sha256", "sample_sha256"):
        spanning = collections.defaultdict(set)
        for row in rows:
            if row["split"] in evaluated:
                spanning[row[key]].add(row["split"])
        for value, splits in sorted(spanning.items()):
            if len(splits) > 1:
                problems.append("%s %r spans %s" % (key, value, sorted(splits)))

    for row in rows:
        parent_id = row.get("parent_sample_id")
        if parent_id and by_id.get(parent_id, {}).get("split") != row["split"]:
            problems.append("child %s is not in its parent's split" % row["sample_id"])

    # The holdout only measures generalisation if it really was held out.
    held = set(T.UNSEEN_TEMPLATES)
    for row in rows:
        in_holdout = row["template_id"] in held
        if in_holdout and row["split"] != "unseen_template":
            problems.append("%s is a holdout family but sits in %s"
                            % (row["template_id"], row["split"]))
        if not in_holdout and row["split"] == "unseen_template":
            problems.append("%s is in unseen_template but is not a holdout family"
                            % row["template_id"])
    return sorted(set(problems))


def taxonomy_coverage(rows):
    """Is every class the taxonomy defines actually in the corpus, and is the
    holdout genuinely held out?

    Two questions that a leakage check does not answer. Leakage asks whether a
    family crossed a boundary; this asks whether the corpus contains what the
    experiment is supposed to measure at all. A missing manipulation class is
    not an error in any row - every row is valid - but a model trained on it
    would be reported as detecting a taxonomy it was never shown, and per-class
    recall would silently omit the class nobody generated.
    """
    present = collections.Counter(r["manipulation_type"] for r in rows)
    # `unspecified` exists only for an external corpus whose own annotation
    # cannot be mapped onto this taxonomy without guessing. A self-authored
    # corpus that emitted it would be describing its own generator as unknown.
    required = tuple(m for m in D.MANIPULATION_TYPES if m != "unspecified")
    missing = [m for m in required if not present.get(m)]

    severities = collections.defaultdict(collections.Counter)
    for row in rows:
        severities[row["manipulation_type"]][row["tamper_severity"]] += 1

    # A tampered class carrying only one severity cannot support the per-tier
    # recall DATASET.md 6 asks for.
    thin = sorted(
        m for m in required
        if m not in D.manifest.GENUINE_MANIPULATIONS
        and len([s for s, n in severities[m].items() if n]) < len(
            [x for x in D.SEVERITIES if x != "none"])
    )

    held = set(T.UNSEEN_TEMPLATES)
    trained_splits = ("train", "val", "test")
    trained_families = {r["template_id"] for r in rows if r["split"] in trained_splits}
    holdout_families = {r["template_id"] for r in rows
                        if r["split"] == "unseen_template"}

    return {
        "required_manipulations": list(required),
        "present_manipulations": dict(present.most_common()),
        "missing_manipulations": missing,
        "all_required_present": not missing,
        "severity_by_manipulation": {k: dict(v) for k, v in sorted(severities.items())},
        "manipulations_missing_a_severity_tier": thin,
        "declared_holdout_families": sorted(held),
        "holdout_families_in_corpus": sorted(holdout_families),
        # THE assertion the unseen_template split exists to support. If this is
        # not empty, every generalisation number the holdout produces is wrong.
        "holdout_families_leaked_into_trained_splits":
            sorted(held.intersection(trained_families)),
        "holdout_fully_absent_from_train_val_test":
            not held.intersection(trained_families),
        "trained_family_count": len(trained_families),
        "holdout_family_count": len(holdout_families),
    }


def split_summary(rows):
    families = collections.defaultdict(set)
    samples = collections.Counter()
    for row in rows:
        families[row["split"]].add(row["template_id"])
        samples[row["split"]] += 1
    seen = sum(len(v) for k, v in families.items() if k != "unseen_template")
    out = {}
    for split, ids in families.items():
        out[split] = {
            "samples": samples[split],
            "template_families": len(ids),
            "percent_of_seen_families": (
                round(100.0 * len(ids) / seen, 2)
                if split != "unseen_template" and seen else None),
        }
    return out


# --- the run ---------------------------------------------------------------

def run(rows, ocr_by_id, images_dir):
    records = ground_truth(rows)
    labels = {r["sample_id"]: r["label"] for r in rows}

    extracted, provenances = {}, {}
    errors, vector_problems, contract_problems = [], [], []
    missing_ocr, nondeterministic, forbidden = [], [], []
    invalid_values = collections.Counter()

    for row in rows:
        sample_id = row["sample_id"]
        record = records.get(sample_id)
        if record is None:
            errors.append({"sample_id": sample_id, "error": "no template record"})
            continue
        ocr = ocr_by_id.get(sample_id)
        if ocr is None:
            missing_ocr.append(sample_id)
        request = build_request(row, record, ocr, images_dir)

        try:
            sparse, prov = F.extract_detailed(request)
        except Exception as exc:                       # noqa: BLE001 - reported
            errors.append({"sample_id": sample_id,
                           "error": "%s: %s" % (type(exc).__name__, exc)})
            continue

        # Extraction must be a pure function of the request. Run it twice on
        # every sample rather than a subset: this is the cheap half of the
        # pipeline, and determinism that holds for 100 samples and fails for
        # one is exactly the bug worth a thousand extra calls.
        if F.extract(request) != sparse:
            nondeterministic.append(sample_id)

        # The provenance block is a debugging aid that travels; it must never
        # become a side channel for what EXCLUDED_INPUTS keeps out of the
        # vector. Checked on every sample, not argued about once.
        if S.EXCLUDED_INPUTS.intersection(json.dumps(prov, sort_keys=True).split('"')):
            forbidden.append(sample_id)

        for name in prov["invalid"]:
            invalid_values[name] += 1

        anomaly = F.anomaly_input(sparse)
        fusion = F.fusion_input(sparse)
        for problem in validate_vectors(sparse, anomaly, fusion):
            vector_problems.append({"sample_id": sample_id, "problem": problem})
        for problem in zero_vs_missing(sparse, ocr):
            contract_problems.append({"sample_id": sample_id, "problem": problem})

        extracted[sample_id] = sparse
        provenances[sample_id] = prov

    # --- availability across the corpus ---
    available_now = S.names_for(availability=S.AVAILABLE_NOW)
    total = len(extracted) or 1
    availability = {}
    for spec in S.FEATURES:
        present = sum(1 for s in extracted.values() if spec.name in s)
        availability[spec.name] = {
            "group": spec.group,
            "availability": spec.availability,
            "nullable": spec.nullable,
            "present": present,
            "missing": len(extracted) - present,
            "present_rate": round(present / float(total), 4),
            "invalid_dropped": invalid_values.get(spec.name, 0),
        }

    manipulations = collections.Counter(r["manipulation_type"] for r in rows)
    severities = collections.Counter(r["tamper_severity"] for r in rows)
    templates = collections.Counter(r["template_id"] for r in rows)
    ocr_status = collections.Counter(
        (ocr_by_id.get(r["sample_id"]) or {}).get("status") or "missing" for r in rows)

    manifest_problems = D.validate_manifest(rows)
    leaks = leakage_checks(rows)

    report = {
        "report_version": "1.0.0",
        "generated_at_utc": datetime.datetime.now(datetime.timezone.utc)
                                    .replace(microsecond=0).isoformat(),
        "purpose": ("dataset -> feature pipeline smoke test; no model is "
                    "trained, loaded or scored"),
        "schema": {
            "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
            "feature_schema_fingerprint": S.schema_fingerprint(),
            "feature_count": S.FEATURE_COUNT,
            "manifest_schema_version": D.MANIFEST_SCHEMA_VERSION,
            "manifest_fingerprint": D.manifest_fingerprint(),
            "anomaly_vector_length": len(S.ANOMALY_FEATURES),
            "fusion_vector_length": len(S.FUSION_FEATURES),
        },
        "corpus": {
            "total": len(rows),
            "genuine": sum(1 for r in rows if r["label"] == 0),
            "forged": sum(1 for r in rows if r["label"] == 1),
            "extracted": len(extracted),
            "template_families": len(templates),
            "manipulation_counts": dict(manipulations.most_common()),
            "severity_counts": dict(severities.most_common()),
            "template_counts": dict(sorted(templates.items())),
            "split_counts": split_summary(rows),
            "ocr_status_counts": dict(ocr_status.most_common()),
        },
        "features": {
            "available_now_count": len(available_now),
            "future_derived_count": len(S.names_for(availability=S.FUTURE_DERIVED)),
            "availability": availability,
            "mean_coverage": (
                round(statistics.fmean([p["coverage"] for p in provenances.values()]), 4)
                if provenances else 0.0),
            "invalid_dropped_total": sum(invalid_values.values()),
        },
        "statistics": {
            "min_observations": MIN_OBSERVATIONS,
            "note": ("descriptive only; no accuracy, F1 or ROC-AUC is computed "
                     "and none should be inferred from a visible separation"),
            "numeric": numeric_statistics(extracted, labels),
            "categorical": categorical_statistics(extracted, labels),
        },
        # Not a check: nothing here is malformed. These are properties of the
        # corpus that would flatter a model, and they are reported so the
        # decision about them is taken deliberately.
        "shortcut_findings": shortcut_scan(extracted, rows),
        "taxonomy_coverage": taxonomy_coverage(rows),
        "checks": {
            "extraction_errors": errors,
            "extraction_error_count": len(errors),
            "nondeterministic_samples": nondeterministic,
            "forbidden_fields_in_provenance": forbidden,
            "invalid_vectors": vector_problems[:50],
            "invalid_vector_count": len(vector_problems),
            "zero_vs_missing_problems": contract_problems[:50],
            "zero_vs_missing_problem_count": len(contract_problems),
            "samples_without_ocr": missing_ocr,
            "samples_without_ocr_count": len(missing_ocr),
            "duplicate_content_hashes": duplicate_hashes(rows),
            "leakage_problems": leaks,
            "leakage_problem_count": len(leaks),
            "manifest_problems": manifest_problems,
            "manifest_problem_count": len(manifest_problems),
        },
    }
    coverage = report["taxonomy_coverage"]
    report["passed"] = not (
        errors or vector_problems or contract_problems or nondeterministic
        or leaks or manifest_problems or missing_ocr or forbidden
        or report["checks"]["duplicate_content_hashes"]["duplicate_groups"]
        or coverage["missing_manipulations"]
        or coverage["holdout_families_leaked_into_trained_splits"]
    )
    return report


def print_summary(report):
    corpus, checks = report["corpus"], report["checks"]
    print("SecureCertify dataset -> feature pipeline smoke test")
    print("  feature schema  : v%s  %s..."
          % (report["schema"]["feature_schema_version"],
             report["schema"]["feature_schema_fingerprint"][:16]))
    print("  samples         : %d  (genuine %d / forged %d)"
          % (corpus["total"], corpus["genuine"], corpus["forged"]))
    print("  templates       : %d" % corpus["template_families"])
    print("  extracted       : %d" % corpus["extracted"])
    print("  OCR status      : %s" % corpus["ocr_status_counts"])
    print("  splits          :")
    for name in ("train", "val", "test", "unseen_template"):
        if name not in corpus["split_counts"]:
            continue
        info = corpus["split_counts"][name]
        share = ("  (%.1f%% of seen families)" % info["percent_of_seen_families"]
                 if info["percent_of_seen_families"] is not None else "")
        print("      %-16s %4d samples  %2d families%s"
              % (name, info["samples"], info["template_families"], share))
    print("  mean coverage   : %.1f%% of the %d available_now features"
          % (100.0 * report["features"]["mean_coverage"],
             report["features"]["available_now_count"]))
    print("")
    for label, key in (
        ("extraction errors     ", "extraction_error_count"),
        ("invalid vectors       ", "invalid_vector_count"),
        ("zero-vs-missing breaks", "zero_vs_missing_problem_count"),
        ("leakage problems      ", "leakage_problem_count"),
        ("manifest problems     ", "manifest_problem_count"),
        ("samples without OCR   ", "samples_without_ocr_count"),
    ):
        print("  %s : %s" % (label, checks[key]))
    print("  nondeterministic       : %d" % len(checks["nondeterministic_samples"]))
    print("  forbidden in provenance: %d" % len(checks["forbidden_fields_in_provenance"]))
    print("  duplicate hash groups  : %d"
          % checks["duplicate_content_hashes"]["duplicate_groups"])
    coverage = report["taxonomy_coverage"]
    print("")
    print("  manipulation classes  : %d/%d present%s"
          % (len(coverage["required_manipulations"])
             - len(coverage["missing_manipulations"]),
             len(coverage["required_manipulations"]),
             "" if coverage["all_required_present"]
             else "  MISSING %s" % coverage["missing_manipulations"]))
    print("  severity tiers        : %s"
          % ("complete on every tampered class"
             if not coverage["manipulations_missing_a_severity_tier"]
             else "THIN on %s" % coverage["manipulations_missing_a_severity_tier"]))
    print("  holdout isolation     : %s"
          % ("%d families, none in train/val/test" % coverage["holdout_family_count"]
             if coverage["holdout_fully_absent_from_train_val_test"]
             else "LEAKED %s"
             % coverage["holdout_families_leaked_into_trained_splits"]))

    findings = report["shortcut_findings"]
    print("")
    if findings:
        print("  SHORTCUT FINDINGS (not failures - properties of the corpus):")
        for f in findings:
            print("      %s separates %s perfectly (n=%d, gap %.0f)"
                  % (f["feature"], f["group"], f["n_inside"], f["gap"]))
    else:
        print("  shortcut findings      : none")

    print("")
    print("  RESULT: %s" % ("PASSED" if report["passed"] else "FAILED"))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default="data/manifests/synthetic.manifest.json")
    ap.add_argument("--images", default="data/synthetic/smoke1000")
    ap.add_argument("--ocr", nargs="+", required=True,
                    help="JSONL shard(s) written by ml/ocr_batch.cjs")
    ap.add_argument("--out", default="data/processed/smoke1000.report.json")
    args = ap.parse_args(argv)

    def resolve(path):
        return path if os.path.isabs(path) else os.path.join(ML_DIR, path)

    rows = load_manifest(resolve(args.manifest))
    ocr_by_id = load_ocr([resolve(p) for p in args.ocr])

    report = run(rows, ocr_by_id, resolve(args.images))

    out_path = resolve(args.out)
    os.makedirs(os.path.dirname(out_path), exist_ok=True)
    with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")

    print_summary(report)
    print("\n  wrote %s" % out_path)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
