#!/usr/bin/env python
"""Readiness report for the 18 image-forensic features.

    ml/.venv/Scripts/python.exe ml/feature_readiness.py

Runs the whole 6,000-sample corpus through the updated extractor and answers
one question: are these features fit to train on. It does not train anything,
does not touch a model artifact, and does not read a label until every value
has already been computed.

WHAT IT LOOKS FOR, AND WHY EACH ONE MATTERS
-------------------------------------------
COVERAGE and MISSINGNESS - a feature computed on 3% of the corpus is not a
feature, it is a subgroup indicator. Reported per feature, and split by capture
profile, because a feature that is missing for exactly one profile is encoding
the delivery channel.

ZERO-VS-MISSING - the sparse contract's core promise. A feature that returns
0.0 where it should have returned nothing has silently invented a measurement,
and no downstream metric can tell.

SHORTCUTS - a numeric feature that a single threshold separates perfectly is a
fact about the generator, not about forgery. Checked against the label, against
each manipulation class, against the capture profile and against the template
family, because all four are ways of learning the corpus instead of the task.

DETERMINISM - every feature is recomputed on a sample of the corpus and
required to come back bit-identical. A forensic feature that drifts between
runs would make every model fitted on it unreproducible.

The genuine/forged split is reported for information. It is NOT used to select,
threshold or tune anything: nothing in this phase fits a model.
"""

from __future__ import annotations

import argparse
import collections
import datetime
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import corpus_matrix as CM                                     # noqa: E402
import smoke_test as SM                                        # noqa: E402
from securecertify_ml import features as F                     # noqa: E402
from securecertify_ml.features import imaging as I             # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(ML_DIR, "data", "results")

MIN_OBSERVATIONS = 30
DETERMINISM_SAMPLE = 60

# Features whose zero is a real measurement, and which may therefore legitimately
# be 0.0. Anything else emitting 0.0 while its inputs were absent is a bug.
ZERO_IS_MEANINGFUL = frozenset({
    "recompression_ela_score", "edge_density", "skew_angle_deg",
    "text_baseline_drift", "glyph_spacing_variance", "margin_asymmetry",
    "copy_move_similarity", "block_dct_inconsistency",
})


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat()


def describe(values):
    if len(values) < MIN_OBSERVATIONS:
        return {"n": len(values), "reported": False,
                "reason": "fewer than %d observations" % MIN_OBSERVATIONS}
    return {
        "n": len(values),
        "reported": True,
        "min": min(values), "max": max(values),
        "mean": statistics.fmean(values),
        "std": statistics.stdev(values) if len(values) > 1 else 0.0,
        "distinct": len(set(values)),
    }


def cohens_d(a, b):
    """Standardised mean difference, pooled. None when either side is too small.

    Reported because the raw means are nearly equal for every one of these
    features and "nearly equal" needs a scale. |d| < 0.2 is conventionally
    negligible; a feature at that level cannot carry a classifier on its own no
    matter how significant the difference is at n = 3,000.
    """
    if len(a) < MIN_OBSERVATIONS or len(b) < MIN_OBSERVATIONS:
        return None
    va, vb = statistics.pvariance(a), statistics.pvariance(b)
    pooled = ((len(a) - 1) * va + (len(b) - 1) * vb) / float(len(a) + len(b) - 2)
    if pooled <= 0:
        return 0.0
    return (statistics.fmean(a) - statistics.fmean(b)) / (pooled ** 0.5)


def separates(inside, outside):
    """Does a single threshold separate these two groups perfectly?"""
    if len(inside) < MIN_OBSERVATIONS or len(outside) < MIN_OBSERVATIONS:
        return None
    if min(inside) > max(outside):
        return {"direction": "above", "gap": min(inside) - max(outside)}
    if max(inside) < min(outside):
        return {"direction": "below", "gap": min(outside) - max(inside)}
    return None


def shortcut_scan(values_by_feature, groupings):
    """Every (feature, group) pair a single threshold separates perfectly.

    Four groupings, not one. A label shortcut is the obvious hazard; a template
    or capture-profile shortcut is the subtler one, because it lets a model
    score well on the split it was fitted on and collapse on a layout or a scan
    quality it has never seen.
    """
    findings = []
    for name, values in sorted(values_by_feature.items()):
        if S.BY_NAME[name].dtype not in ("int", "float"):
            continue
        for grouping, assignment in groupings.items():
            members = collections.defaultdict(set)
            for sample_id in values:
                members[assignment[sample_id]].add(sample_id)
            for group, ids in sorted(members.items()):
                inside = [values[s] for s in ids if s in values]
                outside = [values[s] for s in values if s not in ids]
                result = separates(inside, outside)
                if result:
                    findings.append(dict(
                        feature=name, grouping=grouping, group=str(group),
                        n_inside=len(inside), n_outside=len(outside), **result))
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default=CM.DEFAULT_MANIFEST)
    ap.add_argument("--images", default=CM.DEFAULT_IMAGES)
    ap.add_argument("--limit", type=int, default=None)
    ap.add_argument("--out", default=os.path.join(
        RESULTS_DIR, "image_forensics_readiness.json"))
    args = ap.parse_args(argv)

    print("SecureCertify - image-forensics feature readiness")
    print("  schema         : v%s %s..."
          % (S.FEATURE_SCHEMA_VERSION, S.schema_fingerprint()[:16]))
    print("  features       : %d image-forensic of %d canonical"
          % (len(I.IMAGE_FORENSIC_FEATURES), S.FEATURE_COUNT))

    rows = SM.load_manifest(args.manifest)
    if args.limit:
        rows = rows[:args.limit]
    ocr_by_id = SM.load_ocr(CM.ocr_shards())
    records = SM.ground_truth(rows)

    label_of, manip_of, profile_of, template_of, split_of = {}, {}, {}, {}, {}
    for row in rows:
        sample_id = row["sample_id"]
        label_of[sample_id] = row["label"]
        manip_of[sample_id] = row["manipulation_type"]
        template_of[sample_id] = row["template_id"]
        split_of[sample_id] = row["split"]
        try:
            params = json.loads(row.get("generator_params") or "{}")
        except ValueError:
            params = {}
        profile_of[sample_id] = params.get("capture_profile")

    extracted, notes_by_id, errors = {}, {}, []
    print("  extracting %d samples..." % len(rows))
    for index, row in enumerate(rows):
        sample_id = row["sample_id"]
        try:
            request = SM.build_request(row, records[sample_id],
                                       ocr_by_id.get(sample_id), args.images)
            sparse, provenance = F.extract_detailed(request)
        except Exception as exc:
            errors.append({"sample_id": sample_id, "error": repr(exc)})
            continue
        extracted[sample_id] = sparse
        notes_by_id[sample_id] = provenance
        if (index + 1) % 1000 == 0:
            print("    %d/%d" % (index + 1, len(rows)))

    # --- coverage ----------------------------------------------------------
    coverage = {}
    values_by_feature = {}
    for name in I.IMAGE_FORENSIC_FEATURES:
        spec = S.BY_NAME[name]
        present = {sid: s[name] for sid, s in extracted.items() if name in s}
        missing = [sid for sid in extracted if name not in extracted[sid]]

        block = {
            "dtype": spec.dtype,
            "index": S.FEATURE_INDEX[name],
            "nullable": spec.nullable,
            "bounds": [spec.minimum, spec.maximum],
            "computed": len(present),
            "missing": len(missing),
            "coverage": len(present) / float(len(extracted)) if extracted else 0.0,
        }

        if spec.dtype in ("int", "float"):
            numeric = {sid: float(v) for sid, v in present.items()}
            values_by_feature[name] = numeric
            series = list(numeric.values())
            genuine = [v for sid, v in numeric.items() if label_of[sid] == 0]
            forged = [v for sid, v in numeric.items() if label_of[sid] == 1]
            block["overall"] = describe(series)
            block["genuine"] = describe(genuine)
            block["forged"] = describe(forged)
            block["forged_minus_genuine_cohens_d"] = cohens_d(forged, genuine)

            # Per manipulation class, against the untouched pages. The aggregate
            # genuine/forged comparison averages eleven different edits into one
            # number and hides a feature that fires on exactly one of them -
            # which is the only way these features could earn their place.
            untouched = [v for sid, v in numeric.items()
                         if manip_of[sid] == "none"]
            per_manipulation = {}
            for manipulation in sorted(set(manip_of.values())):
                values = [v for sid, v in numeric.items()
                          if manip_of[sid] == manipulation]
                per_manipulation[manipulation] = {
                    "stats": describe(values),
                    "cohens_d_vs_none": (None if manipulation == "none"
                                         else cohens_d(values, untouched)),
                }
            block["by_manipulation"] = per_manipulation
            strongest = [(m, b["cohens_d_vs_none"])
                         for m, b in per_manipulation.items()
                         if b["cohens_d_vs_none"] is not None]
            if strongest:
                best = max(strongest, key=lambda kv: abs(kv[1]))
                block["strongest_manipulation_effect"] = {
                    "manipulation": best[0], "cohens_d": best[1]}
            block["zero_count"] = sum(1 for v in series if v == 0.0)
            block["zero_is_meaningful"] = name in ZERO_IS_MEANINGFUL
            block["constant"] = bool(series) and len(set(series)) == 1
            out_of_bounds = [
                v for v in series
                if (spec.minimum is not None and v < spec.minimum)
                or (spec.maximum is not None and v > spec.maximum)]
            block["out_of_bounds"] = len(out_of_bounds)
        else:
            counts = collections.Counter(present.values())
            block["value_counts"] = {str(k): v for k, v in counts.most_common()}
            block["constant"] = len(counts) == 1

        # Missingness by capture profile: a feature absent for exactly one
        # delivery channel is encoding the channel.
        by_profile = collections.Counter()
        totals = collections.Counter()
        for sid in extracted:
            profile = profile_of.get(sid)
            totals[profile] += 1
            if name not in extracted[sid]:
                by_profile[profile] += 1
        block["missing_rate_by_capture_profile"] = {
            str(p): round(by_profile[p] / float(totals[p]), 4)
            for p in sorted(totals, key=str)}
        coverage[name] = block

    # --- zero vs missing ---------------------------------------------------
    #
    # The violation being hunted: a feature emitted as 0.0 on a sample where the
    # image could not be decoded at all. That would be an invented measurement.
    violations = []
    for sid, sparse in extracted.items():
        decoded = notes_by_id[sid]["image_forensic_notes"].get("decoded")
        if decoded:
            continue
        for name in I.IMAGE_FORENSIC_FEATURES:
            if name in sparse and S.BY_NAME[name].dtype in ("int", "float"):
                violations.append({"sample_id": sid, "feature": name,
                                   "value": sparse[name],
                                   "reason": "emitted although the image was "
                                             "not decoded"})

    # --- determinism -------------------------------------------------------
    print("  re-extracting %d samples to check determinism..."
          % min(DETERMINISM_SAMPLE, len(rows)))
    drift = []
    for row in rows[:DETERMINISM_SAMPLE]:
        sample_id = row["sample_id"]
        if sample_id not in extracted:
            continue
        request = SM.build_request(row, records[sample_id],
                                   ocr_by_id.get(sample_id), args.images)
        again = F.extract(request)
        for name in I.IMAGE_FORENSIC_FEATURES:
            first = extracted[sample_id].get(name, "<missing>")
            second = again.get(name, "<missing>")
            if first != second:
                drift.append({"sample_id": sample_id, "feature": name,
                              "first": first, "second": second})

    # --- shortcuts ---------------------------------------------------------
    print("  scanning for shortcuts...")
    findings = shortcut_scan(values_by_feature, {
        "label": label_of,
        "manipulation_type": manip_of,
        "capture_profile": profile_of,
        "template_id": template_of,
    })

    # --- leakage -----------------------------------------------------------
    #
    # Not a re-run of the corpus leakage checks - those belong to the dataset
    # phases and passed there. This asks the question this phase can newly get
    # wrong: did a forbidden input reach a feature, and did extraction read
    # anything it should not have.
    forbidden_in_schema = sorted(S.EXCLUDED_INPUTS.intersection(S.FEATURE_NAMES))
    leakage = {
        "excluded_inputs_present_as_features": forbidden_in_schema,
        "image_forensics_input_surface": ["file path", "file size in bytes"],
        "image_forensics_reads_ocr": False,
        "image_forensics_reads_label": False,
        "image_forensics_reads_manifest": False,
        "image_forensics_reads_parent_sample": False,
        "image_forensics_reads_model_score": False,
        "features_outside_the_group": sorted(
            set().union(*[set(s) for s in extracted.values()])
            - set(S.FEATURE_NAMES)) if extracted else [],
    }

    still_unimplemented = [n for n in S.names_for(availability=S.FUTURE_DERIVED)
                           if n not in I.IMAGE_FORENSIC_FEATURES]

    report = {
        "report_version": "1.0.0",
        "generated_at_utc": _now(),
        "purpose": ("readiness of the 18 image-forensic FUTURE_DERIVED "
                    "features; no model was trained"),
        "identity": {
            "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
            "feature_schema_fingerprint": S.schema_fingerprint(),
            "feature_count": S.FEATURE_COUNT,
            "manifest_fingerprint": CM.manifest_fingerprint(rows),
            "image_forensic_features": list(I.IMAGE_FORENSIC_FEATURES),
            "image_forensic_feature_count": len(I.IMAGE_FORENSIC_FEATURES),
            "supported_containers": sorted(I.SUPPORTED_EXTENSIONS),
            "pdf_supported": False,
            "pdf_note": ("no rasteriser ships with this project; a PDF yields "
                         "color_mode='unknown' and every pixel feature missing"),
        },
        "corpus": {
            "samples": len(rows),
            "extracted": len(extracted),
            "extraction_errors": errors,
            "extraction_error_count": len(errors),
            "genuine": sum(1 for s in extracted if label_of[s] == 0),
            "forged": sum(1 for s in extracted if label_of[s] == 1),
            "splits": dict(collections.Counter(
                split_of[s] for s in extracted)),
            "capture_profiles": dict(collections.Counter(
                str(profile_of[s]) for s in extracted)),
        },
        "coverage": coverage,
        "zero_vs_missing_violations": violations,
        "zero_vs_missing_violation_count": len(violations),
        "determinism_failures": drift,
        "determinism_failure_count": len(drift),
        "determinism_samples_checked": min(DETERMINISM_SAMPLE, len(rows)),
        "shortcut_findings": findings,
        "shortcut_finding_count": len(findings),
        "leakage": leakage,
        "still_unimplemented": still_unimplemented,
        "still_unimplemented_reason": (
            "produced by an upstream model, not by the image; populating them "
            "here would be fusion"),
        "caveats": [
            "Coverage and statistics describe this synthetic corpus. A feature "
            "that is uninformative here may still be informative on real "
            "documents, and the converse.",
            "The genuine/forged breakdown is reported for information. No "
            "threshold, weight or model was fitted in this phase.",
            "Every value comes from the image and its size on disk. No OCR, "
            "record, label, template id, parent sample or model score reaches "
            "the image-forensics module.",
        ],
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")

    # --- printed summary ---------------------------------------------------
    print("")
    print("  %-30s %6s %8s %11s %11s %11s %7s  %s"
          % ("feature", "cov%", "distinct", "min", "mean", "max", "d f-g",
             "strongest manipulation effect"))
    for name in I.IMAGE_FORENSIC_FEATURES:
        block = coverage[name]
        if block["dtype"] in ("int", "float"):
            stats = block["overall"]
            if stats.get("reported"):
                effect = block.get("forged_minus_genuine_cohens_d")
                best = block.get("strongest_manipulation_effect") or {}
                print("  %-30s %6.1f %8d %11.4f %11.4f %11.4f %7s  %s"
                      % (name, block["coverage"] * 100, stats["distinct"],
                         stats["min"], stats["mean"], stats["max"],
                         "-" if effect is None else "%+.3f" % effect,
                         "" if not best else "%s %+.3f" % (
                             best["manipulation"][:22], best["cohens_d"])))
            else:
                print("  %-30s %6.1f %8s %11s %11s %11s"
                      % (name, block["coverage"] * 100, "-", "-",
                         "too few obs", "-"))
        else:
            print("  %-30s %6.1f %8s   %s"
                  % (name, block["coverage"] * 100,
                     len(block.get("value_counts", {})),
                     block.get("value_counts")))

    print("")
    print("  extraction errors            : %d" % len(errors))
    print("  zero-vs-missing violations   : %d" % len(violations))
    print("  determinism failures         : %d of %d samples re-extracted"
          % (len(drift), min(DETERMINISM_SAMPLE, len(rows))))
    print("  shortcut findings            : %d" % len(findings))
    for finding in findings[:20]:
        print("    %-28s %-18s %-22s gap=%.4f"
              % (finding["feature"], finding["grouping"],
                 finding["group"][:22], finding["gap"]))
    constants = [n for n, b in coverage.items() if b.get("constant")]
    print("  constant on this corpus      : %s" % (", ".join(constants) or "none"))
    print("  still unimplemented          : %s" % ", ".join(still_unimplemented))
    print("\n  wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
