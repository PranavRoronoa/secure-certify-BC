#!/usr/bin/env python
"""Phase 2F: does a local tamper-capture history create forensic signal?

    ml/.venv/Scripts/python.exe ml/realism_compare.py

Runs the image-forensics extractor over two 1,000-sample pilots and compares
them. It trains nothing and touches no model artifact.

WHY THE COMPARISON IS PAIRED
----------------------------
The two arms are not two independent corpora. They come from the same seeds,
the same 50 template families, the same records, the same manipulations, the
same severities and the same page-wide delivery profiles. The ONLY difference
is that in the realism arm the region a manipulation edited is re-encoded with
its own quality and noise before the page is delivered.

That makes every forged sample its own control. `feature(realism) -
feature(control)` on the same sample_id isolates the local capture from
everything else, which no comparison against the 6,000-sample baseline could
do - that corpus differs in template mix, sample count and delivery draw as
well.

The 500 genuine samples are byte-identical across arms by construction, which
gives the analysis a built-in null: any feature that moves on a genuine sample
is a bug in the measurement, not a finding.

WHAT WOULD COUNT AS SUCCESS
---------------------------
Not "the features changed" - re-encoding a region obviously changes pixel
statistics. The question is whether the change SEPARATES FORGED FROM GENUINE
better than the control arm does, because that is the only thing a detector
can use. So the headline is the genuine-vs-forged effect size in each arm, and
the honest answer may be that it does not move.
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

import smoke_test as SM                                        # noqa: E402
from securecertify_ml import features as F                     # noqa: E402
from securecertify_ml.features import imaging as I             # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(ML_DIR, "data", "results")
MANIFEST_DIR = os.path.join(ML_DIR, "data", "manifests")
SYNTH_DIR = os.path.join(ML_DIR, "data", "synthetic")

ARMS = {
    "control": {
        "manifest": os.path.join(MANIFEST_DIR, "synthetic_control_pilot.manifest.json"),
        "images": os.path.join(SYNTH_DIR, "control1000"),
        "realism": False,
    },
    "realism": {
        "manifest": os.path.join(MANIFEST_DIR, "synthetic_realism_pilot.manifest.json"),
        "images": os.path.join(SYNTH_DIR, "realism1000"),
        "realism": True,
    },
}

MIN_OBSERVATIONS = 30
DETERMINISM_SAMPLE = 40

# |d| at or above this is worth reporting as a real move rather than noise.
MATERIAL_EFFECT = 0.20

NUMERIC = tuple(n for n in I.IMAGE_FORENSIC_FEATURES
                if S.BY_NAME[n].dtype in ("int", "float"))


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat()


def describe(values):
    if len(values) < MIN_OBSERVATIONS:
        return {"n": len(values), "reported": False}
    return {"n": len(values), "reported": True,
            "min": min(values), "max": max(values),
            "mean": statistics.fmean(values),
            "std": statistics.stdev(values) if len(values) > 1 else 0.0}


def cohens_d(a, b):
    """Standardised mean difference. None when either side is too small."""
    if len(a) < MIN_OBSERVATIONS or len(b) < MIN_OBSERVATIONS:
        return None
    va, vb = statistics.pvariance(a), statistics.pvariance(b)
    pooled = ((len(a) - 1) * va + (len(b) - 1) * vb) / float(len(a) + len(b) - 2)
    if pooled <= 0:
        return 0.0
    return (statistics.fmean(a) - statistics.fmean(b)) / (pooled ** 0.5)


def extract_arm(name, spec, verbose=True):
    """Every feature for one arm, keyed by sample_id."""
    rows = SM.load_manifest(spec["manifest"])
    records = SM.ground_truth(rows)
    values, notes, errors = {}, {}, []

    if verbose:
        print("  extracting %s arm (%d samples)..." % (name, len(rows)))
    for index, row in enumerate(rows):
        sample_id = row["sample_id"]
        try:
            # No OCR: the pilots were never OCR'd, and the 18 image-forensic
            # features do not use it. The OCR-derived features are simply
            # absent in both arms, identically, so they cannot bias anything.
            request = SM.build_request(row, records[sample_id], None,
                                       spec["images"])
            sparse, provenance = F.extract_detailed(request)
        except Exception as exc:
            errors.append({"sample_id": sample_id, "error": repr(exc)})
            continue
        values[sample_id] = sparse
        notes[sample_id] = provenance["image_forensic_notes"]
        if verbose and (index + 1) % 250 == 0:
            print("    %d/%d" % (index + 1, len(rows)))
    return rows, values, notes, errors


def separates(inside, outside):
    if len(inside) < MIN_OBSERVATIONS or len(outside) < MIN_OBSERVATIONS:
        return None
    if min(inside) > max(outside):
        return {"direction": "above", "gap": min(inside) - max(outside)}
    if max(inside) < min(outside):
        return {"direction": "below", "gap": min(outside) - max(inside)}
    return None


def shortcut_scan(values, groupings):
    """Features a single threshold separates perfectly, on four groupings."""
    findings = []
    for name in NUMERIC:
        column = {sid: float(s[name]) for sid, s in values.items() if name in s}
        if not column:
            continue
        for grouping, assignment in groupings.items():
            members = collections.defaultdict(set)
            for sid in column:
                members[assignment[sid]].add(sid)
            for group, ids in sorted(members.items(), key=lambda kv: str(kv[0])):
                inside = [column[s] for s in ids]
                outside = [column[s] for s in column if s not in ids]
                result = separates(inside, outside)
                if result:
                    findings.append(dict(feature=name, grouping=grouping,
                                         group=str(group), n_inside=len(inside),
                                         **result))
    return findings


def arm_statistics(rows, values):
    """Per-feature coverage, class separation and per-manipulation effects."""
    label_of = {r["sample_id"]: r["label"] for r in rows}
    manip_of = {r["sample_id"]: r["manipulation_type"] for r in rows}

    out = {}
    for name in I.IMAGE_FORENSIC_FEATURES:
        present = {sid: s[name] for sid, s in values.items() if name in s}
        block = {
            "dtype": S.BY_NAME[name].dtype,
            "computed": len(present),
            "missing": len(values) - len(present),
            "coverage": len(present) / float(len(values)) if values else 0.0,
        }
        if S.BY_NAME[name].dtype in ("int", "float"):
            numeric = {sid: float(v) for sid, v in present.items()}
            genuine = [v for sid, v in numeric.items() if label_of[sid] == 0]
            forged = [v for sid, v in numeric.items() if label_of[sid] == 1]
            untouched = [v for sid, v in numeric.items()
                         if manip_of[sid] == "none"]
            block["genuine"] = describe(genuine)
            block["forged"] = describe(forged)
            block["forged_minus_genuine_cohens_d"] = cohens_d(forged, genuine)
            block["by_manipulation"] = {
                m: {"stats": describe([v for sid, v in numeric.items()
                                       if manip_of[sid] == m]),
                    "cohens_d_vs_none": (
                        None if m == "none" else
                        cohens_d([v for sid, v in numeric.items()
                                  if manip_of[sid] == m], untouched))}
                for m in sorted(set(manip_of.values()))
            }
            block["constant"] = bool(numeric) and len(set(numeric.values())) == 1
        else:
            counts = collections.Counter(present.values())
            block["value_counts"] = {str(k): v for k, v in counts.most_common()}
            block["constant"] = len(counts) == 1
        out[name] = block
    return out


def paired_deltas(rows_a, values_a, values_b):
    """Per-sample feature change from control to realism, matched by id.

    The genuine rows are the null: their bytes are identical across arms, so
    every delta must be exactly zero. A non-zero one would mean the measurement
    itself is unstable and nothing else in this report could be trusted.
    """
    label_of = {r["sample_id"]: r["label"] for r in rows_a}
    manip_of = {r["sample_id"]: r["manipulation_type"] for r in rows_a}
    shared = sorted(set(values_a) & set(values_b))

    out = {}
    for name in NUMERIC:
        pairs = [(sid, float(values_b[sid][name]) - float(values_a[sid][name]))
                 for sid in shared
                 if name in values_a[sid] and name in values_b[sid]]
        forged = [d for sid, d in pairs if label_of[sid] == 1]
        genuine = [d for sid, d in pairs if label_of[sid] == 0]
        by_manip = collections.defaultdict(list)
        for sid, d in pairs:
            by_manip[manip_of[sid]].append(d)

        out[name] = {
            "n_pairs": len(pairs),
            "forged": describe(forged),
            "genuine": describe(genuine),
            "genuine_all_zero": all(d == 0.0 for d in genuine),
            "genuine_max_abs_delta": max((abs(d) for d in genuine), default=0.0),
            "forged_moved_fraction": (
                sum(1 for d in forged if d != 0.0) / float(len(forged))
                if forged else None),
            "by_manipulation": {m: describe(v) for m, v in sorted(by_manip.items())},
        }
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default=os.path.join(
        RESULTS_DIR, "realism_pilot_comparison.json"))
    args = ap.parse_args(argv)

    print("SecureCertify - Phase 2F tamper-capture realism pilot")
    print("  schema         : v%s %s..."
          % (S.FEATURE_SCHEMA_VERSION, S.schema_fingerprint()[:16]))

    extracted = {}
    for name, spec in ARMS.items():
        rows, values, notes, errors = extract_arm(name, spec)
        extracted[name] = {"rows": rows, "values": values, "notes": notes,
                           "errors": errors, "spec": spec}

    control, realism = extracted["control"], extracted["realism"]

    # --- determinism -------------------------------------------------------
    print("  re-extracting %d realism samples for determinism..."
          % DETERMINISM_SAMPLE)
    records = SM.ground_truth(realism["rows"])
    drift = []
    for row in realism["rows"][:DETERMINISM_SAMPLE]:
        sid = row["sample_id"]
        if sid not in realism["values"]:
            continue
        again = F.extract(SM.build_request(row, records[sid], None,
                                           ARMS["realism"]["images"]))
        for name in I.IMAGE_FORENSIC_FEATURES:
            if realism["values"][sid].get(name, "<m>") != again.get(name, "<m>"):
                drift.append({"sample_id": sid, "feature": name})

    # --- statistics --------------------------------------------------------
    stats = {name: arm_statistics(arm["rows"], arm["values"])
             for name, arm in extracted.items()}
    deltas = paired_deltas(control["rows"], control["values"], realism["values"])

    # --- shortcuts, leakage, duplicates ------------------------------------
    def groupings(rows):
        label, manip, template, profile, split = {}, {}, {}, {}, {}
        for r in rows:
            sid = r["sample_id"]
            label[sid] = r["label"]
            manip[sid] = r["manipulation_type"]
            template[sid] = r["template_id"]
            split[sid] = r["split"]
            try:
                params = json.loads(r.get("generator_params") or "{}")
            except ValueError:
                params = {}
            profile[sid] = params.get("capture_profile")
        return {"label": label, "manipulation_type": manip,
                "template_id": template, "capture_profile": profile}

    shortcuts = {name: shortcut_scan(arm["values"], groupings(arm["rows"]))
                 for name, arm in extracted.items()}

    def leakage(rows):
        spanning = collections.defaultdict(set)
        for key in ("source_id", "source_sha256", "sample_sha256", "template_id"):
            seen = collections.defaultdict(set)
            for r in rows:
                if r.get(key) is not None:
                    seen[r[key]].add(r["split"])
            for k, v in seen.items():
                if len(v) > 1:
                    spanning[key].add(k)
        by_id = {r["sample_id"]: r for r in rows}
        mismatch = [r["sample_id"] for r in rows
                    if r.get("parent_sample_id") in by_id
                    and by_id[r["parent_sample_id"]]["split"] != r["split"]]
        hashes = collections.Counter(r["sample_sha256"] for r in rows)
        return {
            "spanning_splits": {k: sorted(v)[:5] for k, v in spanning.items()},
            "child_parent_split_mismatch": mismatch,
            "duplicate_content_hashes": {h: c for h, c in hashes.items() if c > 1},
            "clean": (not spanning and not mismatch
                      and not [c for c in hashes.values() if c > 1]),
        }

    leaks = {name: leakage(arm["rows"]) for name, arm in extracted.items()}

    # --- verdict -----------------------------------------------------------
    #
    # Did the local capture make any feature separate the classes materially
    # better than it did without it? That, and only that, is the experiment.
    improvements = []
    for name in NUMERIC:
        before = stats["control"][name].get("forged_minus_genuine_cohens_d")
        after = stats["realism"][name].get("forged_minus_genuine_cohens_d")
        if before is None or after is None:
            continue
        improvements.append({
            "feature": name,
            "control_d": before,
            "realism_d": after,
            "abs_gain": abs(after) - abs(before),
            "material": abs(after) >= MATERIAL_EFFECT,
        })
    improvements.sort(key=lambda e: -abs(e["realism_d"]))
    material = [e for e in improvements if e["material"]]

    per_manip_gain = []
    for name in NUMERIC:
        cb = stats["control"][name].get("by_manipulation", {})
        rb = stats["realism"][name].get("by_manipulation", {})
        for m in sorted(set(cb) | set(rb)):
            if m in ("none",):
                continue
            before = (cb.get(m) or {}).get("cohens_d_vs_none")
            after = (rb.get(m) or {}).get("cohens_d_vs_none")
            if before is None or after is None:
                continue
            per_manip_gain.append({
                "feature": name, "manipulation": m,
                "control_d": before, "realism_d": after,
                "abs_gain": abs(after) - abs(before),
            })
    per_manip_gain.sort(key=lambda e: -abs(e["realism_d"]))

    report = {
        "report_version": "1.0.0",
        "generated_at_utc": _now(),
        "purpose": ("Phase 2F: does giving a tampered region its own capture "
                    "history create image-forensics signal? No model trained."),
        "identity": {
            "feature_schema_version": S.FEATURE_SCHEMA_VERSION,
            "feature_schema_fingerprint": S.schema_fingerprint(),
            "image_forensic_features": list(I.IMAGE_FORENSIC_FEATURES),
            "material_effect_threshold": MATERIAL_EFFECT,
        },
        "arms": {
            name: {
                "manifest": os.path.relpath(arm["spec"]["manifest"], ML_DIR),
                "images": os.path.relpath(arm["spec"]["images"], ML_DIR),
                "realism_mode": arm["spec"]["realism"],
                "samples": len(arm["rows"]),
                "extracted": len(arm["values"]),
                "extraction_errors": arm["errors"],
                "genuine": sum(1 for r in arm["rows"] if r["label"] == 0),
                "forged": sum(1 for r in arm["rows"] if r["label"] == 1),
                "splits": dict(collections.Counter(r["split"] for r in arm["rows"])),
                "templates": len({r["template_id"] for r in arm["rows"]}),
            }
            for name, arm in extracted.items()
        },
        "pairing": {
            "shared_sample_ids": len(set(control["values"]) & set(realism["values"])),
            "genuine_bytes_identical": all(
                a["sample_sha256"] == b["sample_sha256"]
                for a, b in zip(sorted(control["rows"], key=lambda r: r["sample_id"]),
                                sorted(realism["rows"], key=lambda r: r["sample_id"]))
                if a["label"] == 0),
            "forged_bytes_differ": all(
                a["sample_sha256"] != b["sample_sha256"]
                for a, b in zip(sorted(control["rows"], key=lambda r: r["sample_id"]),
                                sorted(realism["rows"], key=lambda r: r["sample_id"]))
                if a["label"] == 1),
        },
        "per_feature": stats,
        "paired_deltas": deltas,
        "shortcut_findings": shortcuts,
        "leakage": leaks,
        "determinism_failures": drift,
        "determinism_samples_checked": DETERMINISM_SAMPLE,
        "class_separation_change": improvements,
        "per_manipulation_change": per_manip_gain[:40],
        "verdict": {
            "features_with_material_separation": [e["feature"] for e in material],
            "material_count": len(material),
            "best_feature": improvements[0] if improvements else None,
            "signal_created": bool(material),
        },
        "caveats": [
            "1,000 samples per arm: roughly 50 per manipulation class, so a "
            "per-manipulation effect size carries real sampling noise.",
            "The arms are paired by construction; the genuine half is "
            "byte-identical and serves as a null.",
            "Effect sizes describe this generator, not real forgeries.",
            "No model was trained, tuned or scored in this phase.",
        ],
    }

    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(report, fh, indent=1)
        fh.write("\n")

    # --- printed summary ---------------------------------------------------
    print("")
    print("  genuine half is byte-identical across arms: %s"
          % report["pairing"]["genuine_bytes_identical"])
    print("  forged half differs in every sample        : %s"
          % report["pairing"]["forged_bytes_differ"])
    print("  determinism failures                       : %d" % len(drift))
    for name in ("control", "realism"):
        print("  %-8s extraction errors / leakage clean : %d / %s"
              % (name, len(extracted[name]["errors"]), leaks[name]["clean"]))

    print("")
    print("  genuine-vs-forged separation, control -> realism:")
    print("  %-30s %10s %10s %10s %s"
          % ("feature", "control d", "realism d", "gain", "material"))
    for e in improvements:
        print("  %-30s %10.3f %10.3f %+10.3f %s"
              % (e["feature"], e["control_d"], e["realism_d"], e["abs_gain"],
                 "YES" if e["material"] else ""))

    print("")
    print("  paired deltas on the forged half (realism - control):")
    print("  %-30s %10s %12s %12s" % ("feature", "moved", "mean delta", "genuine null"))
    for name in NUMERIC:
        d = deltas[name]
        moved = d["forged_moved_fraction"]
        mean = d["forged"].get("mean")
        print("  %-30s %10s %12s %12s"
              % (name,
                 "-" if moved is None else "%.1f%%" % (moved * 100),
                 "-" if mean is None else "%+.5f" % mean,
                 "ok" if d["genuine_all_zero"] else "BROKEN"))

    print("")
    print("  strongest per-manipulation effects in the realism arm:")
    print("  %-28s %-24s %10s %10s" % ("feature", "manipulation", "control", "realism"))
    for e in per_manip_gain[:12]:
        print("  %-28s %-24s %10.3f %10.3f"
              % (e["feature"], e["manipulation"], e["control_d"], e["realism_d"]))

    print("")
    for name in ("control", "realism"):
        print("  shortcut findings (%s): %d" % (name, len(shortcuts[name])))
        for f in shortcuts[name][:6]:
            print("    %-28s %-18s %-22s gap=%.4f"
                  % (f["feature"], f["grouping"], f["group"][:22], f["gap"]))

    print("")
    print("  VERDICT: %d feature(s) reach |d| >= %.2f on genuine-vs-forged"
          % (len(material), MATERIAL_EFFECT))
    print("  signal created: %s" % report["verdict"]["signal_created"])
    print("\n  wrote %s" % args.out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
