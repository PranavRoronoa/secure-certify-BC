#!/usr/bin/env python
"""Inspect acquired datasets and emit the quality report.

Read-only. Nothing in ml/data/raw/ is written, extracted, or modified: archives
are inspected in place, so every recorded checksum stays meaningful.

    python ml/inspect_datasets.py            # inspect everything under raw/
    python ml/inspect_datasets.py sidtd      # one corpus

Writes ml/data/manifests/quality_report.json (machine-readable) and
quality_report.md (human-readable). Both are gitignored - they describe data
that is itself never committed.

A corpus with no SOURCE.md is REJECTED, not skipped. A corpus whose SOURCE.md
says PENDING is reported as PENDING with the blocker, so the reason it is
absent stays visible instead of looking like an oversight.
"""

from __future__ import annotations

import io
import json
import os
import sys
import zipfile
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from securecertify_ml import dataset as D  # noqa: E402
from securecertify_ml.dataset import loaders  # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
RAW_DIR = os.path.join(ML_DIR, "data", "raw")
MANIFEST_DIR = os.path.join(ML_DIR, "data", "manifests")

UNKNOWN = "UNKNOWN"


def _top_n(counter: dict, n=10):
    return dict(sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:n])


def inspect_sidtd(dataset_dir, provenance, archive):
    """SIDTD: annotations give lineage and manipulation, so nothing is guessed."""
    with zipfile.ZipFile(archive, "r") as zf:
        index, ann_stats = D.sidtd.build_index(zf)

        # Hash the genuine images first so each forgery can carry its parent's
        # content hash - the field the duplicate-across-splits check relies on.
        real_hashes = {}
        for name in zf.namelist():
            if name.startswith(D.sidtd.IMAGES_REAL_PREFIX) and name.endswith(".jpg"):
                with zf.open(name, "r") as fh:
                    import hashlib
                    real_hashes[os.path.basename(name)] = hashlib.sha256(fh.read()).hexdigest()

    classify = D.sidtd.make_classifier(index, real_hashes)
    scan = loaders.scan_archive(archive, classify=classify, probe=True, probe_limit=400)
    scan["annotations"] = ann_stats
    scan["unmapped_manipulations"] = dict(classify.unmapped)
    return scan


INSPECTORS = {"sidtd": inspect_sidtd}


def build_report(only=None):
    datasets = []
    for name in sorted(os.listdir(RAW_DIR)):
        dataset_dir = os.path.join(RAW_DIR, name)
        if not os.path.isdir(dataset_dir):
            continue
        if only and name not in only:
            continue

        entry = {
            "dataset": name,
            "status": UNKNOWN,
            "license": UNKNOWN,
            "provenance": UNKNOWN,
            "license_files_preserved": loaders.license_files(dataset_dir),
            "total_samples_discovered": UNKNOWN,
            "genuine_samples": UNKNOWN,
            "forged_samples": UNKNOWN,
            "manipulation_categories": UNKNOWN,
            "image_formats": UNKNOWN,
            "dimensions": UNKNOWN,
            "duplicate_count": UNKNOWN,
            "unreadable_count": UNKNOWN,
            "usable_samples": UNKNOWN,
        }

        try:
            meta = loaders.require_provenance(dataset_dir)
        except loaders.ProvenanceError as exc:
            entry["status"] = "REJECTED"
            entry["reason"] = str(exc)
            datasets.append(entry)
            continue

        entry["license"] = meta.get("license", UNKNOWN)
        entry["provenance"] = meta.get("source_url", UNKNOWN)
        entry["document_type"] = meta.get("document_type", "other")
        entry["paper"] = meta.get("paper")
        declared = (meta.get("status") or "").upper()

        archives = [
            os.path.join(dataset_dir, f)
            for f in sorted(os.listdir(dataset_dir))
            if f.lower().endswith(".zip")
        ]

        if declared == "PENDING" or not archives:
            entry["status"] = "PENDING"
            entry["reason"] = meta.get("blocker", "not acquired")
            entry["total_samples_discovered"] = 0
            datasets.append(entry)
            continue

        archive = archives[0]

        # A resumed download can append at the wrong offset and leave an
        # archive that opens fine but is corrupt inside. Every entry's stored
        # CRC-32 catches that without needing a published reference hash.
        integrity = loaders.verify_archive(archive)
        entry["archive_integrity"] = integrity
        if not integrity["ok"]:
            entry["status"] = "REJECTED"
            entry["reason"] = ("archive failed CRC verification: %s"
                               % (integrity["error"] or integrity["first_bad"]))
            entry["archive"] = os.path.basename(archive)
            datasets.append(entry)
            continue

        inspector = INSPECTORS.get(name)
        scan = inspector(dataset_dir, meta, archive) if inspector else \
            loaders.scan_archive(archive, probe=True)

        images = scan["by_category"]["image"]
        classified = scan.get("classified", {})
        genuine = classified.get("none", 0) + classified.get("benign_recompression", 0)
        forged = sum(v for k, v in classified.items()
                     if k not in ("none", "benign_recompression"))

        entry.update(
            {
                "status": "READY" if scan["unreadable"] == 0 and scan.get("unclassified", 0) == 0
                          else "PARTIAL",
                "archive": os.path.basename(archive),
                "archive_sha256": scan["container_sha256"],
                "archive_bytes": scan["container_bytes"],
                "total_samples_discovered": images,
                "total_files_in_archive": scan["files"],
                "genuine_samples": genuine if classified else UNKNOWN,
                "forged_samples": forged if classified else UNKNOWN,
                "manipulation_categories": classified or UNKNOWN,
                "unmapped_manipulations": scan.get("unmapped_manipulations", {}),
                "image_formats": _top_n(scan["by_extension"]),
                "dimensions": _top_n(scan["dimensions"]) if scan["dimensions"] else UNKNOWN,
                "dimensions_note": "sampled from the first %d images decoded"
                                   % scan["probed"] if scan["probed"] else UNKNOWN,
                "colour_modes": scan["modes"] or UNKNOWN,
                "distinct_contents": scan["distinct_contents"],
                "duplicate_count": scan["duplicate_files"],
                "duplicate_groups": scan["duplicate_groups"],
                "unreadable_count": scan["unreadable"],
                "unclassified_count": scan.get("unclassified", 0),
                "usable_samples": images - scan["unreadable"] - scan.get("unclassified", 0),
                "annotations": scan.get("annotations"),
            }
        )
        entry["_scan"] = scan
        datasets.append(entry)

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "manifest_schema_version": D.MANIFEST_SCHEMA_VERSION,
        "manifest_schema_fingerprint": D.manifest_fingerprint(),
        "datasets": datasets,
    }


def render_markdown(report):
    out = io.StringIO()
    w = out.write
    w("# Dataset quality report\n\n")
    w("Generated %s · manifest schema %s (`%s`)\n\n"
      % (report["generated_at"], report["manifest_schema_version"],
         report["manifest_schema_fingerprint"][:16]))
    w("Read-only inspection. No file in `ml/data/raw/` was modified or extracted.\n\n")

    w("| Dataset | Status | Samples | Genuine | Forged | Dupes | Unreadable | Usable | Licence |\n")
    w("|---|---|---|---|---|---|---|---|---|\n")
    for d in report["datasets"]:
        w("| %s | **%s** | %s | %s | %s | %s | %s | %s | %s |\n" % (
            d["dataset"], d["status"], d["total_samples_discovered"],
            d["genuine_samples"], d["forged_samples"], d["duplicate_count"],
            d["unreadable_count"], d["usable_samples"], d["license"]))
    w("\n")

    for d in report["datasets"]:
        w("## %s — %s\n\n" % (d["dataset"], d["status"]))
        w("- **Licence:** %s\n" % d["license"])
        w("- **Provenance:** %s\n" % d["provenance"])
        if d.get("paper"):
            w("- **Paper:** %s\n" % d["paper"])
        if d["license_files_preserved"]:
            w("- **Licence text preserved:** %s\n" % ", ".join(d["license_files_preserved"]))
        if d.get("reason"):
            w("- **Blocker:** %s\n" % d["reason"])
        if d.get("archive"):
            w("- **Archive:** `%s` — %d bytes\n" % (d["archive"], d["archive_bytes"]))
            w("- **SHA-256:** `%s`\n" % d["archive_sha256"])
        if isinstance(d.get("manipulation_categories"), dict):
            w("- **Manipulation categories:**\n")
            for k, v in sorted(d["manipulation_categories"].items(), key=lambda kv: -kv[1]):
                w("  - `%s`: %d\n" % (k, v))
            if d.get("unmapped_manipulations"):
                w("- **Unmapped (reported, not guessed):** %s\n" % d["unmapped_manipulations"])
        if isinstance(d.get("image_formats"), dict):
            w("- **Formats:** %s\n" % ", ".join("%s %d" % kv for kv in d["image_formats"].items()))
        if isinstance(d.get("dimensions"), dict):
            w("- **Dimensions** (%s): %s\n"
              % (d.get("dimensions_note"),
                 ", ".join("%s ×%d" % kv for kv in d["dimensions"].items())))
        if isinstance(d.get("colour_modes"), dict):
            w("- **Colour modes:** %s\n" % d["colour_modes"])
        if d.get("annotations"):
            w("- **Annotations:** %s\n" % d["annotations"])
        w("\n")
    return out.getvalue()


def main(argv):
    only = set(a for a in argv if not a.startswith("-")) or None
    report = build_report(only)

    os.makedirs(MANIFEST_DIR, exist_ok=True)
    slim = json.loads(json.dumps(report, default=str))
    for d in slim["datasets"]:
        d.pop("_scan", None)

    json_path = os.path.join(MANIFEST_DIR, "quality_report.json")
    with io.open(json_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(slim, fh, indent=2, sort_keys=False)
        fh.write("\n")

    md_path = os.path.join(MANIFEST_DIR, "quality_report.md")
    with io.open(md_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(render_markdown(slim))

    print(render_markdown(slim))
    print("wrote %s" % json_path)
    print("wrote %s" % md_path)

    # Emit and validate manifest rows for every READY/PARTIAL corpus.
    for d in report["datasets"]:
        scan = d.get("_scan")
        if not scan:
            continue
        provenance = {
            "dataset_name": d["dataset"],
            "license": d["license"],
            "source_url": d["provenance"],
        }
        rows, skipped, orphaned = loaders.to_manifest_rows(
            scan, provenance, document_type=d.get("document_type", "other")
        )
        print("\n[%s] %d manifest rows built, %d non-image entries skipped, %d orphaned"
              % (d["dataset"], len(rows), skipped, len(orphaned)))
        if orphaned:
            print("  orphaned (parent not in corpus, not relabelled): %s%s"
                  % (", ".join(orphaned[:5]), " ..." if len(orphaned) > 5 else ""))
        problems = D.validate_manifest(rows)
        if problems:
            print("  manifest validation: %d problem(s)" % len(problems))
            for p in problems[:10]:
                print("   -", p)
        else:
            print("  manifest validation: PASSED")

        rows_path = os.path.join(MANIFEST_DIR, "%s.manifest.json" % d["dataset"])
        with io.open(rows_path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(rows, fh, indent=1)
            fh.write("\n")
        print("  wrote %s" % rows_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
