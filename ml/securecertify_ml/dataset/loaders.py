"""Dataset loading and inspection.

Read-only. Every function here opens files in binary read mode and nothing
writes into `ml/data/raw/`. An acquired archive stays byte-identical to what
was downloaded, which is the only way its recorded checksum stays meaningful.

Archives are inspected *in place* with `zipfile` rather than extracted. That
keeps the raw tree immutable, avoids doubling disk usage, and still yields
every name, size, CRC and content hash needed for a quality report.

Three rules are enforced rather than documented:

  * NO PROVENANCE, NO USE. `require_provenance()` refuses a dataset directory
    that does not record where the data came from and under what licence.
    The manifest's `license` field is required downstream, so an
    undocumented corpus cannot produce valid rows anyway - this fails earlier
    and more clearly.
  * NO INVENTED LABELS. A classifier that cannot determine genuine-vs-forged
    for a path returns None, and the sample is counted as UNCLASSIFIED. It is
    never defaulted to genuine.
  * NO SILENT ALTERATION. There is no write path. Not "we try not to" - the
    module contains no code that opens a raw file for writing.
"""

from __future__ import annotations

import hashlib
import io
import os
import zipfile

# Formats worth inspecting. Anything else is counted and reported, not
# silently dropped - an unexpected format in a corpus is information.
IMAGE_EXTENSIONS = frozenset({".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".gif", ".webp"})
DOCUMENT_EXTENSIONS = frozenset({".pdf"})

PROVENANCE_FILENAME = "SOURCE.md"
LICENSE_FILENAMES = ("LICENSE", "LICENSE.txt", "LICENSE.md", "LICENCE", "LICENCE.txt")

# Keys SOURCE.md must define before a corpus may be used.
REQUIRED_PROVENANCE_KEYS = ("dataset_name", "license", "source_url", "retrieved_at")


class ProvenanceError(Exception):
    """A dataset directory lacks the documentation required to use it."""


# --- provenance -----------------------------------------------------------

def read_provenance(dataset_dir: str) -> dict:
    """Parse `SOURCE.md`'s leading `key: value` block. Missing file -> {}.

    Deliberately a trivial format. A dataset record that needs a parser is a
    dataset record nobody updates.
    """
    path = os.path.join(dataset_dir, PROVENANCE_FILENAME)
    if not os.path.isfile(path):
        return {}
    meta = {}
    with io.open(path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("---"):
                break
            if ":" in line:
                key, _, value = line.partition(":")
                key = key.strip().lower().replace(" ", "_")
                if key and value.strip():
                    meta[key] = value.strip()
    return meta


def license_files(dataset_dir: str):
    """Licence documents preserved alongside the data."""
    return [n for n in LICENSE_FILENAMES if os.path.isfile(os.path.join(dataset_dir, n))]


def require_provenance(dataset_dir: str) -> dict:
    """Return provenance, or raise. No provenance, no use.

    Checked before any sample is read, so an undocumented corpus fails loudly
    at the start rather than producing manifest rows that fail validation
    later for a less obvious reason.
    """
    if not os.path.isdir(dataset_dir):
        raise ProvenanceError("no such dataset directory: %s" % dataset_dir)
    meta = read_provenance(dataset_dir)
    if not meta:
        raise ProvenanceError(
            "%s has no %s; record the source and licence before using it"
            % (dataset_dir, PROVENANCE_FILENAME)
        )
    missing = [k for k in REQUIRED_PROVENANCE_KEYS if not meta.get(k)]
    if missing:
        raise ProvenanceError(
            "%s/%s is missing required key(s): %s"
            % (dataset_dir, PROVENANCE_FILENAME, ", ".join(missing))
        )
    return meta


# --- hashing (read-only) --------------------------------------------------

def sha256_file(path: str, chunk_size: int = 1024 * 1024) -> str:
    with open(path, "rb") as fh:
        digest = hashlib.sha256()
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sha256_stream(fh, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    for chunk in iter(lambda: fh.read(chunk_size), b""):
        digest.update(chunk)
    return digest.hexdigest()


# --- optional image probing ------------------------------------------------

def _pillow():
    try:
        from PIL import Image
        return Image
    except ImportError:
        return None


def probe_image(data: bytes):
    """Return (width, height, mode) or None.

    Uses Pillow only to read the header; the bytes are never re-encoded or
    written back. Returns None when Pillow is absent or the file will not
    decode - a corrupt sample is reported, not repaired.
    """
    Image = _pillow()
    if Image is None:
        return None
    try:
        with Image.open(io.BytesIO(data)) as img:
            return (img.width, img.height, img.mode)
    except Exception:
        return None


# --- scanning --------------------------------------------------------------

def _category(name: str) -> str:
    ext = os.path.splitext(name)[1].lower()
    if ext in IMAGE_EXTENSIONS:
        return "image"
    if ext in DOCUMENT_EXTENSIONS:
        return "document"
    return "other"


def verify_archive(archive_path: str) -> dict:
    """Check a zip's internal consistency: structure plus every entry's CRC.

    Matters for a resumed download. A transfer that restarts mid-file can
    append at the wrong offset and produce an archive that opens fine and is
    silently corrupt in the middle. The stored CRC-32 of each entry catches
    exactly that, and needs no published reference hash to do it.

    Returns {"ok", "entries", "first_bad", "error"}. Read-only.
    """
    result = {"ok": False, "entries": 0, "first_bad": None, "error": None}
    try:
        with zipfile.ZipFile(archive_path, "r") as zf:
            result["entries"] = len(zf.infolist())
            bad = zf.testzip()          # None when every CRC matches
            result["first_bad"] = bad
            result["ok"] = bad is None
    except Exception as exc:
        result["error"] = "%s: %s" % (type(exc).__name__, exc)
    return result


def scan_archive(archive_path: str, classify=None, probe: bool = True,
                 probe_limit: int = 400) -> dict:
    """Inspect a .zip in place. The archive is never extracted or modified.

    `classify(member_name) -> dict | None` supplies label / manipulation_type /
    template_id / source_id for a member. Returning None marks the sample
    UNCLASSIFIED; it is never assumed genuine.

    `probe_limit` caps how many images are decoded for dimensions, because
    decoding tens of thousands of files is slow and dimension statistics
    converge long before that. The cap is reported in the result.
    """
    result = {
        "container": os.path.basename(archive_path),
        "container_sha256": sha256_file(archive_path),
        "container_bytes": os.path.getsize(archive_path),
        "total_entries": 0,
        "files": 0,
        "directories": 0,
        "by_extension": {},
        "by_category": {"image": 0, "document": 0, "other": 0},
        "unreadable": 0,
        "unreadable_names": [],
        "content_hashes": {},      # sha256 -> [member names]
        "dimensions": {},          # "WxH" -> count
        "modes": {},
        "probed": 0,
        "probe_limit": probe_limit,
        "classified": {},          # bucket -> count
        "unclassified": 0,
        "samples": [],             # per-file records
    }

    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        result["total_entries"] = len(infos)

        for info in infos:
            if info.is_dir():
                result["directories"] += 1
                continue
            result["files"] += 1

            name = info.filename
            ext = os.path.splitext(name)[1].lower() or "(none)"
            result["by_extension"][ext] = result["by_extension"].get(ext, 0) + 1
            category = _category(name)
            result["by_category"][category] += 1

            record = {
                "name": name,
                "bytes": info.file_size,
                "crc32": "%08x" % info.CRC,
                "category": category,
                "sha256": None,
                "width": None,
                "height": None,
                "mode": None,
            }

            try:
                with zf.open(info, "r") as fh:
                    data = fh.read()
            except Exception:
                result["unreadable"] += 1
                if len(result["unreadable_names"]) < 25:
                    result["unreadable_names"].append(name)
                result["samples"].append(record)
                continue

            digest = hashlib.sha256(data).hexdigest()
            record["sha256"] = digest
            result["content_hashes"].setdefault(digest, []).append(name)

            if probe and category == "image" and result["probed"] < probe_limit:
                probed = probe_image(data)
                result["probed"] += 1
                if probed is None:
                    result["unreadable"] += 1
                    if len(result["unreadable_names"]) < 25:
                        result["unreadable_names"].append(name)
                else:
                    width, height, mode = probed
                    record["width"], record["height"], record["mode"] = width, height, mode
                    key = "%dx%d" % (width, height)
                    result["dimensions"][key] = result["dimensions"].get(key, 0) + 1
                    result["modes"][mode] = result["modes"].get(mode, 0) + 1

            if classify is not None and category == "image":
                verdict = classify(name)
                if verdict is None:
                    result["unclassified"] += 1
                else:
                    record.update(verdict)
                    bucket = verdict.get("manipulation_type", "unknown")
                    result["classified"][bucket] = result["classified"].get(bucket, 0) + 1

            result["samples"].append(record)

    duplicate_groups = {h: n for h, n in result["content_hashes"].items() if len(n) > 1}
    result["duplicate_groups"] = len(duplicate_groups)
    result["duplicate_files"] = sum(len(n) - 1 for n in duplicate_groups.values())
    result["distinct_contents"] = len(result["content_hashes"])
    return result


def scan_directory(dataset_dir: str, classify=None, probe: bool = True,
                   probe_limit: int = 400) -> dict:
    """Same contract as scan_archive, for an unpacked directory tree."""
    result = {
        "container": dataset_dir,
        "container_sha256": None,
        "container_bytes": 0,
        "total_entries": 0,
        "files": 0,
        "directories": 0,
        "by_extension": {},
        "by_category": {"image": 0, "document": 0, "other": 0},
        "unreadable": 0,
        "unreadable_names": [],
        "content_hashes": {},
        "dimensions": {},
        "modes": {},
        "probed": 0,
        "probe_limit": probe_limit,
        "classified": {},
        "unclassified": 0,
        "samples": [],
    }

    for base, dirs, names in os.walk(dataset_dir):
        result["directories"] += len(dirs)
        for name in sorted(names):
            path = os.path.join(base, name)
            rel = os.path.relpath(path, dataset_dir).replace(os.sep, "/")
            result["files"] += 1
            result["total_entries"] += 1

            ext = os.path.splitext(name)[1].lower() or "(none)"
            result["by_extension"][ext] = result["by_extension"].get(ext, 0) + 1
            category = _category(name)
            result["by_category"][category] += 1
            size = os.path.getsize(path)
            result["container_bytes"] += size

            record = {"name": rel, "bytes": size, "crc32": None, "category": category,
                      "sha256": None, "width": None, "height": None, "mode": None}
            try:
                with open(path, "rb") as fh:
                    data = fh.read()
            except Exception:
                result["unreadable"] += 1
                if len(result["unreadable_names"]) < 25:
                    result["unreadable_names"].append(rel)
                result["samples"].append(record)
                continue

            digest = hashlib.sha256(data).hexdigest()
            record["sha256"] = digest
            result["content_hashes"].setdefault(digest, []).append(rel)

            if probe and category == "image" and result["probed"] < probe_limit:
                probed = probe_image(data)
                result["probed"] += 1
                if probed is None:
                    result["unreadable"] += 1
                else:
                    width, height, mode = probed
                    record["width"], record["height"], record["mode"] = width, height, mode
                    key = "%dx%d" % (width, height)
                    result["dimensions"][key] = result["dimensions"].get(key, 0) + 1
                    result["modes"][mode] = result["modes"].get(mode, 0) + 1

            if classify is not None and category == "image":
                verdict = classify(rel)
                if verdict is None:
                    result["unclassified"] += 1
                else:
                    record.update(verdict)
                    bucket = verdict.get("manipulation_type", "unknown")
                    result["classified"][bucket] = result["classified"].get(bucket, 0) + 1

            result["samples"].append(record)

    duplicate_groups = {h: n for h, n in result["content_hashes"].items() if len(n) > 1}
    result["duplicate_groups"] = len(duplicate_groups)
    result["duplicate_files"] = sum(len(n) - 1 for n in duplicate_groups.values())
    result["distinct_contents"] = len(result["content_hashes"])
    return result


# --- manifest rows ---------------------------------------------------------

def to_manifest_rows(scan: dict, provenance: dict, document_type: str = "other",
                     split_ratios=(0.6, 0.2, 0.2), unseen_templates=()):
    """Turn classified scan records into Phase 1D manifest rows.

    Only samples the classifier actually resolved become rows. An unclassified
    sample is skipped and counted, never emitted with a guessed label - a
    fabricated label is worse than a missing one, because it trains silently.

    Returns (rows, skipped, orphaned).
    """
    from .manifest import sample_id_for, split_for

    license_name = provenance.get("license")
    if not license_name:
        raise ProvenanceError("provenance has no licence; refusing to emit manifest rows")
    dataset_name = provenance.get("dataset_name") or "unknown"
    source_url = provenance.get("source_url", "")

    usable, orphaned = [], []
    skipped = 0
    for record in scan["samples"]:
        if record.get("category") != "image" or record.get("label") is None:
            skipped += 1
            continue
        usable.append(record)

    # Two passes, because a derived sample must point at its parent's id and
    # that id is not known until the originals have been emitted.
    #
    # Sorted by name so the variant index - and therefore every sample_id - is
    # a function of the data alone, not of the order the archive happened to
    # store entries in. Re-running on the same corpus reproduces the same ids.
    usable.sort(key=lambda r: r["name"])

    rows = []
    parent_of_source = {}
    variant_counter = {}

    def emit(record, parent_sample_id):
        template_id = record.get("template_id") or "unknown"
        source_id = record.get("source_id") or record["name"]
        manipulation = record.get("manipulation_type", "none")

        # One source can carry several forgeries of the same kind, so the
        # (source, manipulation) pair alone does not identify a sample. The
        # variant index disambiguates them and keeps the id deterministic.
        key = (source_id, manipulation)
        variant_index = variant_counter.get(key, 0)
        variant_counter[key] = variant_index + 1

        row = {
            "sample_id": sample_id_for(source_id, manipulation, variant_index, None),
            "source_id": source_id,
            "source_sha256": record.get("source_sha256") or record["sha256"],
            "sample_sha256": record["sha256"],
            "dataset_name": dataset_name,
            "document_type": document_type,
            "label": record["label"],
            "manipulation_type": manipulation,
            "tamper_severity": record.get("tamper_severity",
                                          "none" if record["label"] == 0 else "moderate"),
            "template_id": template_id,
            "parent_sample_id": parent_sample_id,
            # A pure function of template_id, so a child necessarily lands in
            # its parent's split - leakage is prevented by construction.
            "split": split_for(template_id, split_ratios,
                               unseen_templates=unseen_templates),
            "license": license_name,
            "provenance": "%s (%s)" % (source_url, scan["container"]),
        }
        rows.append(row)
        return row["sample_id"]

    originals = [r for r in usable if r.get("is_original") or r.get("label") == 0]
    derived = [r for r in usable if not (r.get("is_original") or r.get("label") == 0)]

    for record in originals:
        sample_id = emit(record, None)
        parent_of_source[record.get("source_id")] = sample_id

    for record in derived:
        # The corpus records which genuine file each forgery came from, so the
        # link is real lineage rather than a filename guess. A forgery whose
        # parent is not present is skipped: claiming it is an original would
        # mislabel it, and inventing a parent would be worse.
        parent_sample_id = parent_of_source.get(record.get("source_id"))
        if parent_sample_id is None:
            orphaned.append(record["name"])
            continue
        emit(record, parent_sample_id)

    return rows, skipped, orphaned
