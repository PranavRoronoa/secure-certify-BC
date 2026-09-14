#!/usr/bin/env python
"""Build the deterministic pixel cache the visual model trains and scores on.

    import visual_corpus as VC
    cache = VC.ensure_cache()
    train = VC.split_view(cache, "train")

WHY A CACHE AND NOT A DATALOADER
--------------------------------
Decoding and resizing 6,000 certificates costs about 150 seconds. Doing it once
and storing the exact uint8 pixels has three properties a per-epoch transform
does not:

  * The pixels are HASHABLE. The cache's SHA-256 goes into the artifact, so the
    claim "training and evaluation saw identical preprocessing" is checkable
    rather than asserted.
  * Preprocessing cannot drift between epochs, between train and eval, or
    between this script and the scorer - there is one array and everything
    reads it.
  * Epochs stop paying for JPEG/PNG decode, which on CPU is a third of the
    step time.

The cost is 903 MB on disk under ml/data/processed, which is gitignored.

WHAT THIS MODULE DELIBERATELY WITHHOLDS
---------------------------------------
It returns pixels and labels. It does NOT return sample ids, template ids,
hashes or paths to anything that trains. Row metadata is available for
REPORTING through `split_view(...)["rows"]`, and the trainer only ever touches
`X` and `y`. That separation is the whole point: the network must not be able
to recover the label from anything but the page.

The images sit in ONE flat directory named by opaque sample id - there is no
per-class subdirectory, and no label appears in any filename. `leakage_report`
checks that rather than trusting it.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import smoke_test as SM                                        # noqa: E402
from securecertify_ml import visual as VIS                     # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))

DEFAULT_MANIFEST = os.path.join(ML_DIR, "data", "manifests", "synthetic.manifest.json")
DEFAULT_IMAGES = os.path.join(ML_DIR, "data", "synthetic", "corpus6000")
CACHE_DIR = os.path.join(ML_DIR, "data", "processed")
CACHE_STEM = "visual_%d" % VIS.INPUT_SIZE

SPLITS = ("train", "val", "test", "unseen_template")

# Every token that must never appear in a filename, because a network is fed
# the file and a human reads the directory listing.
LABEL_TOKENS = ("genuine", "forged", "tamper", "fake", "real", "train", "val",
                "test", "unseen", "label", "class")


def cache_paths(stem=None):
    stem = stem or CACHE_STEM
    return (os.path.join(CACHE_DIR, stem + ".u8.npy"),
            os.path.join(CACHE_DIR, stem + ".index.json"))


def file_sha256(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


# --- leakage ---------------------------------------------------------------

def leakage_report(rows, images_dir):
    """Every way an image could reach the model twice, or reach it labelled.

    Returns a dict of findings. `clean` is True only if every check passed.
    Grouped splits make most of these true by construction; they are checked
    anyway, because "by construction" is a claim about code that has since been
    edited five times.
    """
    import collections

    by_id = {r["sample_id"]: r for r in rows}
    findings = {}

    def spanning(key):
        seen = collections.defaultdict(set)
        for r in rows:
            if r.get(key) is not None:
                seen[r[key]].add(r["split"])
        return {k: sorted(v) for k, v in seen.items() if len(v) > 1}

    for key in ("source_id", "source_sha256", "sample_sha256", "template_id"):
        findings["%s_spanning_splits" % key] = spanning(key)

    # A tampered child and its genuine parent are near-identical images. If they
    # landed in different splits the model could memorise the page in training
    # and be graded on the same page - the single most damaging image leak
    # available to this corpus.
    split_mismatch = []
    for r in rows:
        parent = r.get("parent_sample_id")
        if parent and parent in by_id and by_id[parent]["split"] != r["split"]:
            split_mismatch.append(
                {"child": r["sample_id"], "child_split": r["split"],
                 "parent": parent, "parent_split": by_id[parent]["split"]})
    findings["child_parent_split_mismatch"] = split_mismatch

    # Identical bytes under two ids would be the same picture graded twice.
    hashes = collections.Counter(r["sample_sha256"] for r in rows)
    findings["duplicate_content_hashes"] = {h: c for h, c in hashes.items() if c > 1}

    # Missing files, and files on disk that no manifest row claims.
    expected = {"%s.png" % r["sample_id"] for r in rows}
    on_disk = set(os.listdir(images_dir)) if os.path.isdir(images_dir) else set()
    findings["missing_image_files"] = sorted(expected - on_disk)[:20]
    findings["unlisted_image_files"] = sorted(on_disk - expected)[:20]

    # The label must not be recoverable from the path. One flat directory, and
    # no filename containing a label-bearing token.
    findings["image_subdirectories"] = sorted(
        name for name in on_disk
        if os.path.isdir(os.path.join(images_dir, name)))
    findings["label_bearing_filenames"] = sorted(
        name for name in list(on_disk)[:6000]
        if any(tok in name.lower() for tok in LABEL_TOKENS))[:20]

    findings["clean"] = all(not findings[k] for k in findings if k != "clean")
    findings["n_rows"] = len(rows)
    findings["checks_run"] = sorted(k for k in findings
                                    if k not in ("clean", "n_rows", "checks_run"))
    return findings


# --- the cache -------------------------------------------------------------

def build_cache(rows, images_dir=None, stem=None, verbose=True):
    """Decode every sample once, in manifest order, into a uint8 array."""
    import numpy as np

    images_dir = images_dir or DEFAULT_IMAGES
    array_path, index_path = cache_paths(stem)
    os.makedirs(CACHE_DIR, exist_ok=True)

    n = len(rows)
    size = VIS.INPUT_SIZE
    array = np.lib.format.open_memmap(
        array_path, mode="w+", dtype=np.uint8, shape=(n, size, size, 3))

    for i, row in enumerate(rows):
        path = os.path.join(images_dir, "%s.png" % row["sample_id"])
        array[i] = VIS.load_image(path)
        if verbose and (i + 1) % 1000 == 0:
            print("    decoded %d/%d" % (i + 1, n))
    array.flush()
    del array

    index = {
        "cache_version": "1.0.0",
        "input_size": size,
        "n_samples": n,
        "images_dir": os.path.relpath(images_dir, ML_DIR),
        "preprocessing": VIS.PREPROCESSING,
        "preprocessing_fingerprint": VIS.preprocessing_fingerprint(),
        # Order is the manifest's order, recorded so a row index always means
        # the same sample even if the manifest is later re-sorted.
        "sample_ids": [r["sample_id"] for r in rows],
        "labels": [int(r["label"]) for r in rows],
        "splits": [r["split"] for r in rows],
        "pixel_sha256": file_sha256(array_path),
    }
    with open(index_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(index, fh, separators=(",", ":"))
        fh.write("\n")
    return index


def ensure_cache(rows=None, manifest=None, images_dir=None, stem=None,
                 rebuild=False, verbose=True):
    """Build the cache if it is absent or stale; otherwise reuse it.

    Stale means: different sample set, different order, or a preprocessing
    definition that no longer matches. A cache built under one resize filter
    and reused under another is exactly the skew this module exists to prevent,
    so the fingerprint is compared rather than the file's timestamp.
    """
    import numpy as np

    if rows is None:
        rows = SM.load_manifest(manifest or DEFAULT_MANIFEST)
    array_path, index_path = cache_paths(stem)

    index = None
    if not rebuild and os.path.isfile(array_path) and os.path.isfile(index_path):
        try:
            with open(index_path, "r", encoding="utf-8") as fh:
                index = json.load(fh)
        except (OSError, ValueError):
            index = None
        if index is not None:
            stale = (
                index.get("preprocessing_fingerprint")
                != VIS.preprocessing_fingerprint()
                or index.get("sample_ids") != [r["sample_id"] for r in rows]
                or index.get("input_size") != VIS.INPUT_SIZE
            )
            if stale:
                if verbose:
                    print("    cache is stale; rebuilding")
                index = None

    if index is None:
        if verbose:
            print("    building pixel cache (%d images at %dpx)"
                  % (len(rows), VIS.INPUT_SIZE))
        index = build_cache(rows, images_dir=images_dir, stem=stem, verbose=verbose)
    elif verbose:
        print("    reusing pixel cache %s" % os.path.basename(array_path))

    index["array_path"] = array_path
    index["index_path"] = index_path
    index["pixels"] = np.load(array_path, mmap_mode="r")
    index["rows"] = rows
    return index


def split_view(cache, split):
    """Row indices, labels and reporting metadata for one split.

    `X` is a view into the memmap - pixels only. `rows` carries manipulation
    type and severity for the REPORT, and nothing in the training loop reads it.
    """
    rows = cache["rows"]
    idx = [i for i, r in enumerate(rows) if r["split"] == split]
    return {
        "split": split,
        "indices": idx,
        "n": len(idx),
        "y": [int(rows[i]["label"]) for i in idx],
        "X": cache["pixels"],          # index with `indices`
        "rows": [{
            "sample_id": rows[i]["sample_id"],
            "label": int(rows[i]["label"]),
            "split": rows[i]["split"],
            "manipulation_type": rows[i]["manipulation_type"],
            "tamper_severity": rows[i]["tamper_severity"],
            "template_id": rows[i]["template_id"],
        } for i in idx],
    }


def batches(cache, indices, batch_size):
    """Yield (uint8 batch, position slice) without materialising the corpus."""
    import numpy as np

    pixels = cache["pixels"]
    for start in range(0, len(indices), batch_size):
        chunk = indices[start:start + batch_size]
        yield np.asarray(pixels[chunk]), slice(start, start + len(chunk))
