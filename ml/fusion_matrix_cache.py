#!/usr/bin/env python
"""Build and cache the 6,000-row fusion-view matrix once.

    import fusion_matrix_cache as FMC
    data = FMC.ensure()

Extraction now decodes every image for the 18 Phase 2E image-forensic
features, so building this matrix costs roughly thirteen minutes. The trainer,
the evaluator and the tests all need the same matrix, and rebuilding it three
times would be three chances for them to differ as well as forty minutes of
CPU.

The cache key folds in the manifest fingerprint, the schema fingerprint and
the model-view fingerprint, so any change to the corpus, the schema or the view
invalidates it. It deliberately does NOT key on the extractor's source: a
change there that alters values without moving a fingerprint would go
unnoticed, which is why `--rebuild` exists and why the trainer records the
cache's own hash in the artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import corpus_matrix as CM                                     # noqa: E402
import smoke_test as SM                                        # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.path.join(ML_DIR, "data", "processed")
CACHE_PATH = os.path.join(CACHE_DIR, "fusion_matrix_6000.npz")
INDEX_PATH = os.path.join(CACHE_DIR, "fusion_matrix_6000.index.json")

VIEW = "fusion"


def cache_fingerprint(rows):
    payload = {
        "manifest_fingerprint": CM.manifest_fingerprint(rows),
        "feature_schema_fingerprint": S.schema_fingerprint(),
        "model_view_fingerprint": V.model_view_fingerprint(VIEW),
        "feature_names": list(V.feature_names(VIEW)),
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"))
        .encode("utf-8")).hexdigest()


def build(rows=None, manifest=None, images=None, verbose=True):
    import numpy as np

    if rows is None:
        rows = SM.load_manifest(manifest or CM.DEFAULT_MANIFEST)
    ocr_by_id = SM.load_ocr(CM.ocr_shards())
    if verbose:
        print("    building the %s matrix over %d rows..." % (VIEW, len(rows)))
    data = CM.build(VIEW, rows=rows, ocr_by_id=ocr_by_id,
                    images=images or CM.DEFAULT_IMAGES)

    # NaN for absent, which is what XGBoost splits on natively.
    X = np.array([[np.nan if v is None else float(v) for v in row]
                  for row in data["X"]], dtype=np.float64)
    return data, X


def ensure(rows=None, manifest=None, images=None, rebuild=False, verbose=True):
    import numpy as np

    if rows is None:
        rows = SM.load_manifest(manifest or CM.DEFAULT_MANIFEST)
    want = cache_fingerprint(rows)

    if not rebuild and os.path.isfile(CACHE_PATH) and os.path.isfile(INDEX_PATH):
        try:
            with open(INDEX_PATH, "r", encoding="utf-8") as fh:
                index = json.load(fh)
        except (OSError, ValueError):
            index = None
        if index and index.get("cache_fingerprint") == want:
            if verbose:
                print("    reusing cached %s matrix (%d rows)"
                      % (VIEW, index["n_samples"]))
            payload = np.load(CACHE_PATH, allow_pickle=False)
            index["X"] = payload["X"]
            index["y"] = payload["y"]
            return index
        if verbose and index:
            print("    fusion matrix cache is stale; rebuilding")

    data, X = build(rows=rows, manifest=manifest, images=images, verbose=verbose)
    y = np.array(data["y"], dtype=np.int64)

    os.makedirs(CACHE_DIR, exist_ok=True)
    np.savez_compressed(CACHE_PATH, X=X, y=y)

    index = {
        "cache_version": "1.0.0",
        "cache_fingerprint": want,
        "view": VIEW,
        "n_samples": len(data["sample_ids"]),
        "n_features": data["n_features"],
        "feature_names": list(data["feature_names"]),
        "feature_indices": list(data["feature_indices"]),
        "sample_ids": list(data["sample_ids"]),
        "rows": data["rows"],
        "manifest_fingerprint": CM.manifest_fingerprint(rows),
        "feature_schema_fingerprint": S.schema_fingerprint(),
        "model_view_fingerprint": V.model_view_fingerprint(VIEW),
        "matrix_sha256": _file_sha256(CACHE_PATH),
    }
    with open(INDEX_PATH, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(index, fh, separators=(",", ":"))
        fh.write("\n")

    index["X"] = X
    index["y"] = y
    return index


def _file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def constant_columns(X, feature_names, mask=None):
    """(all-NaN names, constant-but-present names).

    Separated because they mean different things. An all-NaN column is a
    feature the pipeline could not compute at all; a constant column is one it
    computed and which never varied. XGBoost ignores both, but only the second
    is a statement about the corpus.
    """
    import numpy as np

    rows = X if mask is None else X[mask]
    all_nan, constant = [], []
    for i, name in enumerate(feature_names):
        column = rows[:, i]
        finite = column[~np.isnan(column)]
        if finite.size == 0:
            all_nan.append(name)
        elif finite.size == column.size and np.all(finite == finite[0]):
            constant.append(name)
    return all_nan, constant


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args(argv)

    data = ensure(rebuild=args.rebuild)
    print("  rows        : %d" % data["n_samples"])
    print("  features    : %d" % data["n_features"])
    print("  matrix sha  : %s" % data["matrix_sha256"][:32])

    import numpy as np
    train = np.array([r["split"] == "train" for r in data["rows"]])
    all_nan, constant = constant_columns(data["X"], data["feature_names"], train)
    print("  on the TRAIN split:")
    print("    all-NaN   : %d %s" % (len(all_nan), all_nan))
    print("    constant  : %d %s" % (len(constant), constant))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
