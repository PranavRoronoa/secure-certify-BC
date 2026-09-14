#!/usr/bin/env python
"""Build a model-view feature matrix from a generated corpus.

    import corpus_matrix as CM
    data = CM.build("anomaly", splits=("train",), labels=(0,))

Turns manifest rows plus recorded OCR into the exact vector one model view
consumes, and nothing else. Shared by the training script, the evaluation
script and the tests, so all three build the matrix the same way - a training
matrix and an evaluation matrix assembled by two different code paths is a
silent source of skew that no metric would reveal.

WHAT IT DOES NOT DO
-------------------
It does not decide which rows to fit on. `splits` and `labels` are arguments
because the caller is responsible for that choice, and the choice is the whole
ballgame: fitting Isolation Forest on anything but genuine training rows would
quietly turn an unsupervised detector into a supervised one and invalidate
every number downstream. Making it an explicit argument means the decision
appears at the call site, in the artifact, and in this docstring.

The vector itself comes from `views.model_input`, which densifies through
`schema.to_vector`. No feature is computed here.
"""

from __future__ import annotations

import hashlib
import json
import os

import smoke_test as SM
from securecertify_ml import features as F
from securecertify_ml.features import views as V

ML_DIR = os.path.dirname(os.path.abspath(__file__))

DEFAULT_MANIFEST = os.path.join(ML_DIR, "data", "manifests", "synthetic.manifest.json")
DEFAULT_IMAGES = os.path.join(ML_DIR, "data", "synthetic", "corpus6000")
DEFAULT_OCR_GLOB = os.path.join(ML_DIR, "data", "processed",
                                "corpus6000.ocr.shard*.jsonl")


def ocr_shards(pattern=None):
    import glob
    return sorted(glob.glob(pattern or DEFAULT_OCR_GLOB))


def manifest_fingerprint(rows) -> str:
    """SHA-256 over the identity of every row, in a stable order.

    Recorded in the artifact so a model can be tied to the exact corpus it was
    fitted on. Content hashes are included, not just ids: a regenerated corpus
    that produced different bytes under the same ids must not look identical.
    """
    payload = sorted(
        (r["sample_id"], r["sample_sha256"], r["split"], r["label"],
         r["manipulation_type"], r["tamper_severity"], r["template_id"])
        for r in rows
    )
    return hashlib.sha256(
        json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def build(view, manifest=None, images=None, ocr=None, splits=None, labels=None,
          rows=None, ocr_by_id=None):
    """Assemble the matrix for one model view.

    `splits` and `labels` filter which rows are included; None means all.
    Returns a dict carrying the matrix, the labels, and enough row metadata for
    per-manipulation and per-severity analysis afterwards.
    """
    if rows is None:
        rows = SM.load_manifest(manifest or DEFAULT_MANIFEST)
    if ocr_by_id is None:
        ocr_by_id = SM.load_ocr(ocr or ocr_shards())
    images_dir = images or DEFAULT_IMAGES

    records = SM.ground_truth(rows)
    wanted_splits = set(splits) if splits else None
    wanted_labels = set(labels) if labels is not None else None

    names = V.feature_names(view)
    X, y, ids, meta, masks = [], [], [], [], []

    for row in rows:
        if wanted_splits is not None and row["split"] not in wanted_splits:
            continue
        if wanted_labels is not None and row["label"] not in wanted_labels:
            continue
        sample_id = row["sample_id"]
        record = records.get(sample_id)
        if record is None:
            raise RuntimeError("no template record for %s" % sample_id)

        request = SM.build_request(row, record, ocr_by_id.get(sample_id), images_dir)
        sparse = F.extract(request)
        vector = V.model_input(view, sparse)

        X.append(vector["values"])
        masks.append(vector.get("missing_mask"))
        y.append(row["label"])
        ids.append(sample_id)
        meta.append({
            "sample_id": sample_id,
            "label": row["label"],
            "split": row["split"],
            "manipulation_type": row["manipulation_type"],
            "tamper_severity": row["tamper_severity"],
            "template_id": row["template_id"],
        })

    return {
        "view": view,
        "feature_names": list(names),
        "feature_indices": list(V.feature_indices(view)),
        "X": X,
        "y": y,
        "sample_ids": ids,
        "missing_mask": masks,
        "rows": meta,
        "n_samples": len(X),
        "n_features": len(names),
    }


def constant_columns(X, feature_names):
    """Feature names whose value never varies across the matrix.

    Reported rather than dropped. A constant column carries no information, but
    which columns are constant is itself information - about the corpus, or
    about which features are still unimplemented - and silently pruning them
    would change the view the artifact says it consumes.
    """
    if not X:
        return list(feature_names)
    constant = []
    for i, name in enumerate(feature_names):
        first = X[0][i]
        if all(row[i] == first for row in X):
            constant.append(name)
    return constant
