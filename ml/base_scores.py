#!/usr/bin/env python
"""Score the whole corpus with the three FROZEN base artifacts.

    import base_scores as BS
    scored = BS.ensure()

Loads Isolation Forest, XGBoost and EfficientNet-B0 through the same loaders
production would use, scores every sample in the manifest, and caches the
result. No estimator is fitted here and no artifact is written to; this module
only reads.

WHY THIS IS ITS OWN MODULE
--------------------------
Fusion needs all three scores for all four splits, the tests need them, and the
evaluation needs them. Three code paths producing "the base scores" is three
chances for them to differ, and a fusion built on scores that do not match the
ones it is evaluated against would be undetectable from any metric.

THE CACHE IS KEYED ON WHAT PRODUCED IT
--------------------------------------
The cache fingerprint folds in the manifest fingerprint AND the SHA-256 of all
three artifacts. Retrain any base model and the cache is stale by definition,
so a fusion can never be silently evaluated against scores from a model that no
longer exists. That is also the check that makes "the base models were frozen"
verifiable rather than merely claimed.

WHAT A ROW CARRIES
------------------
Three scores, plus the manifest metadata needed for per-manipulation and
per-severity REPORTING. The fusion input itself is only ever the three scores -
see `fusion.FUSION_INPUTS` - and `securecertify_ml.fusion` refuses anything
else.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import corpus_matrix as CM                                     # noqa: E402
import smoke_test as SM                                        # noqa: E402
import visual_corpus as VC                                     # noqa: E402
from securecertify_ml import anomaly as AN                     # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml import classifier as C                   # noqa: E402
from securecertify_ml import visual as VIS                     # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
CACHE_PATH = os.path.join(ML_DIR, "data", "processed", "base_scores.json")

# Logical name -> the stage module that produces it. Order is fixed and is the
# order every downstream vector uses.
BASE_STAGES = ("classifier", "visual", "anomaly")

SCORE_KEYS = {
    "classifier": "xgboost",
    "visual": "efficientnet_b0",
    "anomaly": "isolation_forest",
}


def base_identity() -> dict:
    """SHA-256, view fingerprint and score direction for each frozen artifact.

    This is what a fusion artifact records so a later run can prove it is
    looking at the same three models.
    """
    out = {}
    for stage in BASE_STAGES:
        meta = A.sidecar(stage)
        view = meta.get("model_view", {}) if isinstance(meta, dict) else {}
        out[SCORE_KEYS[stage]] = {
            "stage": stage,
            "model_type": meta.get("model_type"),
            "model_version": meta.get("model_version"),
            "trained_at": meta.get("trained_at"),
            "artifact_sha256": A.digest(stage),
            "recorded_artifact_sha256": meta.get("artifact_sha256"),
            "model_view": view.get("view"),
            "model_view_fingerprint": view.get("model_view_fingerprint"),
            "model_view_feature_count": view.get("feature_count"),
            "score_direction": meta.get("score_direction"),
            "fit_rule": (meta.get("training") or {}).get("fit_rule"),
            "manifest_fingerprint": (meta.get("training") or {}).get(
                "manifest_fingerprint"),
        }
    return out


def assert_bases_frozen(identity=None) -> dict:
    """Refuse to proceed unless all three artifacts load and match themselves.

    `artifact_sha256` is recomputed from the file and compared with the value
    the artifact recorded when it was trained. A mismatch means the file has
    been replaced since - which is exactly the state in which a fusion built on
    it becomes meaningless.
    """
    identity = identity or base_identity()

    for stage in BASE_STAGES:
        module = {"classifier": C, "visual": VIS, "anomaly": AN}[stage]
        module.verify()

    problems = []
    for name, block in identity.items():
        if not block["artifact_sha256"]:
            problems.append("%s: no artifact file on disk" % name)
        elif block["recorded_artifact_sha256"] != block["artifact_sha256"]:
            problems.append(
                "%s: file is %s..., artifact recorded %s..."
                % (name, str(block["artifact_sha256"])[:12],
                   str(block["recorded_artifact_sha256"])[:12]))

    fingerprints = {b["manifest_fingerprint"] for b in identity.values()}
    if len(fingerprints) != 1:
        problems.append(
            "the three base models were fitted on different corpora: %s"
            % sorted(str(f)[:12] for f in fingerprints))

    if problems:
        raise SystemExit("frozen base artifacts failed verification:\n  "
                         + "\n  ".join(problems))
    return identity


def cache_fingerprint(manifest_fp, identity) -> str:
    """Identity of everything the scores depend on."""
    payload = {
        "manifest_fingerprint": manifest_fp,
        "feature_schema_fingerprint": S.schema_fingerprint(),
        "preprocessing_fingerprint": VIS.preprocessing_fingerprint(),
        "bases": {k: {"artifact_sha256": v["artifact_sha256"],
                      "model_view_fingerprint": v["model_view_fingerprint"]}
                  for k, v in identity.items()},
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":"))
        .encode("utf-8")).hexdigest()


def compute(rows=None, manifest=None, images=None, verbose=True):
    """Score every manifest row with all three frozen models."""
    if rows is None:
        rows = SM.load_manifest(manifest or CM.DEFAULT_MANIFEST)
    identity = assert_bases_frozen()

    ocr_by_id = SM.load_ocr(CM.ocr_shards())
    images_dir = images or CM.DEFAULT_IMAGES

    if verbose:
        print("    building tabular matrices (fusion 45 / anomaly 43)")
    fusion = CM.build("fusion", rows=rows, ocr_by_id=ocr_by_id,
                      images=images_dir)
    anomaly = CM.build("anomaly", rows=rows, ocr_by_id=ocr_by_id,
                       images=images_dir)

    # Both matrices must describe the same rows in the same order, or the three
    # scores would be stitched together across different samples.
    if fusion["sample_ids"] != anomaly["sample_ids"]:
        raise SystemExit("fusion and anomaly matrices disagree on row order")

    if verbose:
        print("    scoring XGBoost (%d rows)" % fusion["n_samples"])
    xgb = C.predict_matrix(fusion["X"])

    if verbose:
        print("    scoring Isolation Forest (%d rows)" % anomaly["n_samples"])
    iforest = AN.score_matrix(anomaly["X"])

    if verbose:
        print("    scoring EfficientNet-B0 (%d images)" % len(rows))
    cache = VC.ensure_cache(rows=rows, images_dir=images_dir, verbose=verbose)
    if cache["sample_ids"] != [r["sample_id"] for r in rows]:
        raise SystemExit("pixel cache row order does not match the manifest")

    import train_visual as TV                                  # noqa: E402
    model, _meta = VIS.load(force=True)
    cnn = TV.score_rows(model, cache, list(range(len(rows))))

    by_id = {r["sample_id"]: r for r in rows}
    scored = []
    for i, sample_id in enumerate(fusion["sample_ids"]):
        row = by_id[sample_id]
        scored.append({
            "sample_id": sample_id,
            "split": row["split"],
            "label": int(row["label"]),
            "manipulation_type": row["manipulation_type"],
            "tamper_severity": row["tamper_severity"],
            "template_id": row["template_id"],
            "xgboost": float(xgb[i]),
            "efficientnet_b0": float(cnn[i]),
            "isolation_forest": float(iforest[i]),
        })

    return {
        "cache_version": "1.0.0",
        "manifest_fingerprint": CM.manifest_fingerprint(rows),
        "feature_schema_fingerprint": S.schema_fingerprint(),
        "bases": identity,
        "score_keys": list(SCORE_KEYS.values()),
        "score_directions": {
            "xgboost": C.SCORE_DIRECTION,
            "efficientnet_b0": VIS.SCORE_DIRECTION,
            "isolation_forest": AN.SCORE_DIRECTION,
        },
        "n_samples": len(scored),
        "rows": scored,
    }


def ensure(rows=None, manifest=None, images=None, rebuild=False, verbose=True):
    """Reuse the cache when it was produced by exactly these artifacts."""
    if rows is None:
        rows = SM.load_manifest(manifest or CM.DEFAULT_MANIFEST)
    identity = assert_bases_frozen()
    want = cache_fingerprint(CM.manifest_fingerprint(rows), identity)

    if not rebuild and os.path.isfile(CACHE_PATH):
        try:
            with open(CACHE_PATH, "r", encoding="utf-8") as fh:
                cached = json.load(fh)
        except (OSError, ValueError):
            cached = None
        if cached and cached.get("cache_fingerprint") == want:
            if verbose:
                print("    reusing base scores (%d rows)" % cached["n_samples"])
            return cached
        if verbose and cached:
            print("    base-score cache is stale; rescoring")

    scored = compute(rows=rows, manifest=manifest, images=images,
                     verbose=verbose)
    scored["cache_fingerprint"] = want
    os.makedirs(os.path.dirname(CACHE_PATH), exist_ok=True)
    with open(CACHE_PATH, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(scored, fh, separators=(",", ":"))
        fh.write("\n")
    return scored


def split_rows(scored, split):
    return [r for r in scored["rows"] if r["split"] == split]


def matrix(rows):
    """Rows -> (list of [xgb, cnn, iforest], list of labels).

    The vector is the three scores in `SCORE_KEYS` order and nothing else. This
    is the ONLY place a fusion input is assembled from a manifest row, so the
    claim "no excluded field reaches the fusion" has one place to be true.
    """
    keys = [SCORE_KEYS[s] for s in BASE_STAGES]
    return ([[float(r[k]) for k in keys] for r in rows],
            [int(r["label"]) for r in rows])
