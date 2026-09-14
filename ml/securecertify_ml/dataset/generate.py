"""Synthetic certificate dataset generation.

Produces genuine pages and their manipulated children, each with a complete
Phase 1D/1E manifest row. Nothing here trains anything, and nothing writes
outside the output directory it is given.

Lineage is the point. A tampered sample is not a standalone image with a label
attached - it is a *child* of a specific genuine page, and the manifest records
that relationship:

    genuine   parent_sample_id = None      manipulation = none      label = 0
    tampered  parent_sample_id = <parent>  manipulation = <op>      label = 1
    benign    parent_sample_id = <parent>  manipulation =
              benign_recompression                                  label = 0

`source_sha256` is the genuine parent's own content hash, shared by the whole
lineage. That single field is what makes the leakage check meaningful: it
catches the same underlying document reaching two splits even under different
filenames.

Splits are never assigned here by hand. `split_for(template_id)` is a pure
function of the template, so a child necessarily lands in its parent's split -
leakage is prevented by construction rather than by a check afterwards.
"""

from __future__ import annotations

import hashlib
import json
import os
import random

from . import render as R
from . import tamper as TA
from . import templates as T
from .manifest import sample_id_for, split_for

GENERATOR_VERSION = "1.0.0"
DATASET_NAME = "securecertify_synthetic"
LICENSE = "CC0-1.0 (self-authored synthetic research data)"
PROVENANCE = (
    "Self-authored synthetic certificate generator "
    "(securecertify_ml.dataset.generate v%s). Fictional institutions, names "
    "and identifiers; no real credential, person or institution is depicted."
) % GENERATOR_VERSION

# Severity mix for tampered children. Weighted toward the harder end on
# purpose: a generator that mostly produces `obvious` forgeries would flatter
# the model and tell us nothing about the cases that matter.
SEVERITY_WEIGHTS = (("subtle", 4), ("moderate", 4), ("obvious", 2))

# A fixed offset into a separate RNG stream. The capture profile is derived
# from the same seed as the page, but through its own generator, so choosing it
# neither consumes nor perturbs the draws that produced the page's content.
#
# The important property is what this seed does NOT depend on: the label, the
# manipulation type and the severity. Phase 1F-D found that when only
# benign_recompression met a lossy encoder, `file_size_bytes` separated it from
# every other class with no overlap at all. Compression has to be a property of
# how a document arrived, not of what class it belongs to.
_CAPTURE_STREAM = 0x9E3779B97F4A7C15

# A separate stream for the Phase 2F local capture, so turning realism mode on
# draws from its own sequence and leaves every other seeded choice - template
# record, manipulation, severity, delivery profile - bit-for-bit where it was.
_LOCAL_CAPTURE_STREAM = 0xC2B2AE3D27D4EB4F

TAMPER_OPS = tuple(op for op in TA.ALL_MANIPULATIONS if op != "benign_recompression")


def _weighted_severity(rng):
    pool = []
    for name, weight in SEVERITY_WEIGHTS:
        pool.extend([name] * weight)
    return rng.choice(pool)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def genuine_seed(template_id: str, index: int, master_seed: int) -> int:
    """Deterministic per-sample seed, derived not drawn.

    Derived from the template, the index and the run's master seed, so
    regenerating sample 7 of a template reproduces exactly sample 7 - even if
    the rest of the run is generated in a different order or not at all.
    """
    payload = "%s|%s|%d|%d" % (GENERATOR_VERSION, template_id, index, master_seed)
    return int(hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16], 16)


def _row(sample_id, source_id, source_sha256, sample_sha256, template_id, label,
         manipulation, severity, parent_sample_id, seed, params, split):
    return {
        "sample_id": sample_id,
        "source_id": source_id,
        "source_sha256": source_sha256,
        "sample_sha256": sample_sha256,
        "dataset_name": DATASET_NAME,
        "document_type": "certificate",
        "label": label,
        "manipulation_type": manipulation,
        "tamper_severity": severity,
        "template_id": template_id,
        "parent_sample_id": parent_sample_id,
        "split": split,
        "license": LICENSE,
        "provenance": PROVENANCE,
        "generator_seed": seed,
        "generator_params": json.dumps(params, sort_keys=True) if params else None,
    }


def generate(out_dir, templates=None, per_template=2, tampered_per_genuine=1,
             include_benign=True, master_seed=20260906, unseen_templates=(),
             write=True, realism=False):
    """Generate genuine pages and their children.

    Returns (rows, files) where `files` maps sample_id -> written path (empty
    when write=False, which is how the tests exercise determinism without
    touching the disk).

    `realism` is the Phase 2F capture/tamper-realism mode, and it is OFF by
    default so the baseline corpus regenerates byte-for-byte. When on, every
    TAMPERED child has the region it edited re-encoded with its own quality and
    noise before the page-wide delivery capture - see
    `render.apply_local_capture`.

    Genuine parents and `benign_recompression` children are untouched by the
    flag: neither goes through the tamper path that applies it, and
    `tamper.apply` refuses it for benign_recompression as well. A label-0
    sample must never acquire a local splice artifact.
    """
    chosen = list(templates or T.TEMPLATES)
    rows, files = [], {}

    if write:
        os.makedirs(out_dir, exist_ok=True)

    for template in chosen:
        tid = T.template_id(template)
        split = split_for(tid, unseen_templates=unseen_templates)

        for index in range(per_template):
            seed = genuine_seed(tid, index, master_seed)
            rng = random.Random(seed)
            record = T.synthetic_record(template, rng)
            image, boxes = R.render(template, record, seed)
            # `image` stays the clean render: it is what the tamper engine
            # works from, and its recorded boxes only line up with it. The
            # capture is applied to a copy on the way out.
            delivered, capture = R.apply_capture(
                image, R.choose_capture(random.Random(seed ^ _CAPTURE_STREAM)))
            data = R.to_png_bytes(delivered)
            digest = _sha256(data)

            source_id = "%s#%03d" % (tid, index)
            parent_id = sample_id_for(source_id, "none", 0, seed)

            rows.append(_row(parent_id, source_id, digest, digest, tid, 0,
                             "none", "none", None, seed, capture, split))
            if write:
                path = os.path.join(out_dir, "%s.png" % parent_id)
                with open(path, "wb") as fh:
                    fh.write(data)
                files[parent_id] = path

            # --- tampered children -------------------------------------
            #
            # Hashes seen so far in THIS lineage. Two children of one parent
            # can land on identical bytes even from different seeds, because
            # some operations have a small parameter space:
            # font_layout_inconsistency is determined entirely by (field,
            # severity), so two seeds that pick the same field produce the
            # same page. That is not leakage - a lineage never spans splits -
            # but it is a duplicate row inflating the count of a class, and
            # duplicates are exactly what the manifest's content-hash rules
            # exist to keep out.
            #
            # Scope is the lineage, not the run, on purpose: a run-wide set
            # would make a sample depend on what else was generated, breaking
            # the guarantee that regenerating one lineage reproduces it
            # exactly whether or not the rest of the run happens.
            lineage_hashes = {digest}

            for variant in range(tampered_per_genuine):
                child_seed = child_image = params = None
                for attempt in range(8):
                    # attempt 0 is the original derivation, so an uncontested
                    # child keeps the seed and the bytes it always had. The
                    # stride exceeds any plausible variant count, so no retry
                    # can collide with another variant's index.
                    candidate_seed = genuine_seed(
                        tid, index * 1000 + variant + 1 + attempt * 97, master_seed)
                    child_rng = random.Random(candidate_seed)
                    manipulation = child_rng.choice(TAMPER_OPS)
                    severity = _weighted_severity(child_rng)

                    donor = None
                    if manipulation == "partial_replacement":
                        # A donor from a DIFFERENT template, so the composited
                        # block really is foreign rather than a near-copy.
                        others = [t for t in chosen if T.template_id(t) != tid] or chosen
                        donor_template = others[candidate_seed % len(others)]
                        donor_seed = genuine_seed(T.template_id(donor_template), 0, master_seed)
                        donor_record = T.synthetic_record(donor_template, random.Random(donor_seed))
                        donor, _ = R.render(donor_template, donor_record, donor_seed)

                    local = None
                    if realism:
                        # Drawn from its own stream so switching the mode on
                        # cannot disturb any other seeded decision.
                        local = R.choose_local_capture(
                            random.Random(candidate_seed ^ _LOCAL_CAPTURE_STREAM))
                    candidate_image, candidate_params = TA.apply(
                        image, boxes, record, manipulation, severity,
                        candidate_seed, donor=donor, local_capture=local)
                    # Tamper first, deliver second - a forger edits the page and
                    # then saves it. Applying the capture last also means the
                    # tamper engine never sees a resized page.
                    candidate_image, candidate_capture = R.apply_capture(
                        candidate_image, R.choose_capture(random.Random(candidate_seed ^ _CAPTURE_STREAM)))
                    candidate_params = dict(candidate_params, **candidate_capture)
                    candidate_data = R.to_png_bytes(candidate_image)
                    candidate_digest = _sha256(candidate_data)
                    if candidate_digest not in lineage_hashes:
                        child_seed, child_image, params = candidate_seed, candidate_image, candidate_params
                        child_data, child_digest = candidate_data, candidate_digest
                        break
                if child_seed is None:
                    raise RuntimeError(
                        "no distinct tampered child for %s variant %d" % (source_id, variant))
                lineage_hashes.add(child_digest)
                child_id = sample_id_for(source_id, manipulation, variant, child_seed)

                rows.append(_row(child_id, source_id, digest, child_digest, tid, 1,
                                 manipulation, severity, parent_id, child_seed,
                                 params, split))
                if write:
                    path = os.path.join(out_dir, "%s.png" % child_id)
                    with open(path, "wb") as fh:
                        fh.write(child_data)
                    files[child_id] = path

            # --- benign recompression: a child, but label 0 -------------
            if include_benign:
                # Now that the parent is itself delivered through a capture
                # profile, a benign re-save can draw the same profile and land
                # on byte-identical output. That would be a duplicate row, not
                # leakage - a lineage never spans splits - but duplicates are
                # what the manifest's content-hash rules exist to keep out, so
                # this re-rolls exactly the way a tampered child does.
                benign_seed = benign_data = benign_digest = params = None
                for attempt in range(8):
                    candidate_seed = genuine_seed(
                        tid, index * 1000 + 900 + attempt * 97, master_seed)
                    benign_rng = random.Random(candidate_seed)
                    severity = _weighted_severity(benign_rng)
                    candidate_image, candidate_params = TA.apply(
                        image, boxes, record, "benign_recompression", severity,
                        candidate_seed)
                    candidate_data = R.to_png_bytes(candidate_image)
                    candidate_digest = _sha256(candidate_data)
                    if candidate_digest not in lineage_hashes:
                        benign_seed, params = candidate_seed, candidate_params
                        benign_data, benign_digest = candidate_data, candidate_digest
                        break
                if benign_seed is None:
                    raise RuntimeError(
                        "no distinct benign re-save for %s" % source_id)
                lineage_hashes.add(benign_digest)
                benign_id = sample_id_for(source_id, "benign_recompression", 0, benign_seed)

                # label 0 and severity "none": the manifest validator requires a
                # genuine sample to carry no severity, and re-saving a file is
                # not a forgery however visible the artifacts are.
                rows.append(_row(benign_id, source_id, digest, benign_digest, tid, 0,
                                 "benign_recompression", "none", parent_id,
                                 benign_seed, params, split))
                if write:
                    path = os.path.join(out_dir, "%s.png" % benign_id)
                    with open(path, "wb") as fh:
                        fh.write(benign_data)
                    files[benign_id] = path

    return rows, files
