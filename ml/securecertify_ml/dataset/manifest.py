"""Dataset manifest: schema, deterministic identity, and validation.

One row per sample. The manifest is the dataset's index and its audit trail -
where every file came from, what was done to it, what licence it arrived
under, and which split it belongs to.

Three things are enforced here rather than left to discipline:

1.  IDENTITY IS DETERMINISTIC. `sample_id_for()` derives an id from the
    lineage and the generation parameters, so regenerating the dataset
    reproduces the same ids. Random ids would make a regenerated dataset
    incomparable with the results reported from the previous one.

2.  SPLITS ARE DETERMINISTIC AND GROUPED. `split_for()` hashes template_id,
    so a template always lands in the same split no matter what order rows
    were written in, and every derivative of a template lands with it.

3.  VALIDATION FAILS LOUDLY. `assert_valid()` raises on any leakage. It is
    meant to run before training, in CI, not as a checklist somebody reads.

Nothing here reads or writes a dataset. There is no dataset.
"""

from __future__ import annotations

import collections
import hashlib
import json
import re

# 1.1.0 added the "unspecified" manipulation_type, after SIDTD inspection
# showed that an external corpus's own manipulation vocabulary does not
# always map onto this project's certificate-specific taxonomy. Additive:
# every 1.0.0 row remains valid.
MANIFEST_SCHEMA_VERSION = "1.1.0"

# --- vocabularies ---------------------------------------------------------

DOCUMENT_TYPES = (
    "certificate",        # the target domain
    "transcript",
    "identity_document",  # SIDTD / DocXPand / MIDV - domain-adjacent
    "receipt",            # Find it again! / SROIE / T-SROIE
    "invoice",
    "contract",
    "form",               # FUNSD
    "other",
)

# 0 genuine, 1 manipulated. Kept as ints so the column feeds a learner directly.
LABELS = (0, 1)

# The ten manipulations from the Phase 1C taxonomy, plus the two labels that
# are NOT manipulations. `benign_recompression` is label 0 on purpose: without
# it the model learns "JPEG artifacts imply forged" and accuses every
# legitimately re-saved certificate.
MANIPULATION_TYPES = (
    "none",
    "benign_recompression",
    "text_replacement",
    "name_alteration",
    "id_alteration",
    "date_alteration",
    "grade_alteration",
    "certificate_number_alteration",
    "seal_signature_manipulation",
    "copy_paste_region",
    "font_layout_inconsistency",
    "partial_replacement",
    # Known to be manipulated, but the source corpus does not describe how in
    # terms this taxonomy can express. Never a default - only used when an
    # external dataset's own annotation cannot be mapped without guessing.
    "unspecified",
)

# Which of the above are genuine. Any other value implies label 1.
GENUINE_MANIPULATIONS = frozenset({"none", "benign_recompression"})

SEVERITIES = ("none", "subtle", "moderate", "obvious")

# `unseen_template` is a second test set holding entire template families the
# model never saw. It is the only honest estimate of behaviour on a new
# institution's layout.
SPLITS = ("train", "val", "test", "unseen_template", "unassigned")

# Splits that must never share a source, template, or content hash.
DISJOINT_SPLITS = ("train", "val", "test", "unseen_template")


ManifestField = collections.namedtuple(
    "ManifestField", ["name", "dtype", "required", "allowed", "description"]
)


def _fld(name, dtype, required, description, allowed=None):
    return ManifestField(name, dtype, required, allowed, description)


FIELDS = (
    _fld("sample_id", "str", True,
         "Unique, deterministic. From sample_id_for(); never random."),
    _fld("source_id", "str", True,
         "The genuine document this sample descends from. Shared by a whole "
         "lineage: an original and all its manipulated children."),
    _fld("source_sha256", "str", True,
         "SHA-256 of the genuine SOURCE file. Identical across a lineage, and "
         "the key that catches the same image entering two splits under "
         "different filenames."),
    _fld("sample_sha256", "str", False,
         "SHA-256 of THIS sample's own file. Differs from source_sha256 for "
         "every derived sample."),
    _fld("dataset_name", "str", True,
         "Origin corpus: doctamper, finditagain, sidtd, docxpand, "
         "securecertify_synthetic, securecertify_demo, ..."),
    _fld("document_type", "enum", True, "Kind of document.", DOCUMENT_TYPES),
    _fld("label", "int", True, "0 genuine, 1 manipulated.", LABELS),
    _fld("manipulation_type", "enum", True,
         "What was done. 'none' for an untouched original.", MANIPULATION_TYPES),
    _fld("tamper_severity", "enum", True,
         "How visible the manipulation is. Recall is reported per tier.", SEVERITIES),
    _fld("template_id", "str", True,
         "Layout family. THE SPLIT GROUPING KEY - stricter than source_id, "
         "because same-template documents share fonts and geometry and a model "
         "can memorise the template instead of learning manipulation."),
    _fld("parent_sample_id", "str_or_none", True,
         "The sample this was derived from. None for an original."),
    _fld("split", "enum", True, "Assigned split.", SPLITS),
    _fld("license", "str", True,
         "Licence the sample arrived under, verbatim or SPDX-style. Required: "
         "a sample whose licence is unknown may not be used."),
    _fld("provenance", "str", True,
         "Where it came from - URL, paper, or how it was generated."),
    _fld("generator_seed", "int_or_none", False,
         "RNG seed for a synthesised sample. Unreproducible data is "
         "unreviewable."),
    _fld("generator_params", "json_or_none", False,
         "Transform parameters, as a JSON string."),
    _fld("created_at", "str", False, "ISO-8601 timestamp."),
)

FIELD_NAMES = tuple(f.name for f in FIELDS)
BY_NAME = {f.name: f for f in FIELDS}
REQUIRED_FIELDS = tuple(f.name for f in FIELDS if f.required)


class ManifestError(Exception):
    """Raised by assert_valid when a manifest is malformed or leaks."""


# --- deterministic identity -----------------------------------------------

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def sample_id_for(source_id, manipulation_type, variant_index=0, generator_seed=None):
    """Derive a stable sample id from lineage plus generation parameters.

    Deterministic so a regenerated dataset carries the same ids and stays
    comparable with previously reported results. Two samples differing only in
    variant_index get different ids; the same inputs always give the same id.
    """
    if manipulation_type not in MANIPULATION_TYPES:
        raise ManifestError("unknown manipulation_type %r" % (manipulation_type,))
    payload = "|".join(
        [
            MANIFEST_SCHEMA_VERSION,
            str(source_id),
            str(manipulation_type),
            str(int(variant_index)),
            "none" if generator_seed is None else str(int(generator_seed)),
        ]
    )
    return "s_" + hashlib.sha256(payload.encode("utf-8")).hexdigest()[:20]


def split_for(template_id, ratios=(0.6, 0.2, 0.2), salt="securecertify-v1",
              unseen_templates=()):
    """Assign a split by hashing the TEMPLATE, not the sample.

    Grouping at the template level is what stops a model scoring well by
    memorising a layout. Because the assignment is a pure function of
    template_id, every derivative of that template necessarily lands in the
    same split - leakage becomes impossible by construction rather than by
    a check performed afterwards.

    `unseen_templates` forces named families into the held-out set.
    """
    if template_id in set(unseen_templates):
        return "unseen_template"
    train, val, _test = ratios
    if not 0 < train < 1 or not 0 <= val < 1 or train + val >= 1:
        raise ManifestError("ratios must be positive and sum to less than 1 for test")
    digest = hashlib.sha256(("%s|%s" % (salt, template_id)).encode("utf-8")).digest()
    # 53 bits keeps the value exact in a float.
    position = int.from_bytes(digest[:8], "big") / float(1 << 64)
    if position < train:
        return "train"
    if position < train + val:
        return "val"
    return "test"


def manifest_fingerprint() -> str:
    """SHA-256 over the manifest schema, for recording alongside a dataset."""
    payload = {
        "version": MANIFEST_SCHEMA_VERSION,
        "fields": [
            {"i": i, "name": f.name, "dtype": f.dtype, "required": f.required,
             "allowed": list(f.allowed) if f.allowed else None}
            for i, f in enumerate(FIELDS)
        ],
    }
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


# --- validation ------------------------------------------------------------

def _type_ok(value, dtype):
    if dtype == "str":
        return isinstance(value, str) and value != ""
    if dtype == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if dtype == "enum":
        return True  # membership checked separately
    if dtype == "str_or_none":
        return value is None or (isinstance(value, str) and value != "")
    if dtype == "int_or_none":
        return value is None or (isinstance(value, int) and not isinstance(value, bool))
    if dtype == "json_or_none":
        if value is None:
            return True
        if not isinstance(value, str):
            return False
        try:
            json.loads(value)
        except ValueError:
            return False
        return True
    return False


def validate_manifest(rows):
    """Return a list of human-readable problems. Empty list means valid.

    Checks, in order: shape, then lineage, then leakage. Leakage checks are the
    reason this exists - every one of them corresponds to a way a model can
    look better than it is.
    """
    problems = []
    if not isinstance(rows, (list, tuple)):
        return ["manifest must be a list of row dicts"]

    by_id = {}

    # --- per-row shape ---
    for n, row in enumerate(rows):
        where = "row %d" % n
        if not isinstance(row, dict):
            problems.append("%s: not a dict" % where)
            continue

        unknown = sorted(set(row) - set(FIELD_NAMES))
        if unknown:
            problems.append("%s: unknown field(s) %s" % (where, ", ".join(unknown)))

        for field in FIELDS:
            present = field.name in row
            if field.required and not present:
                problems.append("%s: missing required field %r" % (where, field.name))
                continue
            if not present:
                continue
            value = row[field.name]
            if field.allowed is not None and value not in field.allowed:
                problems.append(
                    "%s: %s=%r not in %r" % (where, field.name, value, field.allowed)
                )
            elif not _type_ok(value, field.dtype):
                problems.append(
                    "%s: %s=%r is not a valid %s" % (where, field.name, value, field.dtype)
                )

        sid = row.get("sample_id")
        if isinstance(sid, str) and sid:
            if sid in by_id:
                problems.append("duplicate sample_id %r" % sid)
            else:
                by_id[sid] = row

        for key in ("source_sha256", "sample_sha256"):
            digest = row.get(key)
            if digest is not None and not _HEX64.match(str(digest).lower()):
                problems.append("%s: %s must be 64 lowercase hex chars" % (where, key))

        # label must agree with what was actually done
        label, manip = row.get("label"), row.get("manipulation_type")
        if label in LABELS and manip in MANIPULATION_TYPES:
            genuine = manip in GENUINE_MANIPULATIONS
            if genuine and label != 0:
                problems.append(
                    "%s: manipulation_type=%r is genuine but label=%r" % (where, manip, label)
                )
            if not genuine and label != 1:
                problems.append(
                    "%s: manipulation_type=%r is a manipulation but label=%r"
                    % (where, manip, label)
                )

        severity = row.get("tamper_severity")
        if manip in GENUINE_MANIPULATIONS and severity not in (None, "none"):
            problems.append(
                "%s: genuine sample must have tamper_severity 'none', got %r"
                % (where, severity)
            )
        if manip not in GENUINE_MANIPULATIONS and severity == "none":
            problems.append("%s: manipulated sample needs a real tamper_severity" % where)

        if row.get("parent_sample_id") is None and manip not in (None, "none"):
            problems.append(
                "%s: an original (no parent) must have manipulation_type 'none'" % where
            )

    # --- lineage ---
    for sid, row in by_id.items():
        parent_id = row.get("parent_sample_id")
        if parent_id is None:
            continue
        parent = by_id.get(parent_id)
        if parent is None:
            problems.append("%s: parent_sample_id %r is not in this manifest" % (sid, parent_id))
            continue
        for key in ("source_id", "template_id", "source_sha256"):
            if row.get(key) != parent.get(key):
                problems.append(
                    "%s: %s does not match its parent %s (lineage must be consistent)"
                    % (sid, key, parent_id)
                )
        if row.get("split") != parent.get("split"):
            problems.append(
                "LEAKAGE: %s is in split %r but its parent %s is in %r"
                % (sid, row.get("split"), parent_id, parent.get("split"))
            )

    # --- leakage: a grouping key may never span two evaluated splits ---
    for key in ("template_id", "source_id", "source_sha256"):
        splits_by_value = {}
        for row in by_id.values():
            split = row.get("split")
            if split not in DISJOINT_SPLITS:
                continue
            splits_by_value.setdefault(row.get(key), set()).add(split)
        for value, splits in sorted(
            (v, s) for v, s in splits_by_value.items() if len(s) > 1
        ):
            problems.append(
                "LEAKAGE: %s %r appears in splits %s"
                % (key, value, ", ".join(sorted(splits)))
            )

    # A sample nobody assigned is a sample that will silently be dropped or,
    # worse, silently included.
    unassigned = [s for s, r in by_id.items() if r.get("split") == "unassigned"]
    if unassigned:
        problems.append(
            "%d sample(s) still 'unassigned'; assign every split before training"
            % len(unassigned)
        )

    return problems


def assert_valid(rows) -> None:
    """Raise ManifestError listing every problem. Fails loudly, by design."""
    problems = validate_manifest(rows)
    if problems:
        raise ManifestError(
            "manifest failed validation with %d problem(s):\n  - %s"
            % (len(problems), "\n  - ".join(problems))
        )
