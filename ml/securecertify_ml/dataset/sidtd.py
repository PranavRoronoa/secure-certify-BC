"""SIDTD-specific classification.

Turns SIDTD's own annotations into manifest fields. Nothing here guesses: every
label, lineage link and manipulation type comes from the corpus's own metadata,
and anything that cannot be mapped is reported rather than bucketed.

Layout, read from the archive index:

    templates/Images/reals/<template>_<NN>.jpg              1,000 genuine
    templates/Images/fakes/<template>_<NN>_fake_<a>_<b>.jpg 1,222 forged
    templates/Annotations/fakes/<same stem>.json            one per forgery
    templates/Annotations/reals/<template>.json             VIA region annotation

Each forgery's annotation records what was done and to which genuine file:

    {"name": "alb_id_00_fake_6_25", "ctype": "Inpaint_and_Rewrite",
     "loader": "Midv2020", "shift": "None", "src": "alb_id_00.jpg",
     "second_src": "None", "field": "expiry_date", "second_field": "None"}

`src` gives true lineage, so a forgery is linked to the exact genuine document
it derives from - which is what makes template-grouped splitting meaningful
rather than nominal.
"""

from __future__ import annotations

import json
import posixpath
import re

IMAGES_REAL_PREFIX = "templates/Images/reals/"
IMAGES_FAKE_PREFIX = "templates/Images/fakes/"
ANNOTATIONS_FAKE_PREFIX = "templates/Annotations/fakes/"

# <template>_<NN>.jpg  ->  template family is everything before the final index.
_REAL_RE = re.compile(r"^(?P<template>[a-z]{3}_[a-z]+)_(?P<index>\d+)\.jpg$", re.I)
_FAKE_RE = re.compile(
    r"^(?P<template>[a-z]{3}_[a-z]+)_(?P<index>\d+)_fake_(?P<a>\d+)_(?P<b>\d+)\.jpg$", re.I
)

# SIDTD's altered `field` -> this project's manipulation taxonomy. Matched on
# substrings because the corpus uses several spellings per concept. An
# unmatched field falls through to "unspecified" and is reported; it is never
# forced into the nearest-looking bucket.
_FIELD_RULES = (
    (("date", "expiry", "birth", "issue"), "date_alteration"),
    (("name", "surname", "given"), "name_alteration"),
    (("number", "num", "code", "id"), "id_alteration"),
)

# `ctype` that describes a whole-region transplant rather than a field edit.
_CROP_REPLACE_CTYPES = frozenset({"crop_and_replace", "cropandreplace", "crop_replace"})


def map_manipulation(ctype, field):
    """Map SIDTD's (ctype, field) onto the manifest taxonomy.

    Returns (manipulation_type, mapped) where `mapped` is False when the
    corpus's own description could not be expressed in this taxonomy. The
    caller reports those rather than letting a wrong label through silently.
    """
    ctype_key = (ctype or "").strip().lower()
    field_key = (field or "").strip().lower()

    if ctype_key in _CROP_REPLACE_CTYPES:
        return "partial_replacement", True

    if field_key and field_key not in ("none", ""):
        for needles, manipulation in _FIELD_RULES:
            if any(n in field_key for n in needles):
                return manipulation, True
        # A named field was edited and re-rendered: that is text replacement,
        # even though we cannot say which certificate-specific field it maps to.
        if "inpaint" in ctype_key or "rewrite" in ctype_key:
            return "text_replacement", True

    return "unspecified", False


def build_index(zf):
    """Read every forgery annotation from an open ZipFile. Read-only.

    Returns (index, stats) where index maps an image basename to its
    annotation dict.
    """
    index = {}
    unreadable = 0
    for name in zf.namelist():
        if not name.startswith(ANNOTATIONS_FAKE_PREFIX) or not name.endswith(".json"):
            continue
        try:
            with zf.open(name, "r") as fh:
                meta = json.loads(fh.read().decode("utf-8"))
        except Exception:
            unreadable += 1
            continue
        stem = posixpath.basename(name)[: -len(".json")]
        index[stem] = meta
    return index, {"annotations": len(index), "unreadable_annotations": unreadable}


def make_classifier(index, real_hashes=None):
    """Build a `classify(member_name) -> dict | None` for scan_archive.

    `real_hashes` maps a genuine basename to its SHA-256, so a forgery can
    carry its parent's content hash in `source_sha256` - the field that makes
    the duplicate-across-splits check meaningful.
    """
    real_hashes = real_hashes or {}
    unmapped = {}

    def classify(name):
        base = posixpath.basename(name)

        if name.startswith(IMAGES_REAL_PREFIX):
            match = _REAL_RE.match(base)
            if not match:
                return None
            template = match.group("template").lower()
            return {
                "label": 0,
                "manipulation_type": "none",
                "tamper_severity": "none",
                "template_id": "sidtd:%s" % template,
                "source_id": "sidtd:%s" % base,
                "is_original": True,
            }

        if name.startswith(IMAGES_FAKE_PREFIX):
            match = _FAKE_RE.match(base)
            if not match:
                return None
            template = match.group("template").lower()
            stem = base[: -len(".jpg")]
            meta = index.get(stem)
            if meta is None:
                # A forgery with no annotation cannot be described honestly.
                return None
            src = meta.get("src") or ""
            manipulation, mapped = map_manipulation(meta.get("ctype"), meta.get("field"))
            if not mapped:
                key = "%s / %s" % (meta.get("ctype"), meta.get("field"))
                unmapped[key] = unmapped.get(key, 0) + 1
            return {
                "label": 1,
                "manipulation_type": manipulation,
                # SIDTD does not grade visibility; claiming a tier would be
                # invention. "moderate" is recorded as the corpus default and
                # must not be read as a measured severity.
                "tamper_severity": "moderate",
                "template_id": "sidtd:%s" % template,
                "source_id": "sidtd:%s" % src if src else "sidtd:%s" % base,
                "source_sha256": real_hashes.get(src),
                "is_original": False,
                "ctype": meta.get("ctype"),
                "altered_field": meta.get("field"),
            }

        return None

    classify.unmapped = unmapped
    return classify
