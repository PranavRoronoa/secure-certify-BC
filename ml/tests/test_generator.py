#!/usr/bin/env python
"""Generator tests: determinism, labels, lineage, hashes, leakage.

    ml/.venv/Scripts/python.exe ml/tests/test_generator.py

Exit 0 only when every assertion passes. Prints a "N passed, M failed" summary
line, matching the convention the Node security suites use.

These are the checks that decide whether the generated data is usable at all.
A dataset that is not reproducible cannot be reviewed; one whose labels or
lineage are wrong trains a model to the wrong thing and nothing downstream
will say so.

Phase 1F-B took the library from 6 template families to 50, so the sweeps that
used to run over every template at every severity would now cost minutes. The
split is deliberate: STRUCTURAL checks (layout validity, the warning, tamper
compatibility) run over ALL families, because a defect in one family silently
poisons its whole split; the expensive END-TO-END checks (generation, hashes on
disk, manifest validation) run over a fixed subset spanning the archetypes,
because they exercise the pipeline rather than the layouts.
"""

from __future__ import annotations

import collections
import hashlib
import itertools
import json
import os
import random
import sys
import tempfile
import shutil

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from securecertify_ml import dataset as D                      # noqa: E402
from securecertify_ml.dataset import generate as G             # noqa: E402
from securecertify_ml.dataset import render as R               # noqa: E402
from securecertify_ml.dataset import tamper as TA              # noqa: E402
from securecertify_ml.dataset import templates as T            # noqa: E402

PASSED = 0
FAILED = 0


def check(label, condition, detail=""):
    global PASSED, FAILED
    if condition:
        PASSED += 1
        print("  PASS  %s" % label)
    else:
        FAILED += 1
        print("  FAIL  %s %s" % (label, detail))


def section(name):
    print("\n=== %s ===" % name)


def sha(data):
    return hashlib.sha256(data).hexdigest()


# End-to-end subset: one family per archetype plus two founding templates.
# Enough to exercise every code path in the pipeline without rendering 50
# families four times over.
E2E_SLUGS = ("aventine_diploma", "calder_transcript", "harrowfield_diploma",
             "windlass_transcript", "gildenhall_credential", "kirkmoor_record",
             "oakhaven_charter", "redmarsh_credential")
E2E = tuple(t for t in T.TEMPLATES if t.slug in E2E_SLUGS)
ARCHETYPE_OF = {s[0]: s[1] for s in T._EXTENDED_SPECS}


# --- templates -------------------------------------------------------------

section("templates are self-authored and clearly synthetic")

check("template count is in the 40-60 target band",
      40 <= len(T.TEMPLATES) <= 60, len(T.TEMPLATES))
check("the six founding templates are still present",
      all(t in T.TEMPLATES for t in T.FOUNDING_TEMPLATES), len(T.FOUNDING_TEMPLATES))
check("template ids are unique", len(set(T.TEMPLATE_IDS)) == len(T.TEMPLATES),
      "%d ids / %d templates" % (len(set(T.TEMPLATE_IDS)), len(T.TEMPLATES)))
check("template slugs are unique",
      len({t.slug for t in T.TEMPLATES}) == len(T.TEMPLATES))
check("template ids are deterministic",
      all(T.template_id(t) == T.template_id(t) for t in T.TEMPLATES))
check("ids carry the synthcert namespace",
      all(i.startswith("synthcert:") for i in T.TEMPLATE_IDS))
check("every template has a fictional institution",
      set(T.INSTITUTIONS) == {t.slug for t in T.TEMPLATES},
      sorted(set(T.INSTITUTIONS) ^ {t.slug for t in T.TEMPLATES})[:4])
check("no two templates share an institution name",
      len(set(T.INSTITUTIONS.values())) == len(T.INSTITUTIONS))

_dupes = [k for k, v in collections.Counter(
    (t.page_size, t.border_style, t.seal_style, t.signature_style,
     t.banner_position) for t in T.TEMPLATES).items() if v > 1]
check("no two families share a whole style row", not _dupes, _dupes[:3])
check("at least 10 layout archetypes are in use",
      len(set(ARCHETYPE_OF.values())) >= 10, sorted(set(ARCHETYPE_OF.values())))
check("both page orientations are represented",
      any(t.page_size[0] > t.page_size[1] for t in T.TEMPLATES)
      and any(t.page_size[1] > t.page_size[0] for t in T.TEMPLATES))
check("every border style is exercised",
      {t.border_style for t in T.TEMPLATES} >= {"double", "single", "none"},
      sorted({t.border_style for t in T.TEMPLATES}))
check("every seal style renders",
      {t.seal_style for t in T.TEMPLATES} == set(R._SEAL_STYLES),
      sorted({t.seal_style for t in T.TEMPLATES}))
check("every signature style renders",
      {t.signature_style for t in T.TEMPLATES} == set(R._SIGNATURE_STYLES),
      sorted({t.signature_style for t in T.TEMPLATES}))
check("both banner positions are used",
      {t.banner_position for t in T.TEMPLATES} == {"top", "bottom"})

_rec = T.synthetic_record(T.TEMPLATES[0], random.Random(1))
check("uid uses the app's USR- shape", _rec["student_uid"].startswith("USR-")
      and len(_rec["student_uid"]) == 12, _rec["student_uid"])
check("student name is drawn from the invented pools",
      _rec["student_name"].split(" ")[0] in T.GIVEN_NAMES
      and _rec["student_name"].split(" ")[1] in T.FAMILY_NAMES, _rec["student_name"])

# Every field the tamper engine can target must exist on every template, or
# that family silently loses part of the taxonomy for its whole split.
_targetable = set(T.FIELD_NAMES)
_missing = {t.slug: sorted(_targetable - {f.name for f in t.fields})
            for t in T.TEMPLATES if _targetable - {f.name for f in t.fields}}
check("every template carries all nine fields", not _missing, list(_missing.items())[:3])
check("no template repeats a field",
      all(len({f.name for f in t.fields}) == len(t.fields) for t in T.TEMPLATES))

# --- layout validity (all families) ----------------------------------------

section("layout is valid on every family")


def _overlap(a, b):
    return not (a[2] <= b[0] or b[2] <= a[0] or a[3] <= b[1] or b[3] <= a[1])


collisions = {}
out_of_page = {}
for tpl in T.TEMPLATES:
    width, height = tpl.page_size
    hits, spills = set(), set()
    for s in range(3):
        rec = T.synthetic_record(tpl, random.Random(s))
        _, bx = R.render(tpl, rec, s)
        # The banner is included on purpose: a field drawn under the warning
        # is a field the warning hides, and the warning is not negotiable.
        for a, b in itertools.combinations(list(bx), 2):
            if _overlap(bx[a]["box"], bx[b]["box"]):
                hits.add("%s~%s" % tuple(sorted((a, b))))
        for name, d in bx.items():
            x0, y0, x1, y1 = d["box"]
            if x0 < 0 or y0 < 0 or x1 > width or y1 > height:
                spills.add(name)
    if hits:
        collisions[tpl.slug] = sorted(hits)
    if spills:
        out_of_page[tpl.slug] = sorted(spills)

check("no family overlaps its own fields, regions or banner",
      not collisions, list(collisions.items())[:3])
check("no family draws outside its page", not out_of_page, list(out_of_page.items())[:3])

# --- determinism -----------------------------------------------------------

section("rendering is deterministic")

tpl = T.TEMPLATES[0]
rec = T.synthetic_record(tpl, random.Random(7))
img_a, box_a = R.render(tpl, rec, 7)
img_b, box_b = R.render(tpl, rec, 7)
check("same seed -> identical bytes", sha(R.to_png_bytes(img_a)) == sha(R.to_png_bytes(img_b)))
check("same seed -> identical field boxes", box_a == box_b)
img_c, _ = R.render(tpl, rec, 8)
check("different seed -> different bytes",
      sha(R.to_png_bytes(img_c)) != sha(R.to_png_bytes(img_a)))
check("seed is derived, not drawn",
      G.genuine_seed("x", 3, 99) == G.genuine_seed("x", 3, 99)
      and G.genuine_seed("x", 3, 99) != G.genuine_seed("x", 4, 99))

# Determinism has to hold for the new styles too, not only the founding six.
_nondet = []
for tpl in T.TEMPLATES:
    rec = T.synthetic_record(tpl, random.Random(21))
    h1 = sha(R.to_png_bytes(R.render(tpl, rec, 21)[0]))
    h2 = sha(R.to_png_bytes(R.render(tpl, rec, 21)[0]))
    if h1 != h2:
        _nondet.append(tpl.slug)
check("every family re-renders byte-identically", not _nondet, _nondet[:3])

_pages = {}
for tpl in T.TEMPLATES:
    rec = T.synthetic_record(tpl, random.Random(33))
    _pages[tpl.slug] = sha(R.to_png_bytes(R.render(tpl, rec, 33)[0]))
check("no two families render the same page",
      len(set(_pages.values())) == len(_pages),
      len(_pages) - len(set(_pages.values())))

# Tracking is the one typographic axis the single-font rule leaves open.
_d = R.ImageDraw.Draw(R.Image.new("RGB", (400, 80)))
_f20 = R.font(20)
_plain = R.text_bbox(_d, (10, 10), "SPACED", _f20, "la", 0)
_track = R.text_bbox(_d, (10, 10), "SPACED", _f20, "la", 4)
check("tracking widens the measured box", (_track[2] - _track[0]) > (_plain[2] - _plain[0]),
      (_plain, _track))
check("tracking 0 matches the untracked path",
      R.text_bbox(_d, (10, 10), "SPACED", _f20, "la", 0)
      == _d.textbbox((10, 10), "SPACED", font=_f20, anchor="la"))

# --- the research watermark ------------------------------------------------

section("the research watermark is on every page")

_no_banner = []
for tpl in T.TEMPLATES:
    rec = T.synthetic_record(tpl, random.Random(3))
    im, bx = R.render(tpl, rec, 3)
    rect = bx[R.BANNER_KEY]["box"]
    if tuple(rect) != tuple(R.banner_rect(tpl)):
        _no_banner.append("%s: box disagrees with banner_rect" % tpl.slug)
        continue
    crop = im.crop(rect)
    colours = collections.Counter(crop.getdata())
    # The band must be the dominant colour, and the warning must be drawn on
    # it - a flat band with no text would pass a "band present" check while
    # carrying no warning at all.
    if colours.most_common(1)[0][0] != R.BANNER_FILL:
        _no_banner.append("%s: band fill missing" % tpl.slug)
    elif len(colours) < 3:
        _no_banner.append("%s: band carries no text" % tpl.slug)
check("every family draws the warning band with text on it",
      not _no_banner, _no_banner[:3])
check("the warning text is unmissable",
      "SYNTHETIC" in R.WATERMARK and "NOT A REAL CREDENTIAL" in R.WATERMARK, R.WATERMARK)
check("banner_rect stays inside the page",
      all(R.banner_rect(t)[3] < t.page_size[1] and R.banner_rect(t)[2] < t.page_size[0]
          for t in T.TEMPLATES))

# --- tampering -------------------------------------------------------------

section("every manipulation changes the image, deterministically")

tpl = T.TEMPLATES[0]
rec = T.synthetic_record(tpl, random.Random(11))
base_img, base_boxes = R.render(tpl, rec, 11)
base_hash = sha(R.to_png_bytes(base_img))
donor, _ = R.render(T.TEMPLATES[1], T.synthetic_record(T.TEMPLATES[1], random.Random(12)), 12)

for op in TA.ALL_MANIPULATIONS:
    for sev in TA.SEVERITIES:
        out1, p1 = TA.apply(base_img, base_boxes, rec, op, sev, 500, donor=donor)
        out2, p2 = TA.apply(base_img, base_boxes, rec, op, sev, 500, donor=donor)
        h1, h2 = sha(R.to_png_bytes(out1)), sha(R.to_png_bytes(out2))
        check("%s/%s deterministic" % (op, sev), h1 == h2)
        check("%s/%s changes the page" % (op, sev), h1 != base_hash)
        check("%s/%s records params" % (op, sev),
              p1 == p2 and p1.get("manipulation") == op and p1.get("severity") == sev)

check("parent image is never mutated", sha(R.to_png_bytes(base_img)) == base_hash)
check("all 11 taxonomy operations implemented", len(TA.ALL_MANIPULATIONS) == 11,
      TA.ALL_MANIPULATIONS)

try:
    TA.apply(base_img, base_boxes, rec, "partial_replacement", "subtle", 1, donor=None)
    check("partial_replacement without donor raises", False, "no exception")
except TA.TamperError:
    check("partial_replacement without donor raises", True)

try:
    TA.apply(base_img, base_boxes, rec, "not_a_real_op", "subtle", 1)
    check("unknown manipulation rejected", False, "no exception")
except TA.TamperError:
    check("unknown manipulation rejected", True)

try:
    TA.apply(base_img, base_boxes, rec, "date_alteration", "catastrophic", 1)
    check("unknown severity rejected", False, "no exception")
except TA.TamperError:
    check("unknown severity rejected", True)

section("severity tiers actually differ")

for op in ("date_alteration", "grade_alteration", "seal_signature_manipulation",
           "font_layout_inconsistency", "benign_recompression"):
    hashes = {sev: sha(R.to_png_bytes(
        TA.apply(base_img, base_boxes, rec, op, sev, 77, donor=donor)[0]))
        for sev in TA.SEVERITIES}
    check("%s: three distinct severities" % op, len(set(hashes.values())) == 3)

# --- tamper compatibility across the whole library -------------------------

section("every family accepts every manipulation")

_errors, _noop, _lost_banner = [], [], []
_donor_pool = [t for t in T.TEMPLATES if t.slug != T.TEMPLATES[0].slug]
for i, tpl in enumerate(T.TEMPLATES):
    rec = T.synthetic_record(tpl, random.Random(5))
    im, bx = R.render(tpl, rec, 5)
    page = im.tobytes()
    rect = bx[R.BANNER_KEY]["box"]
    clean_banner = im.crop(rect).tobytes()
    dtpl = _donor_pool[i % len(_donor_pool)]
    dn, _ = R.render(dtpl, T.synthetic_record(dtpl, random.Random(9)), 9)
    for op in TA.ALL_MANIPULATIONS:
        sev = TA.SEVERITIES[i % 3]
        tag = "%s/%s/%s" % (tpl.slug, op, sev)
        try:
            out, params = TA.apply(im, bx, rec, op, sev, 900 + i, donor=dn)
        except TA.TamperError as exc:
            _errors.append("%s: %s" % (tag, exc))
            continue
        if out.size != im.size:
            continue                      # benign_recompression rescales
        if out.tobytes() == page:
            _noop.append(tag)
        if op != "benign_recompression" and out.crop(rect).tobytes() != clean_banner:
            _lost_banner.append(tag)

check("no family rejects an operation", not _errors, _errors[:3])
check("no operation leaves a page unchanged", not _noop, _noop[:3])
check("the warning survives every pixel-editing operation",
      not _lost_banner, _lost_banner[:3])

# A replacement equal to the original would erase and redraw the same glyphs,
# giving a label-1 sample byte-identical to its label-0 parent.
_same_value = []
for i, tpl in enumerate(T.TEMPLATES):
    rec = T.synthetic_record(tpl, random.Random(5))
    im, bx = R.render(tpl, rec, 5)
    for op in TA.TEXT_FIELD_OPS:
        for sev in TA.SEVERITIES:
            _, params = TA.apply(im, bx, rec, op, sev, 300 + i)
            if params.get("replacement") == params.get("original"):
                _same_value.append("%s/%s/%s" % (tpl.slug, op, sev))
check("no text edit reproduces the value already on the page",
      not _same_value, _same_value[:3])

# The banner is not a field and must never be a target.
check("the banner is excluded from targetable fields",
      R.BANNER_KEY not in TA._text_fields(base_boxes)
      and R.BANNER_KEY in base_boxes)
check("drawn regions are excluded from text fields",
      not ({"seal", "signature"} & set(TA._text_fields(base_boxes))))

# --- generation, labels, lineage ------------------------------------------

section("labels and lineage")

rows, _ = G.generate(None, templates=E2E, per_template=2, tampered_per_genuine=2,
                     write=False)
by_id = {r["sample_id"]: r for r in rows}

genuine = [r for r in rows if r["manipulation_type"] == "none"]
tampered = [r for r in rows if r["label"] == 1]
benign = [r for r in rows if r["manipulation_type"] == "benign_recompression"]

check("rows generated", len(rows) == len(E2E) * 2 * 4, len(rows))
check("genuine: label 0", all(r["label"] == 0 for r in genuine))
check("genuine: severity none", all(r["tamper_severity"] == "none" for r in genuine))
check("genuine: no parent", all(r["parent_sample_id"] is None for r in genuine))
check("tampered: label 1", all(r["label"] == 1 for r in tampered))
check("tampered: real manipulation", all(r["manipulation_type"] in TA.ALL_MANIPULATIONS
                                         and r["manipulation_type"] != "none"
                                         for r in tampered))
check("tampered: real severity", all(r["tamper_severity"] in TA.SEVERITIES for r in tampered))
check("tampered: has a parent", all(r["parent_sample_id"] for r in tampered))
check("tampered: parent exists", all(r["parent_sample_id"] in by_id for r in tampered))
check("benign recompression stays genuine",
      benign and all(r["label"] == 0 and r["tamper_severity"] == "none" for r in benign))
check("benign still records its parent", all(r["parent_sample_id"] for r in benign))
check("every row carries generator_seed", all(r["generator_seed"] is not None for r in rows))
check("children carry generator_params",
      all(r["generator_params"] for r in rows if r["parent_sample_id"]))
# Genuine parents used to carry no params, because nothing was done to them.
# They now arrive through a capture profile like every other sample, and the
# profile is recorded: a page whose acquisition route is unknown cannot be
# regenerated, which is the rule generator_params exists to enforce.
check("genuine rows record the capture profile they arrived through",
      all(r["generator_params"] for r in genuine))
check("and it names a profile the renderer actually defines",
      all(json.loads(r["generator_params"])["capture_profile"]
          in R.PROFILES_BY_NAME for r in genuine))
check("sample ids unique", len(by_id) == len(rows))
check("licence recorded on every row", all(r["license"] for r in rows))
check("provenance recorded on every row", all(r["provenance"] for r in rows))
check("document_type is certificate", all(r["document_type"] == "certificate" for r in rows))

for r in rows:
    if not r["parent_sample_id"]:
        continue
    parent = by_id[r["parent_sample_id"]]
    check("lineage %s..." % r["sample_id"][:10],
          r["source_id"] == parent["source_id"]
          and r["template_id"] == parent["template_id"]
          and r["source_sha256"] == parent["source_sha256"]
          and r["split"] == parent["split"])
    break  # one representative; the leakage section checks all of them

check("all children inherit source_sha256",
      all(by_id[r["parent_sample_id"]]["source_sha256"] == r["source_sha256"]
          for r in rows if r["parent_sample_id"]))
check("child hash differs from parent hash",
      all(r["sample_sha256"] != by_id[r["parent_sample_id"]]["sample_sha256"]
          for r in rows if r["parent_sample_id"]))
check("no two samples share a content hash",
      len({r["sample_sha256"] for r in rows}) == len(rows),
      len(rows) - len({r["sample_sha256"] for r in rows}))

# --- hashes match the bytes on disk ---------------------------------------

section("sha256 matches the written file")

tmp = tempfile.mkdtemp(prefix="sc-gen-test-")
try:
    rows_w, files = G.generate(tmp, templates=E2E, per_template=1,
                               tampered_per_genuine=1, write=True)
    mismatched = []
    for r in rows_w:
        path = files[r["sample_id"]]
        with open(path, "rb") as fh:
            if sha(fh.read()) != r["sample_sha256"]:
                mismatched.append(r["sample_id"])
    check("every sample_sha256 matches its file", not mismatched, mismatched[:3])
    check("one file per row", len(files) == len(rows_w))

    # Regenerating into a fresh directory must reproduce identical bytes.
    tmp2 = tempfile.mkdtemp(prefix="sc-gen-test2-")
    try:
        rows2, files2 = G.generate(tmp2, templates=E2E, per_template=1,
                                   tampered_per_genuine=1, write=True)
        check("regeneration reproduces identical sample ids",
              [r["sample_id"] for r in rows_w] == [r["sample_id"] for r in rows2])
        check("regeneration reproduces identical hashes",
              [r["sample_sha256"] for r in rows_w] == [r["sample_sha256"] for r in rows2])
    finally:
        shutil.rmtree(tmp2, ignore_errors=True)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

# --- manifest + leakage ----------------------------------------------------

section("manifest validation and leakage")

problems = D.validate_manifest(rows)
check("manifest validation passes", not problems, problems[:4])

for key in ("template_id", "source_id", "source_sha256"):
    spanning = {}
    for r in rows:
        spanning.setdefault(r[key], set()).add(r["split"])
    offenders = [k for k, v in spanning.items() if len(v) > 1]
    check("no %s spans two splits" % key, not offenders, offenders[:3])

check("every child shares its parent's split",
      all(by_id[r["parent_sample_id"]]["split"] == r["split"]
          for r in rows if r["parent_sample_id"]))
check("splits are a pure function of template_id",
      all(D.split_for(r["template_id"]) == r["split"] for r in rows))
check("unseen_template honoured",
      D.split_for(T.TEMPLATE_IDS[0], unseen_templates=[T.TEMPLATE_IDS[0]]) == "unseen_template")

# --- grouped split over the whole library ----------------------------------

section("the split is grouped, balanced and stable")

_assign = {tid: D.split_for(tid) for tid in T.TEMPLATE_IDS}
check("every template is assigned a real split",
      set(_assign.values()) <= {"train", "val", "test"}, sorted(set(_assign.values())))
check("split assignment is stable across calls",
      all(D.split_for(tid) == _assign[tid] for tid in T.TEMPLATE_IDS))
check("split ignores row order and insertion",
      D.split_for(T.TEMPLATE_IDS[-1]) == _assign[T.TEMPLATE_IDS[-1]])

_held = {tid: D.split_for(tid, unseen_templates=T.UNSEEN_TEMPLATES)
         for tid in T.TEMPLATE_IDS}
_counts = collections.Counter(_held.values())
_seen = len(T.TEMPLATE_IDS) - _counts["unseen_template"]
_pct = {k: 100.0 * _counts[k] / _seen for k in ("train", "val", "test")}
print("      train %d (%.1f%%)  val %d (%.1f%%)  test %d (%.1f%%)  unseen %d"
      % (_counts["train"], _pct["train"], _counts["val"], _pct["val"],
         _counts["test"], _pct["test"], _counts["unseen_template"]))
check("train is the majority split, near 60%", 50 <= _pct["train"] <= 70, _pct["train"])
check("val is near 20%", 12 <= _pct["val"] <= 28, _pct["val"])
check("test is near 20%", 12 <= _pct["test"] <= 28, _pct["test"])
check("every split has enough families to be meaningful",
      min(_counts["train"], _counts["val"], _counts["test"]) >= 5,
      dict(_counts))

# --- unseen-template isolation ---------------------------------------------

section("unseen templates are isolated")

check("holdout size is in the 8-12 band DATASET.md asks for",
      8 <= len(T.UNSEEN_TEMPLATES) <= 12, len(T.UNSEEN_TEMPLATES))
check("holdout ids are unique", len(set(T.UNSEEN_TEMPLATES)) == len(T.UNSEEN_TEMPLATES))
check("every holdout id names a real template",
      all(tid in T.BY_ID for tid in T.UNSEEN_TEMPLATES),
      [t for t in T.UNSEEN_TEMPLATES if t not in T.BY_ID])
check("every holdout family lands in unseen_template",
      all(_held[tid] == "unseen_template" for tid in T.UNSEEN_TEMPLATES))
check("no holdout family appears in train, val or test",
      not [tid for tid in T.UNSEEN_TEMPLATES
           if _held[tid] in ("train", "val", "test")])

# The stronger property: two archetypes appear NOWHERE in train/val/test, so
# the holdout tests an unseen structure and not merely an unseen palette.
_seen_archetypes = {ARCHETYPE_OF[t.slug] for t in T.EXTENDED_TEMPLATES
                    if T.template_id(t) not in set(T.UNSEEN_TEMPLATES)}
_held_out_whole = set(ARCHETYPE_OF.values()) - _seen_archetypes
check("at least two whole archetypes are held out",
      len(_held_out_whole) >= 2, sorted(_held_out_whole))
check("the holdout spans several archetypes",
      len({ARCHETYPE_OF[T.BY_ID[t].slug] for t in T.UNSEEN_TEMPLATES}) >= 5)

_unseen_rows, _ = G.generate(None, templates=[T.BY_ID[t] for t in T.UNSEEN_TEMPLATES[:3]],
                             per_template=1, tampered_per_genuine=1,
                             unseen_templates=T.UNSEEN_TEMPLATES, write=False)
check("generated holdout rows carry split unseen_template",
      _unseen_rows and all(r["split"] == "unseen_template" for r in _unseen_rows),
      collections.Counter(r["split"] for r in _unseen_rows))
check("holdout rows still validate", not D.validate_manifest(_unseen_rows),
      D.validate_manifest(_unseen_rows)[:3])

print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
