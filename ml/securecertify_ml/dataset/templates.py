"""Self-authored synthetic certificate templates.

Every institution, person, identifier and course in this file is INVENTED for
fraud-detection research. Nothing here corresponds to a real institution, a
real student, or a real credential, and no real logo, seal or branding is
reproduced. Every rendered page carries a permanent banner saying so
(`render.WATERMARK`), on genuine and tampered samples alike - so it cannot act
as a discriminative feature, and a leaked sample cannot be mistaken for a
credential.

Institution names are built from invented place-stems plus a generic suffix.
They are deliberately bland and unaffiliated. If one ever collides with a real
organisation, the collision is accidental and the watermark still makes the
document's nature unambiguous.

Template IDs are deterministic and stable: `synthcert:<slug>_v<N>`. The slug is
the split-grouping key (see manifest.split_for), so a template's samples always
land together. Changing a template's layout means minting a NEW id with a
bumped version, never editing one in place - otherwise previously generated
samples would silently disagree with the layout their id claims.
"""

from __future__ import annotations

import datetime

import collections

from . import render as _R  # font metrics only; render does not import this module

TEMPLATE_SCHEMA_VERSION = "1.0.0"

# Fields every template lays out. The renderer records a bounding box per
# field, which is what lets the tamper engine target one precisely instead of
# guessing coordinates.
FIELD_NAMES = (
    "institution",
    "certificate_name",
    "student_name",
    "student_uid",
    "course",
    "issue_date",
    "certificate_number",
    "grade",
    "signatory",
)

# Regions drawn as graphics rather than text.
REGION_NAMES = ("seal", "signature")


FieldSpec = collections.namedtuple(
    "FieldSpec", "name x y size anchor color caps label tracking",
    defaults=(0,),
)

# `border_style` onwards are Phase 1F-B additions. Every one defaults to the
# behaviour the renderer had at six templates, so the founding templates keep
# rendering byte-for-byte identically and their sample ids stay stable - the
# same reason `template_id` forbids editing a layout in place.
Template = collections.namedtuple(
    "Template",
    "slug version page_size bg border_color accent_color seal_xy seal_r "
    "signature_xy signature_size fields "
    "border_style seal_style signature_style banner_position band rules",
    defaults=("double", "classic", "squiggle", "top", None, ()),
)


def _f(name, x, y, size, anchor="la", color=(30, 30, 40), caps=False, label=None,
       tracking=0):
    return FieldSpec(name, x, y, size, anchor, color, caps, label, tracking)


def template_id(template) -> str:
    """Deterministic, stable identifier - the split-grouping key."""
    return "synthcert:%s_v%d" % (template.slug, template.version)


# --- the founding templates ------------------------------------------------
#
# Six deliberately different layouts: two landscape diploma styles, two
# portrait transcript styles, one compact certificate, one wide award. Layout
# diversity matters more than volume, because the split groups by template and
# a model that has seen only one geometry has learned that geometry.
#
# These six are FROZEN. They render byte-for-byte as they did at Phase 1F-A,
# which is why every renderer knob added in 1F-B defaults to their behaviour.
# Editing one in place would make previously generated samples disagree with
# the layout their template_id claims - the rule stated above `template_id`.

FOUNDING_TEMPLATES = (
    Template(
        slug="aventine_diploma", version=1,
        page_size=(1400, 990), bg=(252, 250, 244),
        border_color=(120, 96, 52), accent_color=(140, 110, 58),
        seal_xy=(1140, 760), seal_r=86,
        signature_xy=(330, 800), signature_size=(300, 70),
        fields=(
            _f("institution", 700, 120, 44, "ma", (92, 72, 34), caps=True),
            _f("certificate_name", 700, 250, 56, "ma", (40, 36, 30), caps=True),
            _f("student_name", 700, 400, 50, "ma", (28, 28, 34)),
            _f("course", 700, 490, 30, "ma", (60, 58, 56), label="in"),
            _f("issue_date", 700, 560, 26, "ma", (70, 68, 66), label="Issued"),
            # Above the signature block (y 800-870), not beside it - at x=120
            # these run to about x=330 and would otherwise collide with the
            # signatory line. Caught by the layout-overlap check in the tests.
            _f("student_uid", 120, 726, 22, "la", (90, 90, 96), label="UID"),
            _f("certificate_number", 120, 762, 22, "la", (90, 90, 96), label="Certificate No"),
            _f("grade", 1180, 880, 24, "ra", (60, 58, 56), label="Grade"),
            _f("signatory", 330, 886, 24, "ma", (60, 58, 56)),
        ),
    ),
    Template(
        slug="brackenmoor_award", version=1,
        page_size=(1500, 1000), bg=(248, 249, 252),
        border_color=(46, 78, 128), accent_color=(58, 96, 158),
        seal_xy=(200, 780), seal_r=92,
        signature_xy=(1080, 790), signature_size=(320, 72),
        fields=(
            _f("institution", 750, 100, 40, "ma", (36, 60, 104), caps=True),
            _f("certificate_name", 750, 220, 60, "ma", (30, 44, 76), caps=True),
            _f("student_name", 750, 390, 54, "ma", (24, 28, 40), label="Name"),
            _f("course", 750, 480, 32, "ma", (60, 66, 82), label="for"),
            _f("grade", 750, 548, 30, "ma", (48, 74, 120), label="Result"),
            _f("issue_date", 1380, 930, 22, "ra", (86, 92, 104), label="Date"),
            _f("student_uid", 120, 930, 22, "la", (86, 92, 104), label="UID"),
            _f("certificate_number", 620, 930, 22, "la", (86, 92, 104), label="Reference No"),
            _f("signatory", 1080, 878, 24, "ma", (60, 66, 82)),
        ),
    ),
    Template(
        slug="calder_transcript", version=1,
        page_size=(1000, 1420), bg=(255, 255, 253),
        border_color=(70, 70, 74), accent_color=(120, 40, 44),
        seal_xy=(820, 1210), seal_r=74,
        signature_xy=(240, 1230), signature_size=(280, 64),
        fields=(
            _f("institution", 500, 90, 36, "ma", (104, 34, 38), caps=True),
            _f("certificate_name", 500, 190, 42, "ma", (44, 44, 48), caps=True),
            _f("student_name", 120, 360, 38, "la", (26, 26, 30), label="Name"),
            _f("student_uid", 120, 430, 26, "la", (76, 76, 82), label="Student UID"),
            _f("course", 120, 500, 28, "la", (60, 60, 66), label="Programme"),
            _f("grade", 120, 570, 30, "la", (104, 34, 38), label="Final Grade"),
            _f("certificate_number", 120, 640, 24, "la", (86, 86, 92), label="Certificate No"),
            _f("issue_date", 120, 706, 24, "la", (86, 86, 92), label="Date of Issue"),
            _f("signatory", 240, 1306, 22, "ma", (60, 60, 66)),
        ),
    ),
    Template(
        slug="dunmere_record", version=1,
        page_size=(1020, 1440), bg=(250, 252, 250),
        border_color=(40, 92, 70), accent_color=(46, 108, 82),
        seal_xy=(180, 1230), seal_r=78,
        signature_xy=(760, 1240), signature_size=(280, 66),
        fields=(
            _f("institution", 510, 110, 38, "ma", (34, 82, 62), caps=True),
            _f("certificate_name", 510, 220, 44, "ma", (40, 46, 42), caps=True),
            _f("student_name", 510, 380, 44, "ma", (24, 30, 26)),
            _f("student_uid", 510, 450, 24, "ma", (78, 88, 82), label="UID"),
            _f("course", 510, 540, 30, "ma", (58, 68, 62), label="Programme"),
            _f("issue_date", 510, 610, 26, "ma", (78, 88, 82), label="Issued"),
            _f("grade", 510, 680, 30, "ma", (46, 108, 82), label="Grade"),
            _f("certificate_number", 510, 750, 22, "ma", (98, 108, 102), label="Registration No"),
            _f("signatory", 760, 1316, 22, "ma", (58, 68, 62)),
        ),
    ),
    Template(
        slug="eastwold_certificate", version=1,
        page_size=(1180, 840), bg=(253, 251, 247),
        border_color=(96, 72, 110), accent_color=(112, 84, 132),
        seal_xy=(980, 650), seal_r=68,
        signature_xy=(280, 668), signature_size=(250, 60),
        fields=(
            _f("institution", 590, 86, 34, "ma", (86, 64, 100), caps=True),
            _f("certificate_name", 590, 190, 46, "ma", (44, 40, 48), caps=True),
            _f("student_name", 590, 330, 44, "ma", (26, 26, 32)),
            _f("course", 590, 408, 26, "ma", (62, 58, 68), label="in"),
            _f("grade", 590, 470, 26, "ma", (112, 84, 132), label="Grade"),
            _f("student_uid", 100, 762, 20, "la", (92, 88, 98), label="UID"),
            _f("certificate_number", 100, 794, 20, "la", (92, 88, 98), label="Certificate No"),
            _f("issue_date", 1080, 762, 20, "ra", (92, 88, 98), label="Issued"),
            _f("signatory", 280, 736, 22, "ma", (62, 58, 68)),
        ),
    ),
    Template(
        slug="fairholt_diploma", version=1,
        page_size=(1440, 960), bg=(251, 250, 252),
        border_color=(58, 58, 64), accent_color=(150, 122, 44),
        seal_xy=(720, 800), seal_r=80,
        signature_xy=(1140, 780), signature_size=(260, 62),
        fields=(
            _f("institution", 720, 108, 42, "ma", (58, 58, 64), caps=True),
            _f("certificate_name", 720, 232, 52, "ma", (150, 122, 44), caps=True),
            _f("student_name", 720, 380, 48, "ma", (28, 28, 34)),
            _f("course", 720, 460, 28, "ma", (64, 64, 70), label="Programme"),
            _f("issue_date", 200, 700, 22, "la", (88, 88, 94), label="Issued"),
            _f("certificate_number", 200, 736, 22, "la", (88, 88, 94), label="Reference No"),
            _f("student_uid", 200, 772, 22, "la", (88, 88, 94), label="UID"),
            _f("grade", 1240, 700, 24, "ra", (64, 64, 70), label="Grade"),
            _f("signatory", 1140, 862, 22, "ma", (64, 64, 70)),
        ),
    ),
)


# --- Phase 1F-B: layout archetypes -----------------------------------------
#
# Six families is not a template library, it is a split with three test
# templates and no room for an unseen-template holdout at all. DATASET.md 11
# puts the target at 40-60 families and says why: the split groups by
# template, so template COUNT is the resolution of the split, and breadth
# generalises where volume does not.
#
# The families below are built from twelve layout archetypes rather than typed
# out coordinate by coordinate. That is a deliberate choice, not a shortcut:
#
#   * An archetype computes positions from the page size, so a family can be
#     re-cut at a different geometry without hand-tuning it back into
#     validity. Fifty hand-placed layouts would be fifty chances to put two
#     fields on top of each other.
#   * The structural axis is explicit and reviewable. Two families that share
#     an archetype differ in page geometry, palette, frame, seal, signature
#     and banner placement; two that do not share one differ in where the
#     title sits, which way the text is aligned, how the fields are ordered
#     and how dense they are.
#
# Two invariants every archetype must hold, both enforced by the tests:
#
#   1. ALL NINE FIELDS, ALWAYS. Density varies through spacing and type size,
#      never by dropping a field. `tamper.TEXT_FIELD_OPS` maps five of the
#      eleven operations onto one specific field each, so a template missing
#      `grade` cannot be given a grade_alteration and would silently narrow
#      the taxonomy for its whole split.
#   2. BOTH DRAWN REGIONS, ALWAYS. `seal_signature_manipulation` chooses
#      between them; a template carrying neither would raise from an empty
#      choice mid-generation.

Palette = collections.namedtuple("Palette", "bg border accent ink ink2 ink3")

# Deliberately unbranded. No palette is taken from a real institution.
PALETTES = {
    "sand": Palette((252, 250, 244), (120, 96, 52), (140, 110, 58),
                    (34, 32, 28), (72, 68, 60), (104, 100, 92)),
    "slate": Palette((248, 249, 252), (52, 62, 82), (64, 86, 128),
                     (26, 30, 40), (62, 70, 88), (98, 106, 124)),
    "ink": Palette((255, 255, 253), (58, 58, 62), (96, 96, 104),
                   (24, 24, 28), (64, 64, 70), (108, 108, 116)),
    "moss": Palette((249, 252, 249), (40, 92, 70), (46, 108, 82),
                    (26, 34, 28), (58, 74, 64), (96, 110, 100)),
    "plum": Palette((253, 251, 253), (86, 60, 100), (112, 84, 132),
                    (32, 28, 36), (68, 60, 76), (110, 102, 118)),
    "clay": Palette((253, 249, 246), (132, 78, 54), (158, 96, 62),
                    (38, 30, 26), (80, 66, 58), (118, 104, 96)),
    "sea": Palette((246, 252, 252), (34, 88, 96), (40, 106, 116),
                   (22, 34, 36), (56, 76, 80), (94, 112, 116)),
    "wine": Palette((254, 250, 250), (108, 36, 44), (126, 44, 52),
                    (34, 26, 28), (74, 60, 62), (112, 98, 100)),
    "olive": Palette((251, 252, 246), (86, 92, 40), (102, 110, 48),
                     (32, 34, 24), (70, 74, 56), (106, 110, 92)),
    "steel": Palette((250, 251, 252), (70, 78, 88), (96, 106, 118),
                     (28, 32, 38), (66, 72, 80), (104, 110, 118)),
    "amber": Palette((254, 252, 246), (146, 112, 34), (168, 130, 42),
                     (38, 34, 24), (78, 70, 54), (116, 108, 92)),
    "indigo": Palette((249, 249, 254), (48, 48, 104), (62, 62, 128),
                      (26, 26, 42), (60, 60, 84), (98, 98, 122)),
    "fern": Palette((250, 253, 250), (56, 104, 56), (66, 122, 66),
                    (26, 36, 26), (60, 78, 60), (98, 114, 98)),
    "graphite": Palette((247, 247, 248), (40, 40, 44), (72, 72, 78),
                        (20, 20, 24), (58, 58, 64), (100, 100, 106)),
}

_LIGHT_INK = (250, 250, 252)


def _geom(w, h):
    """The usable content band.

    BOTH banner positions are reserved on every page - the top strip and the
    bottom strip `render.banner_rect` can occupy - so `banner_position` is a
    free style choice per family and no layout has to move to accommodate it.
    The footer line sits below `bot`.
    """
    top = 100
    bot = h - 126
    return top, bot, bot - top


def _scale(h):
    """Type scale. Clamped so a compact page stays legible and a tall one
    does not turn its body copy into headings."""
    return max(0.82, min(1.32, h / 1000.0))


# Each archetype returns the four things a Template needs beyond its palette
# and style flags: the fields, the seal, the signature, and any decoration
# drawn behind the text.

def _lay_centered_formal(w, h, p):
    """Ceremonial diploma: everything on the centre line, metadata in a
    footer rule, signature left and seal right."""
    top, _bot, u = _geom(w, h)
    s = _scale(h)

    def y(f):
        return int(top + u * f)

    sig_cx, sig_w = int(w * 0.24), min(300, int(w * 0.24))
    return {
        "fields": (
            _f("institution", w // 2, y(0.00), int(36 * s), "ma", p.accent, caps=True, tracking=2),
            _f("certificate_name", w // 2, y(0.13), int(48 * s), "ma", p.ink, caps=True),
            _f("student_name", w // 2, y(0.30), int(44 * s), "ma", p.ink),
            _f("course", w // 2, y(0.43), int(27 * s), "ma", p.ink2, label="in"),
            _f("issue_date", w // 2, y(0.52), int(23 * s), "ma", p.ink3, label="Issued"),
            _f("signatory", sig_cx, y(0.84), int(21 * s), "ma", p.ink2),
            _f("student_uid", int(w * 0.07), y(0.94), int(20 * s), "la", p.ink3, label="UID"),
            _f("certificate_number", w // 2, y(0.94), int(20 * s), "ma", p.ink3, label="Certificate No"),
            _f("grade", int(w * 0.93), y(0.94), int(22 * s), "ra", p.ink2, label="Grade"),
        ),
        "seal_xy": (int(w * 0.81), y(0.71)), "seal_r": int(min(w, h) * 0.075),
        "signature_xy": (sig_cx, y(0.64)), "signature_size": (sig_w, int(60 * s)),
        # Three values share the footer rule; the page edge is not the limit,
        # the neighbour is.
        "measures": {"student_uid": w * 0.24, "certificate_number": w * 0.34,
                     "grade": w * 0.24},
    }


def _lay_left_ledger(w, h, p):
    """Transcript: centred masthead, then a left-aligned label:value stack."""
    top, _bot, u = _geom(w, h)
    s = _scale(h)
    x0 = int(w * 0.10)

    def y(f):
        return int(top + u * f)

    rows = ("student_name", "student_uid", "course", "grade",
            "certificate_number", "issue_date", "completion_date")
    labels = {"student_name": "Name", "student_uid": "Student UID",
              "course": "Programme", "grade": "Final Grade",
              "certificate_number": "Certificate No", "issue_date": "Date of Issue",
              "completion_date": "Date of Completion"}
    stack = tuple(
        _f(name, x0, y(0.20 + 0.075 * i), int((28 if name == "student_name" else 24) * s),
           "la", p.ink if name == "student_name" else p.ink2, label=labels[name])
        for i, name in enumerate(rows)
    )
    sig_cx = int(w * 0.27)
    return {
        "fields": (
            _f("institution", w // 2, y(0.00), int(32 * s), "ma", p.accent, caps=True, tracking=1),
            _f("certificate_name", w // 2, y(0.08), int(38 * s), "ma", p.ink, caps=True),
        ) + stack + (
            _f("signatory", sig_cx, y(0.93), int(20 * s), "ma", p.ink2),
        ),
        "seal_xy": (int(w * 0.79), y(0.79)), "seal_r": int(min(w, h) * 0.072),
        "signature_xy": (sig_cx, y(0.81)), "signature_size": (int(w * 0.28), int(58 * s)),
        "rules": ((x0, y(0.16), w - x0, y(0.16), 2),),
    }


def _lay_two_column(w, h, p):
    """Body split into two label:value columns - a different reading order
    from the single stack, and half the vertical extent."""
    top, _bot, u = _geom(w, h)
    s = _scale(h)
    lx, rx = int(w * 0.09), int(w * 0.55)

    def y(f):
        return int(top + u * f)

    return {
        "fields": (
            _f("institution", w // 2, y(0.00), int(34 * s), "ma", p.accent, caps=True),
            _f("certificate_name", w // 2, y(0.10), int(42 * s), "ma", p.ink, caps=True),
            _f("student_name", lx, y(0.28), int(28 * s), "la", p.ink, label="Name"),
            _f("student_uid", lx, y(0.38), int(22 * s), "la", p.ink2, label="UID"),
            _f("course", lx, y(0.48), int(22 * s), "la", p.ink2, label="Programme"),
            _f("grade", rx, y(0.28), int(28 * s), "la", p.accent, label="Grade"),
            _f("certificate_number", rx, y(0.38), int(22 * s), "la", p.ink2, label="Reference No"),
            _f("issue_date", rx, y(0.48), int(22 * s), "la", p.ink2, label="Issued"),
            _f("completion_date", rx, y(0.58), int(22 * s), "la", p.ink2, label="Completed"),
            _f("signatory", int(w * 0.74), y(0.90), int(20 * s), "ma", p.ink2),
        ),
        "seal_xy": (int(w * 0.20), y(0.76)), "seal_r": int(min(w, h) * 0.070),
        "signature_xy": (int(w * 0.74), y(0.78)), "signature_size": (int(w * 0.26), int(58 * s)),
        "rules": ((lx, y(0.22), w - lx, y(0.22), 1),),
        # The left column stops at the right column, not at the page edge.
        "measures": {"student_name": rx - lx - 30, "student_uid": rx - lx - 30,
                     "course": rx - lx - 30},
    }


def _lay_header_band(w, h, p):
    """Title reversed out of a filled band - the strongest hierarchy change
    available without a second typeface."""
    top, _bot, u = _geom(w, h)
    s = _scale(h)
    x0 = int(w * 0.09)

    def y(f):
        return int(top + u * f)

    return {
        "fields": (
            _f("institution", w // 2, y(0.01), int(30 * s), "ma", _LIGHT_INK, caps=True, tracking=3),
            _f("certificate_name", w // 2, y(0.07), int(40 * s), "ma", _LIGHT_INK, caps=True),
            _f("student_name", x0, y(0.27), int(40 * s), "la", p.ink, label="Student Name"),
            _f("course", x0, y(0.40), int(25 * s), "la", p.ink2, label="Programme"),
            _f("grade", x0, y(0.49), int(25 * s), "la", p.accent, label="Result"),
            _f("issue_date", x0, y(0.58), int(21 * s), "la", p.ink3, label="Issued"),
            _f("student_uid", int(w * 0.94), y(0.40), int(21 * s), "ra", p.ink3, label="UID"),
            _f("certificate_number", int(w * 0.94), y(0.49), int(21 * s), "ra", p.ink3, label="Reference No"),
            _f("signatory", int(w * 0.76), y(0.90), int(20 * s), "ma", p.ink2),
        ),
        "seal_xy": (int(w * 0.17), y(0.80)), "seal_r": int(min(w, h) * 0.072),
        "signature_xy": (int(w * 0.76), y(0.78)), "signature_size": (int(w * 0.24), int(56 * s)),
        "band": (26 + 8, y(-0.02), w - 26 - 8, y(0.16)),
        "measures": {"course": w * 0.50, "grade": w * 0.50,
                     "student_uid": w * 0.30, "certificate_number": w * 0.30},
    }


def _lay_side_rail(w, h, p):
    """A heavy vertical rule down the left edge; all content hangs off it."""
    top, bot, u = _geom(w, h)
    s = _scale(h)
    rail = int(w * 0.13)
    x0 = rail + int(w * 0.05)

    def y(f):
        return int(top + u * f)

    return {
        "fields": (
            _f("institution", x0, y(0.00), int(30 * s), "la", p.accent, caps=True, tracking=2),
            _f("certificate_name", x0, y(0.09), int(40 * s), "la", p.ink, caps=True),
            _f("student_name", x0, y(0.26), int(36 * s), "la", p.ink, label="Candidate Name"),
            _f("course", x0, y(0.38), int(24 * s), "la", p.ink2, label="in"),
            _f("grade", x0, y(0.47), int(24 * s), "la", p.accent, label="Grade"),
            _f("issue_date", x0, y(0.56), int(21 * s), "la", p.ink3, label="Issued"),
            _f("student_uid", x0, y(0.64), int(21 * s), "la", p.ink3, label="UID"),
            _f("certificate_number", x0, y(0.72), int(21 * s), "la", p.ink3, label="Registration No"),
            _f("signatory", int(w * 0.72), y(0.92), int(20 * s), "ma", p.ink2),
        ),
        "seal_xy": (int(w * 0.30), y(0.87)), "seal_r": int(min(w, h) * 0.065),
        "signature_xy": (int(w * 0.72), y(0.80)), "signature_size": (int(w * 0.24), int(56 * s)),
        "rules": ((rail, top - 10, rail, bot + 10, 9),),
    }


def _lay_footer_ledger(w, h, p):
    """Bare centred body; every identifier collapsed into one footer row.
    Wide pages only - four labelled values need the measure."""
    top, _bot, u = _geom(w, h)
    s = _scale(h)

    def y(f):
        return int(top + u * f)

    return {
        "fields": (
            _f("institution", w // 2, y(0.02), int(34 * s), "ma", p.accent, caps=True),
            _f("certificate_name", w // 2, y(0.16), int(52 * s), "ma", p.ink, caps=True),
            _f("student_name", w // 2, y(0.36), int(46 * s), "ma", p.ink),
            _f("course", w // 2, y(0.50), int(26 * s), "ma", p.ink2, label="for"),
            _f("signatory", int(w * 0.78), y(0.86), int(20 * s), "ma", p.ink2),
            _f("student_uid", int(w * 0.06), y(0.96), int(19 * s), "la", p.ink3, label="UID"),
            _f("certificate_number", int(w * 0.31), y(0.96), int(19 * s), "la", p.ink3, label="Certificate No"),
            _f("issue_date", int(w * 0.57), y(0.96), int(19 * s), "la", p.ink3, label="Issued"),
            _f("grade", int(w * 0.95), y(0.96), int(19 * s), "ra", p.ink2, label="Grade"),
        ),
        "seal_xy": (int(w * 0.16), y(0.76)), "seal_r": int(min(w, h) * 0.074),
        "signature_xy": (int(w * 0.78), y(0.74)), "signature_size": (int(w * 0.22), int(58 * s)),
        "rules": ((int(w * 0.05), y(0.90), int(w * 0.95), y(0.90), 1),),
        # Four values on one rule: each is bounded by the next, not the margin.
        "measures": {"student_uid": w * 0.23, "certificate_number": w * 0.24,
                     "issue_date": w * 0.20, "grade": w * 0.16},
    }


def _lay_hero_name(w, h, p):
    """The holder's name is the page. Everything else is caption-sized."""
    top, _bot, u = _geom(w, h)
    s = _scale(h)

    def y(f):
        return int(top + u * f)

    return {
        "fields": (
            _f("institution", w // 2, y(0.00), int(24 * s), "ma", p.ink3, caps=True, tracking=4),
            _f("student_name", w // 2, y(0.26), int(62 * s), "ma", p.ink),
            _f("certificate_name", w // 2, y(0.44), int(26 * s), "ma", p.accent, caps=True, tracking=2),
            _f("course", w // 2, y(0.53), int(21 * s), "ma", p.ink2, label="in"),
            _f("grade", int(w * 0.06), y(0.72), int(20 * s), "la", p.ink2, label="Grade"),
            _f("issue_date", int(w * 0.06), y(0.79), int(20 * s), "la", p.ink3, label="Issued"),
            _f("student_uid", int(w * 0.06), y(0.86), int(20 * s), "la", p.ink3, label="UID"),
            _f("certificate_number", int(w * 0.06), y(0.93), int(20 * s), "la", p.ink3, label="Reference No"),
            _f("signatory", int(w * 0.70), y(0.92), int(20 * s), "ma", p.ink2),
        ),
        "seal_xy": (int(w * 0.92), y(0.72)), "seal_r": int(min(w, h) * 0.060),
        "signature_xy": (int(w * 0.70), y(0.80)), "signature_size": (int(w * 0.24), int(54 * s)),
        "measures": {"grade": w * 0.52, "issue_date": w * 0.52,
                     "student_uid": w * 0.52, "certificate_number": w * 0.52},
    }


def _lay_minimal(w, h, p):
    """Sparse and quiet: small type, wide spacing, metadata stacked in a
    corner rather than ruled off."""
    top, _bot, u = _geom(w, h)
    s = _scale(h)

    def y(f):
        return int(top + u * f)

    return {
        "fields": (
            _f("institution", w // 2, y(0.04), int(22 * s), "ma", p.ink3, caps=True, tracking=5),
            _f("certificate_name", w // 2, y(0.22), int(34 * s), "ma", p.ink),
            _f("student_name", w // 2, y(0.36), int(30 * s), "ma", p.ink),
            _f("course", w // 2, y(0.47), int(20 * s), "ma", p.ink2),
            _f("student_uid", int(w * 0.07), y(0.70), int(18 * s), "la", p.ink3, label="UID"),
            _f("certificate_number", int(w * 0.07), y(0.77), int(18 * s), "la", p.ink3, label="Roll No"),
            _f("issue_date", int(w * 0.07), y(0.84), int(18 * s), "la", p.ink3, label="Issued"),
            _f("grade", int(w * 0.07), y(0.91), int(18 * s), "la", p.ink2, label="Grade"),
            _f("signatory", int(w * 0.74), y(0.90), int(19 * s), "ma", p.ink2),
        ),
        "seal_xy": (int(w * 0.90), y(0.30)), "seal_r": int(min(w, h) * 0.052),
        "signature_xy": (int(w * 0.74), y(0.78)), "signature_size": (int(w * 0.22), int(52 * s)),
        "measures": {"student_uid": w * 0.56, "certificate_number": w * 0.56,
                     "issue_date": w * 0.56, "grade": w * 0.56},
    }


def _lay_dense_form(w, h, p):
    """Administrative form: nine tight ruled rows, small type, no ceremony.
    The opposite density extreme from `minimal`, on purpose."""
    top, _bot, u = _geom(w, h)
    s = _scale(h)
    x0 = int(w * 0.07)
    step = 0.072

    def y(f):
        return int(top + u * f)

    order = (("institution", "Institution", 22), ("certificate_name", "Award", 22),
             ("student_name", "Name of the Candidate", 22), ("student_uid", "Holder UID", 19),
             ("course", "Programme", 19), ("grade", "Result", 19),
             ("certificate_number", "Reference No", 19), ("issue_date", "Issued", 19),
             ("completion_date", "Completed", 19))
    rows, rules = [], []
    for i, (name, label, size) in enumerate(order):
        f = 0.02 + step * i
        rows.append(_f(name, x0, y(f), int(size * s), "la",
                       p.ink if i < 3 else p.ink2, label=label))
        rules.append((x0, y(f + 0.052), w - x0, y(f + 0.052), 1))
    return {
        "fields": tuple(rows) + (
            _f("signatory", int(w * 0.72), y(0.92), int(19 * s), "ma", p.ink2),
        ),
        "seal_xy": (int(w * 0.22), y(0.86)), "seal_r": int(min(w, h) * 0.062),
        "signature_xy": (int(w * 0.72), y(0.80)), "signature_size": (int(w * 0.24), int(52 * s)),
        "rules": tuple(rules),
    }


def _lay_right_aligned(w, h, p):
    """Mirror of the ledger: every line hangs off the right margin."""
    top, _bot, u = _geom(w, h)
    s = _scale(h)
    x1 = int(w * 0.92)

    def y(f):
        return int(top + u * f)

    return {
        "fields": (
            _f("institution", x1, y(0.00), int(30 * s), "ra", p.accent, caps=True, tracking=2),
            _f("certificate_name", x1, y(0.09), int(40 * s), "ra", p.ink, caps=True),
            _f("student_name", x1, y(0.26), int(36 * s), "ra", p.ink, label="Name"),
            _f("course", x1, y(0.38), int(23 * s), "ra", p.ink2, label="in"),
            _f("grade", x1, y(0.47), int(23 * s), "ra", p.accent, label="Grade"),
            _f("issue_date", x1, y(0.56), int(20 * s), "ra", p.ink3, label="Issued"),
            _f("student_uid", x1, y(0.64), int(20 * s), "ra", p.ink3, label="UID"),
            _f("certificate_number", x1, y(0.72), int(20 * s), "ra", p.ink3, label="Reference No"),
            _f("signatory", int(w * 0.26), y(0.92), int(20 * s), "ma", p.ink2),
        ),
        "seal_xy": (int(w * 0.80), y(0.87)), "seal_r": int(min(w, h) * 0.062),
        "signature_xy": (int(w * 0.26), y(0.80)), "signature_size": (int(w * 0.24), int(56 * s)),
        "rules": ((int(w * 0.55), y(0.20), x1, y(0.20), 3),),
    }


def _lay_corner_stamp(w, h, p):
    """Masthead pushed into the top-right corner, identifiers into the
    top-left, holder's name alone in the middle."""
    top, _bot, u = _geom(w, h)
    s = _scale(h)

    def y(f):
        return int(top + u * f)

    return {
        "fields": (
            _f("institution", int(w * 0.94), y(0.00), int(26 * s), "ra", p.accent, caps=True),
            _f("certificate_name", int(w * 0.94), y(0.08), int(34 * s), "ra", p.ink, caps=True),
            _f("student_uid", int(w * 0.06), y(0.00), int(19 * s), "la", p.ink3, label="UID"),
            _f("certificate_number", int(w * 0.06), y(0.06), int(19 * s), "la", p.ink3, label="Certificate No"),
            _f("issue_date", int(w * 0.06), y(0.12), int(19 * s), "la", p.ink3, label="Issued"),
            _f("student_name", w // 2, y(0.38), int(44 * s), "ma", p.ink, label="Student Name"),
            _f("course", w // 2, y(0.52), int(24 * s), "ma", p.ink2, label="in"),
            _f("grade", w // 2, y(0.61), int(24 * s), "ma", p.accent, label="Grade"),
            _f("signatory", int(w * 0.28), y(0.92), int(20 * s), "ma", p.ink2),
        ),
        "seal_xy": (int(w * 0.80), y(0.84)), "seal_r": int(min(w, h) * 0.068),
        "signature_xy": (int(w * 0.28), y(0.80)), "signature_size": (int(w * 0.24), int(56 * s)),
        "rules": ((int(w * 0.06), y(0.22), int(w * 0.94), y(0.22), 2),),
        # Masthead right, identifiers left, both in the same top band.
        "measures": {"institution": w * 0.44, "certificate_name": w * 0.44,
                     "student_uid": w * 0.40, "certificate_number": w * 0.40,
                     "issue_date": w * 0.40},
    }


def _lay_split_panel(w, h, p):
    """A ruled vertical split: identifiers in a narrow left panel, the award
    itself on the wide right one."""
    top, bot, u = _geom(w, h)
    s = _scale(h)
    split = int(w * 0.34)
    lx, rcx = int(w * 0.06), split + (w - split) // 2

    def y(f):
        return int(top + u * f)

    return {
        "fields": (
            _f("student_uid", lx, y(0.08), int(19 * s), "la", p.ink3, label="UID"),
            _f("certificate_number", lx, y(0.18), int(19 * s), "la", p.ink3, label="Certificate No"),
            _f("issue_date", lx, y(0.28), int(19 * s), "la", p.ink3, label="Issued"),
            _f("grade", lx, y(0.38), int(21 * s), "la", p.accent, label="Grade"),
            _f("completion_date", lx, y(0.48), int(19 * s), "la", p.ink3, label="Completed"),
            _f("institution", rcx, y(0.02), int(28 * s), "ma", p.accent, caps=True, tracking=1),
            _f("certificate_name", rcx, y(0.14), int(36 * s), "ma", p.ink, caps=True),
            _f("student_name", rcx, y(0.34), int(38 * s), "ma", p.ink, label="Name"),
            _f("course", rcx, y(0.48), int(22 * s), "ma", p.ink2, label="in"),
            _f("signatory", rcx, y(0.90), int(20 * s), "ma", p.ink2),
        ),
        "seal_xy": (int(w * 0.17), y(0.82)), "seal_r": int(min(w, h) * 0.062),
        "signature_xy": (rcx, y(0.78)), "signature_size": (int(w * 0.22), int(56 * s)),
        "rules": ((split, top - 10, split, bot + 10, 3),),
        # Nothing in the left panel may cross the rule.
        "measures": {"student_uid": split - lx - 24, "certificate_number": split - lx - 24,
                     "issue_date": split - lx - 24, "grade": split - lx - 24,
                     "completion_date": split - lx - 24},
    }


LAYOUTS = {
    "centered_formal": _lay_centered_formal,
    "left_ledger": _lay_left_ledger,
    "two_column": _lay_two_column,
    "header_band": _lay_header_band,
    "side_rail": _lay_side_rail,
    "footer_ledger": _lay_footer_ledger,
    "hero_name": _lay_hero_name,
    "minimal": _lay_minimal,
    "dense_form": _lay_dense_form,
    "right_aligned": _lay_right_aligned,
    "corner_stamp": _lay_corner_stamp,
    "split_panel": _lay_split_panel,
}


# --- fitting fields to their measure ---------------------------------------
#
# An archetype places a field and asks for a type size; whether that size fits
# depends on the page width and on the longest value the field can ever hold.
# Rather than hand-tune 44 layouts back into validity, `_build` measures the
# WIDEST value each field can take and steps the size down until it fits.
#
# Measuring the widest *possible* value rather than a sample one matters: the
# field pools are drawn at render time from a seeded RNG, so a layout that
# merely happens to fit the first record generated would collide later, on a
# sample nobody looked at.

_EDGE = 46  # clearance kept between text and the page edge
_MIN_SIZE = 13


def _pool(name, slug):
    """Every value a field can ever be handed, for width measurement."""
    if name == "institution":
        return (INSTITUTIONS[slug],)
    if name == "certificate_name":
        return CERTIFICATE_TITLES
    if name == "course":
        return COURSES
    if name == "grade":
        return GRADES
    if name == "signatory":
        return SIGNATORIES
    if name == "student_name":
        return ("%s %s" % (max(GIVEN_NAMES, key=len), max(FAMILY_NAMES, key=len)),)
    if name == "student_uid":
        return ("USR-" + max(UID_ALPHABET) * 8,)
    if name in ("issue_date", "completion_date"):
        return ("28/12/2025",)
    if name == "certificate_number":
        return ("%s-2025-99999" % slug[:3].upper(),)
    return ("",)  # pragma: no cover - every field name is covered above


def _width_at(spec, slug, size):
    """Width of the widest text this field can render at `size`.

    Mirrors `render` exactly: caps applied, label prefixed, and tracking
    accumulated per glyph rather than assumed.
    """
    fnt = _R.font(size)
    widest = 0.0
    for value in _pool(spec.name, slug):
        if spec.caps:
            value = value.upper()
        text = "%s: %s" % (spec.label, value) if spec.label else value
        if spec.tracking:
            w = sum(fnt.getlength(ch) for ch in text) + spec.tracking * max(0, len(text) - 1)
        else:
            w = fnt.getlength(text)
        widest = max(widest, w)
    return widest


def _measure_for(spec, w, measures):
    """Horizontal room this field has, in pixels."""
    if spec.name in measures:
        return measures[spec.name]
    if spec.anchor[0] == "l":
        return w - _EDGE - spec.x
    if spec.anchor[0] == "r":
        return spec.x - _EDGE
    return 2 * min(spec.x - _EDGE, w - _EDGE - spec.x)


def _fit_fields(fields, slug, w, measures):
    fitted = []
    for spec in fields:
        room = _measure_for(spec, w, measures)
        size = spec.size
        while size > _MIN_SIZE and _width_at(spec, slug, size) > room:
            size -= 1
        fitted.append(spec if size == spec.size else spec._replace(size=size))
    return tuple(fitted)


def _build(slug, layout, page_size, palette, border_style="double",
           seal_style="classic", signature_style="squiggle",
           banner_position="top", version=1):
    p = PALETTES[palette]
    spec = LAYOUTS[layout](page_size[0], page_size[1], p)
    fields = _fit_fields(spec["fields"], slug, page_size[0],
                         spec.get("measures", {}))
    spec = dict(spec, fields=fields)
    return Template(
        slug=slug, version=version, page_size=page_size, bg=p.bg,
        border_color=p.border, accent_color=p.accent,
        seal_xy=spec["seal_xy"], seal_r=spec["seal_r"],
        signature_xy=spec["signature_xy"], signature_size=spec["signature_size"],
        fields=spec["fields"], border_style=border_style, seal_style=seal_style,
        signature_style=signature_style, banner_position=banner_position,
        band=spec.get("band"), rules=spec.get("rules", ()),
    )


# --- the extended families -------------------------------------------------
#
# (slug, layout, page_size, palette, border, seal, signature, banner)
#
# Read down the columns rather than across the rows: every column is a
# structural axis, and no two families share a whole row of them.

_EXTENDED_SPECS = (
    ("harrowfield_diploma", "centered_formal", (1400, 990), "wine", "single", "starburst", "looped", "top"),
    ("kelmscott_award", "centered_formal", (1600, 1050), "indigo", "inset", "ribbon", "squiggle", "bottom"),
    ("ravensmoor_charter", "centered_formal", (1280, 900), "moss", "corners", "square", "angular", "top"),
    ("thornbury_testimonial", "centered_formal", (1180, 1180), "amber", "rules", "classic", "ruled", "bottom"),

    ("windlass_transcript", "left_ledger", (1000, 1420), "slate", "single", "square", "ruled", "top"),
    ("ashgrove_record", "left_ledger", (960, 1360), "clay", "hairline", "classic", "angular", "bottom"),
    ("beckwith_ledger", "left_ledger", (1080, 1500), "sea", "rules", "ribbon", "looped", "top"),
    ("cranmere_statement", "left_ledger", (900, 1280), "graphite", "none", "starburst", "squiggle", "bottom"),

    ("deepdale_certificate", "two_column", (1340, 920), "olive", "double", "classic", "looped", "top"),
    ("elmswick_award", "two_column", (1200, 1200), "plum", "thick", "square", "ruled", "bottom"),
    ("foxbourne_diploma", "two_column", (1000, 1420), "steel", "corners", "ribbon", "angular", "top"),

    ("gildenhall_credential", "header_band", (1400, 990), "indigo", "none", "starburst", "ruled", "bottom"),
    ("hollowmead_award", "header_band", (1500, 1000), "wine", "hairline", "classic", "looped", "top"),
    ("inglewood_certificate", "header_band", (1020, 1440), "sea", "single", "square", "angular", "bottom"),
    ("jessamine_diploma", "header_band", (1280, 900), "fern", "rules", "ribbon", "squiggle", "top"),

    ("kirkmoor_record", "side_rail", (1180, 840), "graphite", "none", "square", "angular", "top"),
    ("larkspur_certificate", "side_rail", (1000, 1420), "amber", "hairline", "classic", "ruled", "bottom"),
    ("maplehurst_award", "side_rail", (1440, 960), "sea", "single", "starburst", "looped", "top"),

    ("northwold_diploma", "footer_ledger", (1500, 1000), "sand", "inset", "ribbon", "squiggle", "bottom"),
    ("oakhaven_charter", "footer_ledger", (1340, 920), "ink", "double", "square", "ruled", "top"),
    ("pinevale_award", "footer_ledger", (1600, 1050), "fern", "corners", "classic", "angular", "bottom"),
    ("quenby_certificate", "footer_ledger", (1280, 1280), "plum", "thick", "starburst", "looped", "top"),

    ("redmarsh_credential", "hero_name", (1400, 990), "graphite", "none", "ribbon", "ruled", "bottom"),
    ("stonebrook_award", "hero_name", (1180, 840), "wine", "rules", "classic", "looped", "top"),
    ("tarnwick_diploma", "hero_name", (1020, 1440), "olive", "hairline", "square", "angular", "bottom"),
    ("uppermill_certificate", "hero_name", (1500, 1000), "slate", "corners", "starburst", "squiggle", "top"),

    ("valeford_testimonial", "minimal", (1200, 1200), "ink", "none", "classic", "ruled", "bottom"),
    ("westmarch_award", "minimal", (1340, 920), "sand", "hairline", "square", "angular", "top"),
    ("yewbank_certificate", "minimal", (960, 1360), "steel", "rules", "ribbon", "looped", "bottom"),

    ("zellwood_record", "dense_form", (1000, 1420), "steel", "thick", "square", "ruled", "top"),
    ("ambersley_form", "dense_form", (1080, 1500), "graphite", "hairline", "classic", "angular", "bottom"),
    ("bramblewood_register", "dense_form", (1180, 1180), "moss", "none", "starburst", "looped", "top"),
    ("cloudmere_schedule", "dense_form", (900, 1280), "clay", "rules", "ribbon", "squiggle", "bottom"),

    ("drakeshill_diploma", "right_aligned", (1400, 990), "plum", "thick", "classic", "looped", "top"),
    ("everly_award", "right_aligned", (1000, 1420), "amber", "inset", "ribbon", "ruled", "bottom"),
    ("fernwick_certificate", "right_aligned", (1280, 900), "indigo", "corners", "square", "angular", "bottom"),

    ("greystone_charter", "corner_stamp", (1500, 1000), "olive", "none", "starburst", "ruled", "bottom"),
    ("hartsmere_diploma", "corner_stamp", (1180, 840), "sea", "double", "ribbon", "squiggle", "top"),
    ("ivybridge_award", "corner_stamp", (1020, 1440), "wine", "rules", "classic", "looped", "bottom"),
    ("junipar_certificate", "corner_stamp", (1600, 1050), "fern", "hairline", "square", "angular", "top"),

    ("kestrelmoor_record", "split_panel", (1440, 960), "clay", "single", "square", "angular", "bottom"),
    ("linderby_credential", "split_panel", (1200, 1200), "sand", "corners", "starburst", "ruled", "top"),
    ("moorcroft_award", "split_panel", (1340, 920), "graphite", "thick", "classic", "looped", "bottom"),
    ("netherfield_diploma", "split_panel", (1000, 1420), "moss", "inset", "ribbon", "squiggle", "top"),
)

# --- invented content ------------------------------------------------------
#
# All fictional. Institution names pair an invented place-stem with a generic
# academic suffix; none is intended to denote a real body.

INSTITUTIONS = {
    "aventine_diploma": "Aventine Institute of Applied Study",
    "brackenmoor_award": "Brackenmoor Academy of Technical Learning",
    "calder_transcript": "Calderwick College of Further Education",
    "dunmere_record": "Dunmere School of Professional Practice",
    "eastwold_certificate": "Eastwold Centre for Vocational Training",
    "fairholt_diploma": "Fairholt Institute of Continuing Study",
    # Phase 1F-B families. Same construction: an invented place-stem plus a
    # generic academic suffix, deliberately bland and unaffiliated.
    "harrowfield_diploma": "Harrowfield Institute of Applied Science",
    "kelmscott_award": "Kelmscott Academy of Technical Studies",
    "ravensmoor_charter": "Ravensmoor College of Professional Practice",
    "thornbury_testimonial": "Thornbury School of Vocational Training",
    "windlass_transcript": "Windlass Centre for Continuing Education",
    "ashgrove_record": "Ashgrove Institute of Digital Practice",
    "beckwith_ledger": "Beckwith Polytechnic of Applied Learning",
    "cranmere_statement": "Cranmere Academy of Systems Practice",
    "deepdale_certificate": "Deepdale College of Advanced Study",
    "elmswick_award": "Elmswick Institute for Professional Certification",
    "foxbourne_diploma": "Foxbourne School of Applied Computing",
    "gildenhall_credential": "Gildenhall Institute of Applied Study",
    "hollowmead_award": "Hollowmead Academy of Technical Learning",
    "inglewood_certificate": "Inglewood College of Further Education",
    "jessamine_diploma": "Jessamine School of Professional Practice",
    "kirkmoor_record": "Kirkmoor Centre for Vocational Training",
    "larkspur_certificate": "Larkspur Institute of Continuing Study",
    "maplehurst_award": "Maplehurst Academy of Applied Science",
    "northwold_diploma": "Northwold College of Technical Studies",
    "oakhaven_charter": "Oakhaven Institute of Professional Practice",
    "pinevale_award": "Pinevale School of Vocational Learning",
    "quenby_certificate": "Quenby Centre for Applied Education",
    "redmarsh_credential": "Redmarsh Institute of Digital Study",
    "stonebrook_award": "Stonebrook Polytechnic of Technical Practice",
    "tarnwick_diploma": "Tarnwick Academy of Systems Learning",
    "uppermill_certificate": "Uppermill College of Applied Study",
    "valeford_testimonial": "Valeford Institute for Professional Training",
    "westmarch_award": "Westmarch School of Advanced Practice",
    "yewbank_certificate": "Yewbank Centre for Technical Education",
    "zellwood_record": "Zellwood Institute of Applied Computing",
    "ambersley_form": "Ambersley Academy of Continuing Practice",
    "bramblewood_register": "Bramblewood College of Vocational Study",
    "cloudmere_schedule": "Cloudmere School of Technical Certification",
    "drakeshill_diploma": "Drakeshill Institute of Professional Learning",
    "everly_award": "Everly Academy of Applied Practice",
    "fernwick_certificate": "Fernwick College of Digital Education",
    "greystone_charter": "Greystone Institute of Advanced Training",
    "hartsmere_diploma": "Hartsmere School of Applied Systems",
    "ivybridge_award": "Ivybridge Centre for Professional Study",
    "junipar_certificate": "Junipar Academy of Technical Certification",
    "kestrelmoor_record": "Kestrelmoor Institute of Vocational Science",
    "linderby_credential": "Linderby College of Continuing Practice",
    "moorcroft_award": "Moorcroft Polytechnic of Applied Study",
    "netherfield_diploma": "Netherfield Institute of Technical Learning",
}

CERTIFICATE_TITLES = (
    "Certificate of Completion",
    "Diploma in Applied Practice",
    "Award of Achievement",
    "Certificate of Proficiency",
    "Statement of Attainment",
    "Advanced Certificate",
)

COURSES = (
    "Applied Data Practice", "Information Systems Design", "Network Administration",
    "Software Construction", "Digital Records Management", "Applied Statistics",
    "Systems Analysis", "Human-Computer Interaction", "Database Engineering",
    "Cryptographic Practice", "Technical Communication", "Quality Assurance",
)

# Invented given/family names. Chosen to be unremarkable and not to denote any
# particular real person.
GIVEN_NAMES = (
    "Ariv", "Brenna", "Corin", "Delia", "Emrys", "Fenna", "Goran", "Halcyon",
    "Ilse", "Joris", "Kesia", "Lorne", "Marek", "Nerys", "Oriel", "Pell",
    "Quillon", "Rhoda", "Sable", "Torin", "Ulla", "Verity", "Wren", "Yarrow",
)
FAMILY_NAMES = (
    "Ashdown", "Blackwood", "Carrow", "Dunmoor", "Ellery", "Fenwick", "Garrow",
    "Hallam", "Ibbetson", "Jarrow", "Keld", "Lindow", "Merrick", "Nettle",
    "Ormond", "Pemberton", "Quarry", "Ravenhill", "Stanmore", "Thorne",
    "Underhill", "Vance", "Whitlock", "Yardley",
)

SIGNATORIES = (
    "Registrar", "Director of Studies", "Head of Faculty",
    "Academic Registrar", "Programme Director", "Dean of Learning",
)

GRADES = ("A+", "A", "A-", "B+", "B", "B-", "C+", "C", "Distinction",
          "Merit", "Pass", "78.4%", "84.2%", "91.0%", "66.5%")

# Matches the application's own USR-XXXXXXXX shape so extracted-field logic can
# be exercised. These identifiers are randomly generated and denote nobody.
UID_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def synthetic_record(template, rng) -> dict:
    """Build one certificate's fictional field values from a seeded RNG."""
    given = rng.choice(GIVEN_NAMES)
    family = rng.choice(FAMILY_NAMES)
    uid = "USR-" + "".join(rng.choice(UID_ALPHABET) for _ in range(8))
    year = rng.randint(2018, 2025)
    month = rng.randint(1, 12)
    day = rng.randint(1, 28)
    # Completion PRECEDES issue: a body awards the credential after the work is
    # finished. That ordering is what gives `date_order_violation` something to
    # detect - it is False on every genuine page here, and can only become True
    # when a date_alteration moves one of the two past the other. Phase 1F-D
    # found the feature dead (0 of 1000) because no page carried a second date
    # at all.
    issued = datetime.date(year, month, day)
    completed = issued - datetime.timedelta(days=rng.randint(7, 150))
    return {
        "institution": INSTITUTIONS[template.slug],
        "certificate_name": rng.choice(CERTIFICATE_TITLES),
        "student_name": "%s %s" % (given, family),
        "student_uid": uid,
        "course": rng.choice(COURSES),
        "issue_date": "%02d/%02d/%04d" % (day, month, year),
        "completion_date": completed.strftime("%d/%m/%Y"),
        "certificate_number": "%s-%04d-%05d" % (
            template.slug[:3].upper(), year, rng.randint(0, 99999)),
        "grade": rng.choice(GRADES),
        "signatory": rng.choice(SIGNATORIES),
    }



EXTENDED_TEMPLATES = tuple(_build(*spec) for spec in _EXTENDED_SPECS)

TEMPLATES = FOUNDING_TEMPLATES + EXTENDED_TEMPLATES

BY_ID = {template_id(t): t for t in TEMPLATES}
TEMPLATE_IDS = tuple(sorted(BY_ID))

# Whole families held out of training entirely (DATASET.md 11 asks for 8-12),
# so the test set can answer "does this work on a layout the model has never
# seen?" rather than only "does it work on unseen samples of layouts it knows".
#
# TWO WHOLE ARCHETYPES are held out, not ten scattered families. Holding out
# one `right_aligned` family while three others stay in train would mean the
# model had already learned right-aligned pages and the holdout measured only
# an unseen palette. `right_aligned` and `minimal` appear nowhere in train,
# val or test, so the structure itself is genuinely unseen. The remaining four
# are single families from four further archetypes - a weaker holdout by
# construction, and reported as such.
#
# The selection is also the one free lever over split balance, and it was
# used: `split_for` hashes 50 templates to 56/28/16, and drawing the four
# singles from the over-full val bucket returns the seen families to roughly
# 60/20/20. Stated plainly because it IS a choice - the ratio is not something
# the hash produced on its own. It biases nothing: which bucket a template
# hashes into is arbitrary and uncorrelated with any property of the layout.
UNSEEN_TEMPLATES = (
    # every `right_aligned` family
    "synthcert:drakeshill_diploma_v1",
    "synthcert:everly_award_v1",
    "synthcert:fernwick_certificate_v1",
    # every `minimal` family
    "synthcert:valeford_testimonial_v1",
    "synthcert:westmarch_award_v1",
    "synthcert:yewbank_certificate_v1",
    # one family each from four further archetypes
    "synthcert:ravensmoor_charter_v1",        # centered_formal
    "synthcert:ashgrove_record_v1",           # left_ledger
    "synthcert:elmswick_award_v1",            # two_column
    "synthcert:northwold_diploma_v1",         # footer_ledger
)
