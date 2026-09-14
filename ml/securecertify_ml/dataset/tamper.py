"""Controlled tampering engine.

Eleven operations, matching the Phase 1C taxonomy. Each takes a rendered
genuine certificate plus the field boxes the renderer recorded, and returns a
modified image with the exact parameters used.

Design rules:

  * TARGETED, NOT GUESSED. Operations use the renderer's recorded bounding
    boxes, so "grade alteration" provably alters the grade rather than a
    patch of background that happens to be near it.
  * DETERMINISTIC. Every choice comes from a seeded `random.Random`. The same
    (parent, manipulation, severity, seed) always yields the same bytes.
  * PARAMETERS RECORDED. Each returns the values it used, stored in the
    manifest's `generator_params`. A sample nobody can regenerate cannot be
    reviewed.
  * SEVERITY IS REAL. `subtle` edits are small and metric-preserving;
    `obvious` ones are visibly wrong. Recall must be reported per tier, so
    the tiers have to actually differ.

`benign_recompression` lives here too, but it is NOT a forgery: it is
label 0. Without it in the training set the model learns "JPEG artifacts imply
forged" and accuses every legitimately re-saved certificate.
"""

from __future__ import annotations

import re

from PIL import Image, ImageDraw

from . import render as R
from . import templates as T

SEVERITIES = ("subtle", "moderate", "obvious")

# Manipulations this engine can produce, and the fields they target.
TEXT_FIELD_OPS = {
    "name_alteration": ("student_name",),
    "id_alteration": ("student_uid",),
    "date_alteration": ("issue_date", "completion_date"),
    "grade_alteration": ("grade",),
    "certificate_number_alteration": ("certificate_number",),
    "text_replacement": ("course", "certificate_name", "institution", "signatory"),
}

ALL_MANIPULATIONS = tuple(TEXT_FIELD_OPS) + (
    "seal_signature_manipulation",
    "copy_paste_region",
    "font_layout_inconsistency",
    "partial_replacement",
    "benign_recompression",
)

# Which are genuine despite being generated. Mirrors manifest.GENUINE_MANIPULATIONS.
GENUINE_OPS = frozenset({"benign_recompression"})


class TamperError(Exception):
    """The requested manipulation cannot be applied to this sample."""


# --- helpers ---------------------------------------------------------------

def _text_fields(boxes):
    """Targetable text fields: everything except the drawn regions and the
    reserved banner entry.

    The banner is excluded by name, not by convention. `_apply_font_layout`
    re-renders whatever it is handed using `record.get(field)`; pointed at the
    banner it would find no such record key and blank the synthetic-sample
    warning off the page. That warning is a handling guarantee, not decoration.
    """
    return [k for k in boxes if k not in R.NON_FIELD_KEYS]


def _bg_patch(image, box, pad=3):
    """Sample the background colour just outside a field's box.

    Used to erase text before rewriting it. Sampling the actual page rather
    than assuming white matters: templates have tinted backgrounds, and a
    white rectangle would be a giveaway no detector should need to find.
    """
    x0, y0, x1, y1 = box
    w, h = image.size
    sx = max(0, min(w - 1, x0 - pad - 6))
    sy = max(0, min(h - 1, (y0 + y1) // 2))
    return image.getpixel((sx, sy))


def _erase(image, box, pad=4):
    draw = ImageDraw.Draw(image)
    x0, y0, x1, y1 = box
    draw.rectangle([x0 - pad, y0 - pad, x1 + pad, y1 + pad],
                   fill=_bg_patch(image, box, pad))


def _redraw(image, spec_box, text, size=None, color=None, dx=0, dy=0):
    """Draw replacement text using the field's own recorded geometry.

    Tracking is inherited from the box, so a `subtle` edit on a letter-spaced
    field stays metric-preserving instead of collapsing to normal spacing and
    announcing itself.
    """
    draw = ImageDraw.Draw(image)
    fnt = R.font(size or spec_box["size"])
    x, y = spec_box["xy"]
    R.draw_text(draw, (x + dx, y + dy), text, fnt, spec_box["anchor"],
                tuple(color or spec_box["color"]), spec_box.get("tracking", 0))


def _field_text(spec_box, value):
    label = spec_box.get("label")
    value = value.upper() if spec_box.get("caps") else value
    return "%s: %s" % (label, value) if label else value


def _shift_digits(text, rng, amount):
    """Change digits in a string without changing its length.

    Length preservation is what makes a `subtle` date or grade edit hard: the
    surrounding layout does not move, so only the glyph rendering itself
    betrays the edit.
    """
    chars = list(text)
    digit_positions = [i for i, c in enumerate(chars) if c.isdigit()]
    if not digit_positions:
        return text
    for i in rng.sample(digit_positions, min(amount, len(digit_positions))):
        original = chars[i]
        choices = [d for d in "0123456789" if d != original]
        chars[i] = rng.choice(choices)
    return "".join(chars)


_DATE_RE = re.compile(r"^(\d{1,2})([/\-.])(\d{1,2})\2(\d{4})$")


def _shift_date(text, rng, severity):
    """Alter a printed date to a DIFFERENT date that is still a real one.

    `_shift_digits` treats a date as a bag of digits, so it can turn
    16/03/2022 into 16/03/9025. Phase 1F-D found deltas up to 2,556,707 days
    that way - roughly seven thousand years. That is not a forgery anyone would
    attempt and not a case worth training on: a certificate dated 9025 is
    caught by a human in the time it takes to read it, and it drags the feature
    distribution around for no gain.

    So the day, month and year are moved as DATE COMPONENTS, inside their own
    ranges, keeping the field's width and separator. Severity controls the
    distance, and the result stays inside a span a real dispute could involve.

    Returns None when the text is not a date this can parse, and the caller
    falls back to the digit shift - guessing at an unrecognised format would be
    worse than the behaviour that is already known.
    """
    match = _DATE_RE.match(text.strip())
    if not match:
        return None
    day, sep, month, year = (int(match.group(1)), match.group(2),
                             int(match.group(3)), int(match.group(4)))

    # Days, months, years. `obvious` may move the year; `subtle` never does,
    # which is what keeps the tiers meaningfully different.
    spread = {"subtle": (3, 0, 0), "moderate": (10, 2, 1), "obvious": (20, 6, 4)}[severity]
    for _ in range(12):
        new_day = day + rng.randint(-spread[0], spread[0])
        new_month = month + rng.randint(-spread[1], spread[1])
        new_year = year + rng.randint(-spread[2], spread[2])
        new_day = min(28, max(1, new_day))
        new_month = min(12, max(1, new_month))
        if (new_day, new_month, new_year) != (day, month, year):
            return "%02d%s%02d%s%04d" % (new_day, sep, new_month, sep, new_year)
    return None


def _ensure_changed(original, replacement, rng):
    """Guarantee the replacement differs from the value already on the page.

    A "manipulation" that reproduces the original erases the field and redraws
    the same glyphs, producing a **label-1 sample byte-identical to its
    label-0 parent** - a pair that tells the model one image belongs to both
    classes, and that no downstream check would attribute to the tamper engine.

    Each branch above now draws from a pool with the current value excluded,
    so this is a backstop for the combinations that can still collide (a
    `moderate` name edit re-drawing both halves, say). It is deliberately
    last: a guard that fires often would be hiding a broken pool.
    """
    if replacement != original:
        return replacement
    if any(c.isdigit() for c in original):
        shifted = _shift_digits(original, rng, 1)
        if shifted != original:
            return shifted
    letters = [i for i, c in enumerate(original) if c.isalpha()]
    if letters:
        chars = list(original)
        i = rng.choice(letters)
        pool = [c for c in T.UID_ALPHABET if c.isalpha() and c != chars[i].upper()]
        chars[i] = rng.choice(pool) if chars[i].isupper() else rng.choice(pool).lower()
        return "".join(chars)
    raise TamperError("no replacement differing from %r could be derived" % (original,))


# --- text-field manipulations ---------------------------------------------

def _apply_text_field(image, boxes, record, rng, manipulation, severity):
    candidates = [f for f in TEXT_FIELD_OPS[manipulation] if f in boxes]
    if not candidates:
        raise TamperError("no target field for %s" % manipulation)
    field = rng.choice(candidates)
    spec_box = boxes[field]
    original = str(record.get(field, ""))

    if manipulation == "name_alteration":
        if severity == "subtle":
            # One surname swapped; same shape, plausible at a glance. The
            # surname already on the page is excluded - see `_ensure_changed`.
            given, _, surname = original.partition(" ")
            replacement = "%s %s" % (
                given, rng.choice([f for f in T.FAMILY_NAMES if f != surname]))
        elif severity == "moderate":
            replacement = "%s %s" % (rng.choice(T.GIVEN_NAMES), rng.choice(T.FAMILY_NAMES))
        else:
            replacement = "%s %s-%s" % (rng.choice(T.GIVEN_NAMES),
                                        rng.choice(T.FAMILY_NAMES),
                                        rng.choice(T.FAMILY_NAMES))
    elif manipulation == "id_alteration":
        digits = 1 if severity == "subtle" else (3 if severity == "moderate" else 6)
        body = original[4:] if original.startswith("USR-") else original
        chars = list(body)
        for i in rng.sample(range(len(chars)), min(digits, len(chars))):
            # Excluding the character already there is what makes this an
            # alteration rather than a coin flip: drawing freely from the
            # alphabet reproduces the same character 1 time in 32, and a
            # single-character `subtle` edit would then change nothing.
            chars[i] = rng.choice([c for c in T.UID_ALPHABET if c != chars[i]])
        replacement = "USR-" + "".join(chars)
    elif manipulation == "date_alteration":
        # A date is moved as a date, not as a bag of digits - see `_shift_date`.
        # The digit shift stays as the fallback for a format it cannot parse.
        replacement = _shift_date(original, rng, severity)
        if replacement is None:
            replacement = _shift_digits(original, rng,
                                        {"subtle": 1, "moderate": 2, "obvious": 3}[severity])
    elif manipulation == "grade_alteration":
        better = ("A+", "A", "Distinction", "97.5%", "94.0%")
        if severity == "subtle" and any(c.isdigit() for c in original):
            replacement = _shift_digits(original, rng, 1)
        else:
            replacement = rng.choice([g for g in better if g != original])
    elif manipulation == "certificate_number_alteration":
        digits = 1 if severity == "subtle" else (3 if severity == "moderate" else 5)
        replacement = _shift_digits(original, rng, digits)
    else:  # text_replacement
        pool = {
            "course": T.COURSES, "certificate_name": T.CERTIFICATE_TITLES,
            "institution": tuple(T.INSTITUTIONS.values()), "signatory": T.SIGNATORIES,
        }[field]
        replacement = rng.choice([v for v in pool if v != original]) if len(pool) > 1 else original

    replacement = _ensure_changed(original, replacement, rng)

    _erase(image, spec_box["box"])
    # An obvious edit is rendered slightly off-metric; a subtle one matches the
    # page exactly. This is the signal the visual stage is meant to learn.
    size_delta = {"subtle": 0, "moderate": 1, "obvious": 3}[severity]
    offset = {"subtle": 0, "moderate": 1, "obvious": 3}[severity]
    _redraw(image, spec_box, _field_text(spec_box, replacement),
            size=spec_box["size"] + size_delta,
            dx=rng.choice([-offset, offset]), dy=rng.choice([-offset, offset]))

    return {"field": field, "original": original, "replacement": replacement,
            "size_delta": size_delta, "offset": offset}


# --- graphic manipulations -------------------------------------------------

def _apply_seal_signature(image, boxes, record, rng, severity):
    target = rng.choice([k for k in ("seal", "signature") if k in boxes])
    box = boxes[target]["box"]
    region = image.crop(box)

    if severity == "subtle":
        dx, dy, scale = rng.choice([-6, 6]), rng.choice([-6, 6]), 1.0
    elif severity == "moderate":
        dx, dy, scale = rng.choice([-22, 22]), rng.choice([-16, 16]), 1.08
    else:
        dx, dy, scale = rng.choice([-60, 60]), rng.choice([-40, 40]), 1.25

    _erase(image, box, pad=2)
    if scale != 1.0:
        region = region.resize((max(1, int(region.width * scale)),
                                max(1, int(region.height * scale))), Image.LANCZOS)
    image.paste(region, (int(box[0] + dx), int(box[1] + dy)))
    return {"target": target, "dx": dx, "dy": dy, "scale": scale}


def _differs_at(image, region, x, y):
    """Would pasting `region` at (x, y) actually change the page?"""
    here = image.crop((x, y, x + region.width, y + region.height))
    return here.tobytes() != region.tobytes()


def _survives_banner(image, region, x, y, banner):
    """Would that paste still differ once the banner is re-asserted?

    `apply` repaints the synthetic-sample warning after every operation, so a
    paste that lands inside that band is undone completely and the page comes
    back byte-identical to its parent - which the post-condition in `apply`
    then refuses to emit, aborting the run.

    Phase 1G hit this at 6,000 samples: a short field box (a two-character
    grade, say) is small enough to fit entirely inside the banner, and at
    `moderate` spread it eventually lands there. `_differs_at` said yes, the
    banner restore said no, and the guard was right to stop.

    Asking the real question HERE, where the offset is still being chosen,
    turns an aborted run into a different offset. The cheap geometric answers
    come first; only a partial overlap - the one case geometry cannot settle -
    rebuilds the page to check.
    """
    if not banner:
        return True
    bx0, by0, bx1, by1 = banner
    rx0, ry0 = x, y
    rx1, ry1 = x + region.width, y + region.height
    if rx1 <= bx0 or rx0 >= bx1 or ry1 <= by0 or ry0 >= by1:
        return True                      # no overlap: nothing gets undone
    if rx0 >= bx0 and ry0 >= by0 and rx1 <= bx1 and ry1 <= by1:
        return False                     # wholly inside: undone completely
    probe = image.copy()
    probe.paste(region, (x, y))
    R.restore_banner(probe, banner)
    return probe.tobytes() != image.tobytes()


def _apply_copy_paste(image, boxes, record, rng, severity):
    """Clone a region of the page onto another part of the same page."""
    text_fields = _text_fields(boxes)
    src_field = rng.choice(text_fields)
    box = boxes[src_field]["box"]
    region = image.crop(box)
    width, height = image.size
    spread = {"subtle": 40, "moderate": 120, "obvious": 260}[severity]

    # Offsets are drawn one at a time and the first usable one wins, so the
    # overwhelmingly common case consumes exactly the two draws it always did
    # and produces exactly the bytes it always did. Retries happen only when
    # the paste would be a no-op - an offset of (0, 0), or a clamp that puts
    # the region back where it came from. That would yield a label-1 sample
    # byte-identical to its label-0 parent.
    banner = (boxes.get(R.BANNER_KEY) or {}).get("box")
    spot = None
    for _ in range(12):
        dx = rng.randint(-spread, spread)
        dy = rng.randint(-spread, spread)
        x = int(max(0, min(width - region.width, box[0] + dx)))
        y = int(max(0, min(height - region.height, box[1] + dy)))
        # Both questions, in cost order: does the paste change anything, and
        # does that change survive the banner being repainted over it.
        if _differs_at(image, region, x, y) and _survives_banner(
                image, region, x, y, banner):
            spot = (x, y)
            break
    if spot is None:
        raise TamperError("no copy_paste_region offset would change the page")

    image.paste(region, spot)
    return {"source_field": src_field, "paste_xy": [spot[0], spot[1]],
            "region_size": [region.width, region.height]}


def _apply_font_layout(image, boxes, record, rng, severity):
    """Re-render one line off-metric: wrong size, spacing or baseline."""
    text_fields = _text_fields(boxes)
    field = rng.choice(text_fields)
    spec_box = boxes[field]
    value = str(record.get(field, ""))

    size_delta = {"subtle": 2, "moderate": 5, "obvious": 9}[severity]
    baseline = {"subtle": 2, "moderate": 6, "obvious": 14}[severity]
    _erase(image, spec_box["box"])
    _redraw(image, spec_box, _field_text(spec_box, value),
            size=spec_box["size"] + size_delta, dy=baseline)
    return {"field": field, "size_delta": size_delta, "baseline_shift": baseline}


def _apply_partial_replacement(image, boxes, record, rng, severity, donor=None):
    """Composite a block taken from a DIFFERENT certificate.

    Needs a donor page; without one the operation is refused rather than
    silently downgraded to something else.
    """
    if donor is None:
        raise TamperError("partial_replacement requires a donor image")
    frac = {"subtle": 0.10, "moderate": 0.20, "obvious": 0.34}[severity]
    width, height = image.size
    bw, bh = int(width * frac), int(height * frac)
    donor_resized = donor if donor.size == image.size else donor.resize(image.size, Image.LANCZOS)

    # As in copy_paste: first usable position wins, so the common case is
    # unchanged. A small `subtle` block can land on background the donor
    # matches exactly - most likely when donor and target share a palette -
    # and compositing it would change nothing at all.
    banner = (boxes.get(R.BANNER_KEY) or {}).get("box")
    placed = None
    for _ in range(12):
        x = rng.randint(0, max(0, width - bw))
        y = rng.randint(0, max(0, height - bh))
        block = donor_resized.crop((x, y, x + bw, y + bh))
        # A block this size cannot fit inside the banner, but it can overlap
        # it, and the same question applies: what survives the repaint.
        if _differs_at(image, block, x, y) and _survives_banner(
                image, block, x, y, banner):
            placed = (x, y, block)
            break
    if placed is None:
        raise TamperError("no partial_replacement block would change the page")

    x, y, block = placed
    image.paste(block, (x, y))
    return {"block_xy": [x, y], "block_size": [bw, bh], "fraction": frac}


# Which capture routes each severity models. Every name here is a member of
# render.LOSSY_PROFILES, which is itself a SUBSET of the family genuine parents
# and tampered children draw from. That containment is the whole point: it is
# what makes it impossible for any file-size threshold to isolate this class.
# See the "delivery capture" note in render.py for what went wrong without it.
_BENIGN_CAPTURE = {
    "subtle": ("scan_fine", "scan_office"),
    "moderate": ("scan_office", "rescan", "photo"),
    "obvious": ("photo", "photo_poor"),
}


def _apply_benign_recompression(image, boxes, record, rng, severity):
    """NOT a forgery. Re-encode / resize the way a real re-save would.

    Labelled genuine on purpose - see the module docstring.

    The quality table this used to carry privately is gone. It now draws from
    the SHARED capture family in render.py, because a private table is exactly
    how this class ended up as the only one on the lossy side of an 89KB gap.
    """
    profile = R.PROFILES_BY_NAME[rng.choice(_BENIGN_CAPTURE[severity])]
    return R.apply_capture(image, profile)


# --- entry point -----------------------------------------------------------

def apply(image, boxes, record, manipulation: str, severity: str, seed: int,
          donor=None, local_capture=None):
    """Apply one manipulation. Returns (new_image, params).

    The input image is never mutated - callers keep the genuine page intact,
    because it is the parent of the whole lineage and its hash is recorded.

    `local_capture` is the Phase 2F realism option. When a `render.LocalCapture`
    is passed, the pixels this manipulation actually moved are re-encoded with
    their own quality and noise before the page is delivered, so the edited
    region carries a compression history distinct from the paper around it.
    Passing None - the default, and what the baseline corpus uses - leaves the
    operation and its bytes exactly as they were.

    It is applied to TAMPERED pages only. `benign_recompression` is excluded
    explicitly below: it is a label-0 sample and giving it a local splice
    artifact would turn a genuine document into a forged one without changing
    its label, which is the single worst thing this generator could do.
    """
    if manipulation not in ALL_MANIPULATIONS:
        raise TamperError("unknown manipulation %r" % manipulation)
    if severity not in SEVERITIES:
        raise TamperError("unknown severity %r" % severity)

    rng = __import__("random").Random(seed)
    work = image.copy()

    if manipulation == "benign_recompression":
        work, params = _apply_benign_recompression(work, boxes, record, rng, severity)
    elif manipulation in TEXT_FIELD_OPS:
        params = _apply_text_field(work, boxes, record, rng, manipulation, severity)
    elif manipulation == "seal_signature_manipulation":
        params = _apply_seal_signature(work, boxes, record, rng, severity)
    elif manipulation == "copy_paste_region":
        params = _apply_copy_paste(work, boxes, record, rng, severity)
    elif manipulation == "font_layout_inconsistency":
        params = _apply_font_layout(work, boxes, record, rng, severity)
    elif manipulation == "partial_replacement":
        params = _apply_partial_replacement(work, boxes, record, rng, severity, donor)
    else:  # pragma: no cover - guarded above
        raise TamperError("unhandled manipulation %r" % manipulation)

    # --- local capture history (Phase 2F) ----------------------------------
    #
    # Before the banner is restored, so the warning is re-asserted last and is
    # never itself re-encoded; and before the page-wide delivery capture, which
    # the caller applies afterwards. The region therefore goes through two
    # encodes on two different lattices, which is what a composited forgery
    # does and what the image-forensic features are built to see.
    if local_capture is not None and manipulation != "benign_recompression":
        work, local_params = R.apply_local_capture(image, work, local_capture, seed)
        params = dict(params, **local_params)

    # The synthetic-sample warning must survive every manipulation. Ops that
    # paste pixels (copy_paste_region, partial_replacement,
    # seal_signature_manipulation) can land on the banner and cover it; a
    # sample that lost the warning would be a file capable of passing as a
    # real credential, which is the one outcome this generator may not
    # produce. Re-asserting it is byte-neutral on the pages that never
    # touched it - see render.draw_banner on why it is idempotent.
    #
    # benign_recompression is excluded because it rescales the whole page: the
    # banner scales with it and is still there, and redrawing at unscaled
    # coordinates would be wrong.
    if manipulation != "benign_recompression" and R.BANNER_KEY in boxes:
        R.restore_banner(work, boxes[R.BANNER_KEY]["box"])

        # Post-condition, checked after the banner is restored so a
        # manipulation that only covered the warning cannot pass as one.
        # Every operation above already avoids its own degenerate cases; this
        # catches whatever they missed, and it raises rather than returning,
        # because emitting a label-1 sample identical to its label-0 parent is
        # a silently corrupt dataset and aborting is a loud one.
        if work.size == image.size and work.tobytes() == image.tobytes():
            raise TamperError(
                "%s/%s left the page unchanged" % (manipulation, severity))

    params = dict(params)
    params.update({"manipulation": manipulation, "severity": severity, "seed": seed})
    return work, params
