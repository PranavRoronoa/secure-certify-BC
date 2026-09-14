#!/usr/bin/env python
"""Image-forensics feature tests.

    ml/.venv/Scripts/python.exe ml/tests/test_imaging.py

Exit 0 only when every assertion passes. Same convention as the other suites.

WHAT THESE TESTS ARE FOR
------------------------
Each of the 18 features gets four questions asked of it, and the fourth is the
one that matters most:

  1. DETERMINISM - the same file twice gives the same value, bit for bit.
  2. TYPE AND BOUNDS - the value is what the schema says it is, and inside the
     domain the schema declares. A value outside its bounds is dropped by the
     extractor's sink, so a feature that quietly produces one disappears from
     the vector without anyone being told.
  3. MISSING HANDLING - a feature that cannot be computed is ABSENT, never 0.0.
     This is the promise the whole sparse contract rests on, and it is checked
     against images built to defeat each feature in turn.
  4. NO FORBIDDEN INPUTS - `image_forensics` takes a path and a size. The tests
     prove the value does not change when the filename, the record, the label
     or anything else around the file changes, because the only way to prove a
     function ignores something is to change it and watch nothing happen.

Where a feature can be shown to separate a genuine page from a tampered one,
that is asserted on CONSTRUCTED images - a page and the same page with a region
pasted over it - rather than on corpus labels. A test that asserted a corpus
statistic would be testing the generator.

Deliberately NOT asserted: that any feature is useful on the 6,000-sample
corpus. Three of them are not, the readiness report says which and why, and
pinning that here would be pinning a property of the dataset.
"""

from __future__ import annotations

import io
import os
import re
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from securecertify_ml.features import imaging as I             # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402

PASSED = 0
FAILED = 0
TMP = tempfile.mkdtemp(prefix="securecertify_imaging_")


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


# --- fixtures ---------------------------------------------------------------
#
# Built here rather than taken from the corpus, so each feature can be pointed
# at an image constructed to exercise exactly it.

import numpy as np                                             # noqa: E402
from PIL import Image, ImageDraw                               # noqa: E402


def _page(width=640, height=480, lines=8, noise=0, seed=7):
    """A synthetic document: white paper, a border, and rows of text-like marks."""

    image = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(image)
    draw.rectangle([8, 8, width - 9, height - 9], outline=(30, 30, 30), width=3)

    rng = np.random.default_rng(seed)
    for row in range(lines):
        # 37, not 40. A row pitch that is a multiple of 8 aliases onto the
        # 8-phase blockiness profile and makes a plain PNG look like it carries
        # a JPEG grid - an artefact of the fixture, not of the detector.
        y = 60 + row * 37
        x = 40
        while x < width - 80:
            w = int(rng.integers(6, 18))
            # Varying heights on a shared bottom edge, which is what a baseline
            # is. Uniform boxes would make every baseline fit exact and the
            # drift identically zero.
            top = y + int(rng.integers(0, 5))
            draw.rectangle([x, top, x + w, y + 16], fill=(20, 20, 20))
            x += w + int(rng.integers(4, 9))
    if noise:
        array = np.asarray(image, dtype=np.int16)
        array = array + rng.integers(-noise, noise + 1, array.shape)
        image = Image.fromarray(np.clip(array, 0, 255).astype(np.uint8))
    return image


def _save(image, name, **kwargs):
    path = os.path.join(TMP, name)
    image.save(path, **kwargs)
    return path


PLAIN_PNG = _save(_page(), "plain.png")
NOISY_PNG = _save(_page(noise=12, seed=11), "noisy.png")
BLANK_PNG = _save(Image.new("RGB", (400, 300), (255, 255, 255)), "blank.png")
GREY_PNG = _save(_page().convert("L"), "grey.png")
JPEG_Q40 = _save(_page(), "q40.jpg", format="JPEG", quality=40)
JPEG_Q90 = _save(_page(), "q90.jpg", format="JPEG", quality=90)
TINY_PNG = _save(Image.new("RGB", (12, 9), (255, 255, 255)), "tiny.png")

PLAIN, _notes = I.image_forensics(PLAIN_PNG)


# --- the 18 features are exactly the schema's -------------------------------

section("the module implements exactly the schema's 18 visual future features")

schema_targets = tuple(
    f.name for f in S.FEATURES
    if f.group == "visual" and f.availability == "future_derived")

check("the schema declares 18 of them", len(schema_targets) == 18)
check("the module claims exactly those 18",
      tuple(I.IMAGE_FORENSIC_FEATURES) == schema_targets,
      "%r" % (set(I.IMAGE_FORENSIC_FEATURES) ^ set(schema_targets),))
check("they are in canonical schema order",
      list(I.IMAGE_FORENSIC_FEATURES)
      == sorted(I.IMAGE_FORENSIC_FEATURES, key=lambda n: S.FEATURE_INDEX[n]))
check("the module writes nothing outside them",
      set(PLAIN) <= set(I.IMAGE_FORENSIC_FEATURES))
check("the two remaining future features are the model scores, untouched",
      set(S.names_for(availability=S.FUTURE_DERIVED))
      - set(I.IMAGE_FORENSIC_FEATURES)
      == {"visual_cnn_score", "anomaly_iforest_score"})
check("the 28 available_now features are not touched by this module",
      not set(I.IMAGE_FORENSIC_FEATURES)
      & set(S.names_for(availability=S.AVAILABLE_NOW)))
check("the schema fingerprint is unchanged",
      S.schema_fingerprint()
      == "f05735f4fe195441ae029a6d5478638bea9afaabd2068d4fc95caa9f89b4d4f0")


# --- determinism ------------------------------------------------------------

section("every feature is deterministic")

again, _n2 = I.image_forensics(PLAIN_PNG)
check("two runs on one file produce identical keys", set(PLAIN) == set(again))
mismatched = [n for n in PLAIN if PLAIN[n] != again[n]]
check("two runs produce bit-identical values on all %d computed features"
      % len(PLAIN), not mismatched, str(mismatched))

third, _n3 = I.image_forensics(NOISY_PNG)
fourth, _n4 = I.image_forensics(NOISY_PNG)
check("determinism holds on a noisy image too",
      third == fourth)
check("two different documents give different values",
      PLAIN.get("edge_density") != third.get("edge_density"))


# --- type and bounds --------------------------------------------------------

section("every value matches its declared dtype and bounds")

for name in I.IMAGE_FORENSIC_FEATURES:
    spec = S.BY_NAME[name]
    if name not in PLAIN:
        continue
    value = PLAIN[name]
    if spec.dtype == "int":
        ok = isinstance(value, int) and not isinstance(value, bool)
    elif spec.dtype == "float":
        ok = isinstance(value, float)
    elif spec.dtype == "bool":
        ok = isinstance(value, bool)
    else:
        ok = value in spec.categories
    check("%s has dtype %s" % (name, spec.dtype), ok, repr(value))

    if spec.dtype in ("int", "float"):
        in_bounds = ((spec.minimum is None or value >= spec.minimum)
                     and (spec.maximum is None or value <= spec.maximum))
        check("%s is inside [%s, %s]" % (name, spec.minimum, spec.maximum),
              in_bounds, repr(value))


# --- missing handling, per feature ------------------------------------------

section("a feature that cannot be computed is absent, never zero")

missing_path = os.path.join(TMP, "does_not_exist.png")
gone, gone_notes = I.image_forensics(missing_path)
check("a missing file yields no pixel feature at all",
      not (set(gone) - {"color_mode"}))
check("a missing file still reports colour mode as the 'unknown' category",
      gone.get("color_mode") == "unknown")
check("a missing file records why", gone_notes.get("decoded") is False)

pdf_path = os.path.join(TMP, "certificate.pdf")
with open(pdf_path, "wb") as fh:
    fh.write(b"%PDF-1.4\n% not really a pdf\n")
pdf, pdf_notes = I.image_forensics(pdf_path)
check("a PDF yields no pixel feature - no rasteriser is claimed",
      not (set(pdf) - {"color_mode"}))
check("a PDF reports colour mode unknown rather than guessing",
      pdf.get("color_mode") == "unknown")
check("the PDF refusal names the container",
      "pdf" in (pdf_notes.get("reason") or ""))
check("PDF is not in the supported set",
      "pdf" not in I.SUPPORTED_EXTENSIONS
      and I.SUPPORTED_EXTENSIONS == frozenset({"jpg", "jpeg", "png"}))

corrupt_path = os.path.join(TMP, "corrupt.png")
with open(corrupt_path, "wb") as fh:
    fh.write(b"\x89PNG\r\n\x1a\n" + b"garbage" * 20)
corrupt, corrupt_notes = I.image_forensics(corrupt_path)
check("an undecodable PNG yields no pixel feature",
      not (set(corrupt) - {"color_mode"}))
check("an undecodable PNG is reported, not crashed on",
      corrupt_notes.get("decoded") is False)

png, png_notes = I.image_forensics(PLAIN_PNG)
check("jpeg_quality_estimate is MISSING for a PNG, not 0.0 and not 100",
      "jpeg_quality_estimate" not in png)
check("the reason for the missing JPEG quality is recorded",
      "quantisation" in (png_notes.get("jpeg_quality_estimate") or ""))

blank, blank_notes = I.image_forensics(BLANK_PNG)
check("a blank page yields no noise field rather than a fabricated 1.0",
      "noise_residual_uniformity" not in blank)
check("a blank page still reports geometry",
      blank.get("image_width_px") == 400 and blank.get("image_height_px") == 300)
check("a blank page reports edge density as a genuine zero",
      blank.get("edge_density") == 0.0)
check("a blank page yields no text-derived feature",
      "text_baseline_drift" not in blank
      and "glyph_spacing_variance" not in blank
      and "skew_angle_deg" not in blank)
check("a blank page yields no margin asymmetry - there is no content box",
      "margin_asymmetry" not in blank)

tiny, _tiny_notes = I.image_forensics(TINY_PNG)
check("an image too small to block yields no ELA score",
      "recompression_ela_score" not in tiny)
check("an image too small to block still reports its geometry",
      tiny.get("image_width_px") == 12)

check("block_dct_inconsistency is MISSING when there is no JPEG grid",
      "block_dct_inconsistency" not in png)
check("the reason names the absent grid",
      "grid" in (png_notes.get("block_dct_inconsistency") or ""))


# --- the features that must respond to real image properties ---------------

section("each feature measures what it claims to")

check("image_width_px and image_height_px are the decoded dimensions",
      PLAIN["image_width_px"] == 640 and PLAIN["image_height_px"] == 480)
check("image_aspect_ratio is width over height",
      abs(PLAIN["image_aspect_ratio"] - 640 / 480.0) < 1e-9)
check("image_megapixels is the pixel count in millions",
      abs(PLAIN["image_megapixels"] - (640 * 480) / 1e6) < 1e-12)
check("bytes_per_pixel is file size over pixels",
      abs(PLAIN["bytes_per_pixel"]
          - os.path.getsize(PLAIN_PNG) / float(640 * 480)) < 1e-12)
check("bytes_per_pixel falls when the same page is compressed harder",
      I.image_forensics(JPEG_Q40)[0]["bytes_per_pixel"]
      < I.image_forensics(JPEG_Q90)[0]["bytes_per_pixel"])

q40 = I.image_forensics(JPEG_Q40)[0]
q90 = I.image_forensics(JPEG_Q90)[0]
check("jpeg_quality_estimate is recovered from a real JPEG",
      "jpeg_quality_estimate" in q40 and "jpeg_quality_estimate" in q90)
check("jpeg_quality_estimate orders two known qualities correctly",
      q40["jpeg_quality_estimate"] < q90["jpeg_quality_estimate"],
      "q40=%.1f q90=%.1f" % (q40.get("jpeg_quality_estimate", -1),
                             q90.get("jpeg_quality_estimate", -1)))
check("jpeg_quality_estimate lands near the requested quality",
      abs(q90["jpeg_quality_estimate"] - 90.0) <= 8.0,
      "%.1f" % q90["jpeg_quality_estimate"])
check("jpeg_quality_estimate stays inside [0, 100]",
      0.0 <= q40["jpeg_quality_estimate"] <= 100.0)

check("edge_density is higher on a page with more marks",
      I.image_forensics(_save(_page(lines=10), "dense.png"))[0]["edge_density"]
      > I.image_forensics(_save(_page(lines=2), "sparse.png"))[0]["edge_density"])
check("edge_density is a fraction in [0, 1]",
      0.0 <= PLAIN["edge_density"] <= 1.0)

noisy = I.image_forensics(NOISY_PNG)[0]
check("noise_residual_uniformity is computed on a page that has a noise field",
      "noise_residual_uniformity" in noisy)
check("noise_residual_uniformity is bounded in (0, 1]",
      0.0 < noisy["noise_residual_uniformity"] <= 1.0)

check("color_mode reads the decoded mode",
      PLAIN["color_mode"] == "rgb"
      and I.image_forensics(GREY_PNG)[0]["color_mode"] == "grayscale")
check("color_mode is always one of the schema's categories",
      PLAIN["color_mode"] in S.BY_NAME["color_mode"].categories)

check("exif_present is False on an image carrying no EXIF",
      PLAIN["exif_present"] is False)
check("exif_software_mismatch is False when there is no EXIF to disagree with",
      PLAIN["exif_software_mismatch"] is False)
check("an editor name in EXIF is recognised",
      I._software_is_editor("Adobe Photoshop 24.0")
      and I._software_is_editor("GIMP 2.10"))
check("a scanner or camera name is not a mismatch",
      not I._software_is_editor("Canon EOS 5D")
      and not I._software_is_editor("EPSON Scan")
      and not I._software_is_editor(None))

# EXIF written into a real JPEG, so the reader is exercised rather than mocked.
exif_path = os.path.join(TMP, "with_exif.jpg")
image = _page()
exif = image.getexif()
exif[0x0131] = "Adobe Photoshop 24.0"
image.save(exif_path, format="JPEG", quality=90, exif=exif.tobytes())
with_exif, _e = I.image_forensics(exif_path)
check("exif_present is True when the container carries EXIF",
      with_exif.get("exif_present") is True)
check("exif_software_mismatch is True when EXIF names an editor",
      with_exif.get("exif_software_mismatch") is True)

scanner_path = os.path.join(TMP, "scanner_exif.jpg")
image = _page()
exif = image.getexif()
exif[0x0131] = "EPSON Perfection V600"
image.save(scanner_path, format="JPEG", quality=90, exif=exif.tobytes())
scanner, _s = I.image_forensics(scanner_path)
check("exif_present is True for a scanner too",
      scanner.get("exif_present") is True)
check("exif_software_mismatch stays False for a scanner",
      scanner.get("exif_software_mismatch") is False)

check("margin_asymmetry is 0..1 and near zero on a centred page",
      0.0 <= PLAIN["margin_asymmetry"] <= 1.0
      and PLAIN["margin_asymmetry"] < 0.2)

shifted = _page()
offset = Image.new("RGB", (640, 480), (255, 255, 255))
offset.paste(shifted.crop((0, 0, 400, 480)), (0, 0))
shifted_path = _save(offset, "shifted.png")
check("margin_asymmetry rises when the content is pushed to one side",
      I.image_forensics(shifted_path)[0]["margin_asymmetry"]
      > PLAIN["margin_asymmetry"])

check("skew_angle_deg is ~0 on an unrotated page",
      abs(PLAIN["skew_angle_deg"]) < 1.0)
rotated = _page().rotate(-3.0, expand=False, fillcolor=(255, 255, 255))
rotated_path = _save(rotated, "rotated.png")
rot = I.image_forensics(rotated_path)[0]
check("skew_angle_deg detects a rotated page",
      "skew_angle_deg" in rot and abs(rot["skew_angle_deg"]) > 0.5,
      "%r" % rot.get("skew_angle_deg"))
check("skew_angle_deg stays inside [-45, 45]",
      -45.0 <= rot["skew_angle_deg"] <= 45.0)

check("text_baseline_drift is small on cleanly typeset text",
      PLAIN["text_baseline_drift"] >= 0.0
      and PLAIN["text_baseline_drift"] < 1.0)

# A word lifted out of one line and dropped back a few pixels off the baseline
# is exactly what this feature exists to see.
nudged = _page().copy()
patch = nudged.crop((200, 60, 300, 76))
nudged.paste((255, 255, 255), (200, 60, 300, 76))
nudged.paste(patch, (200, 65))
nudged_path = _save(nudged, "nudged.png")
nudged_values = I.image_forensics(nudged_path)[0]
check("text_baseline_drift rises when a word is pasted off its baseline",
      nudged_values["text_baseline_drift"] > PLAIN["text_baseline_drift"],
      "%.4f vs %.4f" % (nudged_values["text_baseline_drift"],
                        PLAIN["text_baseline_drift"]))

check("glyph_spacing_variance is non-negative",
      PLAIN["glyph_spacing_variance"] >= 0.0)
# Built from blank paper, not on top of a random page: drawing evenly spaced
# glyphs over irregular ones leaves the irregular ones in place, and the
# feature takes the worst line.
even = Image.new("RGB", (640, 480), (255, 255, 255))
draw_even = ImageDraw.Draw(even)
draw_even.rectangle([8, 8, 631, 471], outline=(30, 30, 30), width=3)
for row in range(6):
    y = 60 + row * 37
    for column in range(26):
        # Gaps small enough for the line-closing kernel to bridge, or the
        # glyphs never merge into a line and the feature has nothing to measure.
        x = 40 + column * 20
        draw_even.rectangle([x, y, x + 14, y + 16], fill=(20, 20, 20))
even_path = _save(even, "even.png")
check("glyph_spacing_variance is lower for evenly spaced glyphs",
      I.image_forensics(even_path)[0]["glyph_spacing_variance"]
      < PLAIN["glyph_spacing_variance"])

check("copy_move_similarity is a similarity in [0, 1]",
      0.0 <= PLAIN["copy_move_similarity"] <= 1.0)

# A region cloned from elsewhere on the same page is what this feature exists
# to see, so it is asserted against a page and that page with a block moved.
cloned = _page(seed=21)
region = cloned.crop((60, 60, 188, 156))
cloned.paste(region, (380, 300))
cloned_path = _save(cloned, "cloned.png")
check("copy_move_similarity does not fall when a region is cloned",
      I.image_forensics(cloned_path)[0]["copy_move_similarity"]
      >= I.image_forensics(_save(_page(seed=21), "clean21.png"))[0]
      ["copy_move_similarity"])
check("copy_move_similarity is emitted as a value, not a gap, on a plain page",
      isinstance(PLAIN["copy_move_similarity"], float))

# The gate, not the value. A grid that is not there must not be measured, and
# a grid that is must be. A textured page at a low quality carries one; the
# same page as a PNG does not.
textured = _page(noise=16, seed=31)
grid_path = _save(textured, "grid.jpg", format="JPEG", quality=15)
flat_path = _save(textured, "grid.png")
gridded = I.image_forensics(grid_path)[0]
flat = I.image_forensics(flat_path)[0]
check("block_dct_inconsistency is computed when a strong JPEG grid exists",
      "block_dct_inconsistency" in gridded,
      "missing on a quality-15 JPEG of a textured page")
check("the same page with no JPEG grid yields no value at all",
      "block_dct_inconsistency" not in flat)
if "block_dct_inconsistency" in gridded:
    check("block_dct_inconsistency is a fraction in [0, 1]",
          0.0 <= gridded["block_dct_inconsistency"] <= 1.0)


# --- no forbidden inputs ----------------------------------------------------

section("nothing but the image reaches these features")

renamed = os.path.join(TMP, "FORGED_tampered_label_1_sha256_deadbeef.png")
shutil.copy(PLAIN_PNG, renamed)
renamed_values, _rn = I.image_forensics(renamed)
check("the filename does not change a single value",
      renamed_values == PLAIN,
      "%r" % [n for n in PLAIN if PLAIN.get(n) != renamed_values.get(n)])

check("image_forensics takes only a path and a size",
      I.image_forensics.__code__.co_varnames[
          :I.image_forensics.__code__.co_argcount] == ("path", "file_size"))
def _code_only(path):
    """Module source with docstrings and comments stripped.

    Scanning raw source for a forbidden name flags the module docstring, which
    exists precisely to say those names are NOT used. What matters is whether
    any of them appears in executable code.
    """
    import tokenize

    kept = []
    with tokenize.open(path) as handle:
        previous = tokenize.INDENT
        for token in tokenize.generate_tokens(handle.readline):
            if token.type == tokenize.COMMENT:
                continue
            if token.type == tokenize.STRING and previous in (
                    tokenize.INDENT, tokenize.NEWLINE, tokenize.NL):
                previous = token.type
                continue          # a docstring
            kept.append(token.string)
            if token.type not in (tokenize.NL, tokenize.NEWLINE):
                previous = token.type
    return " ".join(kept)


_code = _code_only(I.__file__)
_leaked = [field for field in sorted(S.EXCLUDED_INPUTS)
           if re.search(r"\b%s\b" % re.escape(field), _code)]
check("no excluded input appears in the module's executable code",
      not _leaked, str(_leaked))
check("no image-forensic feature name is on the excluded list",
      not S.EXCLUDED_INPUTS.intersection(I.IMAGE_FORENSIC_FEATURES))

# bytes_per_pixel is the one feature that takes a second argument. It must use
# what it is given and not silently re-stat the file.
supplied = I.image_forensics(PLAIN_PNG, file_size=1234567)[0]
check("bytes_per_pixel uses the size it was handed",
      abs(supplied["bytes_per_pixel"] - 1234567 / float(640 * 480)) < 1e-9)
check("supplying a different size changes nothing else",
      {k: v for k, v in supplied.items() if k != "bytes_per_pixel"}
      == {k: v for k, v in PLAIN.items() if k != "bytes_per_pixel"})


# --- integration with the extractor ----------------------------------------

section("the extractor writes them through the schema's own sink")

from securecertify_ml import features as EX                     # noqa: E402

request = {
    "certificate": {"id": "cert-1", "file_type": "png",
                    "certificate_name": "Test", "issued_at": "2026-01-01"},
    "context": {"owner_full_name": "A Person"},
    "file": {"path": PLAIN_PNG},
    "ocr": {"status": "completed", "data": {}},
}
sparse, provenance = EX.extract_detailed(request)

check("extraction produced image-forensic features",
      provenance["image_forensic_computed_count"] >= 14)
check("provenance lists exactly 18 image-forensic features",
      len(provenance["image_forensic"]) == 18)
check("provenance separates them from the two unimplemented model scores",
      provenance["unimplemented"] == ["visual_cnn_score",
                                      "anomaly_iforest_score"])
check("no value landed outside the schema's domain",
      provenance["invalid"] == [], str(provenance["invalid"]))
check("the 28 available_now features are still produced",
      provenance["missing_available_now_count"] < 28)
check("every emitted feature is a schema feature",
      set(sparse) <= set(S.FEATURE_NAMES))
check("densifying the full vector still yields 48 slots",
      len(S.to_vector(sparse)) == 48)
check("the anomaly model view is fully dense after imputation",
      all(v is not None for v in
          EX.anomaly_model_input(sparse)["values"]))

no_file = dict(request, file={})
sparse_no_file, provenance_no_file = EX.extract_detailed(no_file)
check("with no file, no image-forensic feature is invented",
      provenance_no_file["image_forensic_computed_count"] == 0)
check("with no file, extraction still succeeds for the OCR groups",
      len(sparse_no_file) > 0)
check("with no file, the reason is recorded",
      "path" in (provenance_no_file["image_forensic_notes"].get("reason") or ""))

check("a certificate id in the request never reaches the vector",
      "id" not in sparse and "certificate_id" not in sparse)


shutil.rmtree(TMP, ignore_errors=True)

print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
