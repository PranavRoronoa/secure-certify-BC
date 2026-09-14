"""Image forensics for the 18 FUTURE_DERIVED features in the `visual` group.

`schema.py` declares these 18; this module computes them. It does not define,
rename, reorder or rebound anything - it is handed a file path and returns a
sparse dict keyed by the schema's own names.

WHAT IT IS ALLOWED TO SEE
-------------------------
The bytes of one image file, and its size on disk. Nothing else. No OCR, no
certificate record, no label, no template id, no manifest, no parent sample, no
model score, and none of `schema.EXCLUDED_INPUTS`. The signature takes a path
and an optional size and that is the whole input surface, so there is nothing
to smuggle.

THE SPARSE CONTRACT, WHICH MATTERS MORE HERE THAN ANYWHERE
----------------------------------------------------------
Most of these are 0.0-legitimate: an edge density of zero, an ELA score of
zero and a copy-move similarity of zero are all real measurements. So a feature
that could not be computed is OMITTED, never zero-filled. Three cases recur:

  * `jpeg_quality_estimate` needs the quantisation tables, which exist only in
    an actual JPEG container. For a PNG it is MISSING - not 0.0, and not 100.
  * `block_dct_inconsistency` measures whether the 8x8 JPEG grid agrees across
    the page. An image that was never JPEG-compressed has no grid, so there is
    nothing to be consistent or inconsistent about, and it is MISSING.
  * every pixel feature is MISSING when the container could not be decoded.

`copy_move_similarity` is the counter-example that proves the rule: when
nothing on the page is duplicated anywhere else on it, the strongest
self-similarity is genuinely 0.0 and that zero is emitted, because it is a
measurement rather than an absence.

FORMATS
-------
PNG, JPG and JPEG - exactly `preprocessing.SUPPORTED_EXTENSIONS`. PDF is NOT
supported: rasterising one needs a renderer this project does not ship, and
returning pixel statistics for a PDF by guessing would be worse than returning
nothing. A PDF yields `color_mode='unknown'` and every pixel feature missing.

DETERMINISM
-----------
Every threshold, kernel size, working resolution and quality setting below is a
fixed constant. Nothing samples, nothing depends on wall time, no ordering is
left to a hash. `image_forensics()` called twice on one file returns two
identical dicts, and the test suite asserts it.
"""

from __future__ import annotations

import io
import math
import os

# --- fixed constants -------------------------------------------------------
#
# Named and gathered so a reader can see every tunable in one place, and so
# changing one is a visible change rather than a number edited in a formula.

SUPPORTED_EXTENSIONS = frozenset({"jpg", "jpeg", "png"})

# Error-level analysis: re-encode at this quality and look at what moved.
ELA_QUALITY = 90
ELA_BLOCK = 16
# Grey levels separating the hottest block from the typical block that count as
# a maximal ELA anomaly. 32/255 is already a very loud response.
ELA_FULL_SCALE = 32.0

# Noise residual: median filter radius and the block the residual is pooled over.
NOISE_MEDIAN_KERNEL = 3
NOISE_BLOCK = 32
# A synthetic certificate is mostly blank paper, so most blocks carry exactly
# zero residual. Those are not part of the noise field and would drag every
# percentile to zero; the field is measured over the blocks that have one, and
# only when enough of the page does.
NOISE_MIN_ACTIVE_FRACTION = 0.10

# Canny thresholds for edge_density. Fixed, not adaptive: an adaptive threshold
# would make the feature a function of the image's own contrast twice over.
CANNY_LOW = 100
CANNY_HIGH = 200

# Text-line detection: glyphs are merged into lines with a wide, flat kernel
# whose width scales with the page, so a 1500px scan and an 800px rescan of the
# same certificate produce the same lines rather than one merged blob.
LINE_KERNEL_DIVISOR = 60
LINE_KERNEL_MIN_WIDTH = 9
LINE_KERNEL_HEIGHT = 3
MIN_LINE_WIDTH = 40
MIN_LINE_HEIGHT = 6
# A text line cannot be a tenth of the page tall. Without this a decorative
# border closes into one page-sized contour and every downstream statistic is
# computed over the whole certificate at once.
MAX_LINE_HEIGHT_FRACTION = 0.10
MIN_GLYPHS_PER_LINE = 4

# Copy-move: working resolution, block geometry, and what counts as a match.
COPY_MOVE_MAX_DIM = 384
COPY_MOVE_BLOCK = 16
COPY_MOVE_STRIDE = 8
COPY_MOVE_POOL = 8               # signature is an 8x8 pooling of the block
COPY_MOVE_MIN_STD = 8.0          # flat paper matches flat paper; ignore it
COPY_MOVE_MIN_OFFSET = 24        # a block must not match its own neighbourhood
COPY_MOVE_SORT_WINDOW = 4        # compare each block with the next few in order
# A pasted region produces a handful of duplicate blocks. A repeating
# decorative border produces dozens, on every genuine certificate that has one.
# A signature seen more often than this is template ornament, not evidence, and
# counting it would saturate the feature at 1.0 for every document.
COPY_MOVE_MAX_REPEATS = 3
COPY_MOVE_SIGNATURE_ROUND = 4.0  # grey levels the sort key is quantised to
# A copied region spans several blocks, so several block pairs share one
# displacement. One isolated pair is a coincidence between two bits of
# ornament; this is the smallest cluster that is evidence of a moved region.
COPY_MOVE_MIN_CLUSTER = 2
# Two 8x8-pooled blocks whose grey levels agree to within ~2.5 on average.
# That is the tolerance a JPEG re-encode of a genuine copy would leave, and it
# is tight enough that unrelated content does not reach it.
COPY_MOVE_MIN_SIMILARITY = 0.99

# DCT grid: tiles the page is split into, and how peaked the blockiness profile
# must be before "which phase" is a question worth asking.
DCT_TILES = 4
DCT_MIN_TILE = 64
# How far above the other phases the winning phase must sit before "which
# phase" is a meaningful question. Three standard deviations is the ordinary
# outlier criterion, chosen so it is not a number tuned against this corpus.
DCT_PEAK_SIGMA = 3.0
DCT_MIN_PEAKED_TILES = 0.5

# EXIF tags naming the producer, and the editors that count as a mismatch.
EXIF_SOFTWARE_TAGS = (0x0131, 0x000B)   # Software, ProcessingSoftware
EDITOR_SIGNATURES = (
    "photoshop", "gimp", "paint.net", "affinity", "pixelmator", "lightroom",
    "illustrator", "inkscape", "imagemagick", "irfanview", "snapseed",
    "picsart", "canva", "krita", "corel", "faststone", "paint 3d",
)

# PIL mode -> the schema's colour_mode category.
COLOR_MODES = {
    "1": "grayscale", "L": "grayscale", "LA": "grayscale", "I": "grayscale",
    "I;16": "grayscale", "F": "grayscale", "P": "rgb", "PA": "rgba",
    "RGB": "rgb", "YCbCr": "rgb", "HSV": "rgb", "LAB": "rgb",
    "RGBA": "rgba", "RGBX": "rgb", "RGBa": "rgba",
    "CMYK": "cmyk",
}

# The 18 features this module owns, in schema order. Used by the tests and by
# the extractor to assert that nothing outside this set is written.
IMAGE_FORENSIC_FEATURES = (
    "image_width_px", "image_height_px", "image_aspect_ratio",
    "image_megapixels", "bytes_per_pixel", "jpeg_quality_estimate",
    "recompression_ela_score", "noise_residual_uniformity", "edge_density",
    "skew_angle_deg", "text_baseline_drift", "glyph_spacing_variance",
    "margin_asymmetry", "color_mode", "exif_present",
    "exif_software_mismatch", "copy_move_similarity",
    "block_dct_inconsistency",
)

# The standard JPEG luminance quantisation table, used to recover a quality
# number from a file's own table.
STANDARD_LUMA_TABLE = (
    16, 11, 10, 16, 24, 40, 51, 61,
    12, 12, 14, 19, 26, 58, 60, 55,
    14, 13, 16, 24, 40, 57, 69, 56,
    14, 17, 22, 29, 51, 87, 80, 62,
    18, 22, 37, 56, 68, 109, 103, 77,
    24, 35, 55, 64, 81, 104, 113, 92,
    49, 64, 78, 87, 103, 121, 120, 101,
    72, 92, 95, 98, 112, 100, 103, 99,
)


def extension_of(path) -> str:
    return os.path.splitext(str(path or ""))[1].lower().lstrip(".")


def supported(path) -> bool:
    return extension_of(path) in SUPPORTED_EXTENSIONS


def _clip(value, low, high):
    return low if value < low else (high if value > high else value)


# --- decoding --------------------------------------------------------------

def _decode(path):
    """(PIL image, RGB array, grey array) or None if it cannot be read."""
    import numpy as np
    from PIL import Image

    try:
        handle = Image.open(path)
        handle.load()
    except Exception:
        return None

    try:
        rgb = np.asarray(handle.convert("RGB"), dtype=np.uint8)
        grey = np.asarray(handle.convert("L"), dtype=np.uint8)
    except Exception:
        return None
    if rgb.size == 0 or grey.size == 0:
        return None
    return handle, rgb, grey


# --- container features ----------------------------------------------------

def _jpeg_quality(handle):
    """Quality recovered from the quantisation tables, or None.

    Only an actual JPEG carries them. The relation is the one libjpeg uses to
    scale the standard table, inverted per coefficient and taken at the median
    so a single unusual entry cannot move the answer.
    """
    if getattr(handle, "format", None) != "JPEG":
        return None
    tables = getattr(handle, "quantization", None)
    if not tables:
        return None
    table = tables.get(0)
    if table is None or len(table) < 64:
        return None

    qualities = []
    for standard, actual in zip(STANDARD_LUMA_TABLE, list(table)[:64]):
        actual = float(actual)
        if actual <= 0:
            continue
        # table = clamp((standard * S + 50) / 100), so S = (100*table - 50)/standard
        scale = (100.0 * actual - 50.0) / float(standard)
        if scale <= 0:
            quality = 100.0
        elif scale < 100.0:
            quality = (200.0 - scale) / 2.0
        else:
            quality = 5000.0 / scale
        qualities.append(_clip(quality, 0.0, 100.0))

    if not qualities:
        return None
    qualities.sort()
    middle = len(qualities) // 2
    if len(qualities) % 2:
        return float(qualities[middle])
    return float((qualities[middle - 1] + qualities[middle]) / 2.0)


def _exif(handle):
    """(exif_present, software string or None)."""
    try:
        exif = handle.getexif()
    except Exception:
        return False, None
    if not exif:
        return False, None
    software = None
    for tag in EXIF_SOFTWARE_TAGS:
        value = exif.get(tag)
        if value:
            software = str(value)
            break
    return True, software


def _software_is_editor(software) -> bool:
    if not software:
        return False
    lowered = software.lower()
    return any(sig in lowered for sig in EDITOR_SIGNATURES)


# --- pixel features --------------------------------------------------------

def _ela_score(rgb):
    """Heterogeneity of the error-level-analysis response across the page.

    A region pasted from a differently-compressed source does not sit at the
    same distance from the JPEG quantisation lattice as the page around it, so
    it moves further under a fixed re-encode. The score is the gap between the
    hottest block and the typical block - a page-wide mean would mostly measure
    how detailed the certificate is.
    """
    import numpy as np
    from PIL import Image

    buffer = io.BytesIO()
    Image.fromarray(rgb).save(buffer, format="JPEG", quality=ELA_QUALITY)
    buffer.seek(0)
    try:
        again = np.asarray(Image.open(buffer).convert("RGB"), dtype=np.uint8)
    except Exception:
        return None
    if again.shape != rgb.shape:
        return None

    delta = np.abs(rgb.astype(np.int16) - again.astype(np.int16)).max(axis=2)

    height, width = delta.shape
    rows, cols = height // ELA_BLOCK, width // ELA_BLOCK
    if rows < 2 or cols < 2:
        return None
    trimmed = delta[:rows * ELA_BLOCK, :cols * ELA_BLOCK].astype(np.float32)
    blocks = trimmed.reshape(rows, ELA_BLOCK, cols, ELA_BLOCK).mean(axis=(1, 3))

    flat = blocks.ravel()
    hottest = float(np.percentile(flat, 99.0))
    typical = float(np.median(flat))
    return _clip((hottest - typical) / ELA_FULL_SCALE, 0.0, 1.0)


def _noise_uniformity(grey):
    """How evenly the high-frequency residual is spread over the page.

    A splice carries its own noise floor. Pooling the residual into blocks and
    asking how much the block energies disagree turns that into one number:
    1.0 is a perfectly uniform field, and it falls as the spread grows.
    """
    import cv2
    import numpy as np

    residual = grey.astype(np.float32) - cv2.medianBlur(
        grey, NOISE_MEDIAN_KERNEL).astype(np.float32)

    height, width = residual.shape
    rows, cols = height // NOISE_BLOCK, width // NOISE_BLOCK
    if rows < 2 or cols < 2:
        return None
    trimmed = residual[:rows * NOISE_BLOCK, :cols * NOISE_BLOCK]
    blocks = trimmed.reshape(rows, NOISE_BLOCK, cols, NOISE_BLOCK)
    energies = blocks.std(axis=(1, 3)).ravel()

    # A certificate is mostly blank paper, and blank paper has no noise field.
    # Including those blocks puts a zero at every percentile and makes the
    # statistic a measure of how much white space the layout has.
    active = energies[energies > 0.0]
    if active.size < max(4, int(NOISE_MIN_ACTIVE_FRACTION * energies.size)):
        return None

    median = float(np.median(active))
    if median <= 0.0:
        return None
    spread = float(np.percentile(active, 75.0) - np.percentile(active, 25.0))
    # Bounded in (0, 1] by construction; no clipping constant needed.
    return 1.0 / (1.0 + (spread / median))


def _edge_density(grey):
    import cv2
    import numpy as np

    edges = cv2.Canny(grey, CANNY_LOW, CANNY_HIGH)
    return float(np.count_nonzero(edges)) / float(edges.size)


def _binarize(grey):
    """Foreground mask: ink is 255, paper is 0."""
    import cv2

    _threshold, mask = cv2.threshold(
        grey, 0, 255, cv2.THRESH_BINARY_INV + cv2.THRESH_OTSU)
    return mask


def _line_kernel(width):
    """Closing kernel wide enough to join glyphs, scaled to the page."""
    import cv2

    span = max(LINE_KERNEL_MIN_WIDTH, int(round(width / LINE_KERNEL_DIVISOR)))
    return cv2.getStructuringElement(cv2.MORPH_RECT, (span, LINE_KERNEL_HEIGHT))


def _merged_lines(mask):
    import cv2

    return cv2.morphologyEx(mask, cv2.MORPH_CLOSE, _line_kernel(mask.shape[1]))


def _text_lines(mask):
    """Bounding boxes of merged text lines, top-to-bottom then left-to-right."""
    import cv2

    height, width = mask.shape
    merged = _merged_lines(mask)
    # RETR_LIST, not RETR_EXTERNAL. A certificate has a decorative border, and
    # after closing that border is a single page-sized outer contour with every
    # line of text nested inside it. Asking only for external contours returns
    # the frame and hides the entire document.
    contours, _hierarchy = cv2.findContours(
        merged, cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)

    tallest = max(MIN_LINE_HEIGHT, int(height * MAX_LINE_HEIGHT_FRACTION))
    boxes = []
    for contour in contours:
        x, y, w, h = cv2.boundingRect(contour)
        if w < MIN_LINE_WIDTH or h < MIN_LINE_HEIGHT or w <= h:
            continue
        # A decorative border closes into one page-sized contour. Fitting a
        # baseline through the whole certificate at once produces a drift of
        # tens of glyph heights, which is a measurement of the border rather
        # than of any text.
        if h > tallest or w > width * 0.98:
            continue
        boxes.append((x, y, w, h))
    # Sorted so the output never depends on contour discovery order.
    boxes.sort(key=lambda b: (b[1], b[0]))
    return boxes


def _glyphs_in(mask, box):
    """Glyph bounding boxes inside one text line, left to right."""
    import cv2

    x, y, w, h = box
    region = mask[y:y + h, x:x + w]
    count, _labels, stats, _centroids = cv2.connectedComponentsWithStats(
        region, connectivity=8)
    glyphs = []
    for index in range(1, count):
        gx, gy, gw, gh, area = stats[index]
        if area < 4 or gw < 2 or gh < 3:
            continue
        glyphs.append((int(gx), int(gy), int(gw), int(gh)))
    glyphs.sort(key=lambda g: (g[0], g[1]))
    return glyphs


def _skew_angle(mask, lines):
    """Median orientation of the detected text lines, in degrees.

    Positive is counter-clockwise. Measured from the lines rather than from a
    global Hough transform because a certificate's decorative border would
    otherwise dominate the estimate.

    Each line's slope comes from a least-squares fit through the vertical
    centroid of every column it occupies. The obvious alternative -
    `minAreaRect` over the line's pixels - does not work here and silently
    returns zero: the pixels are taken from an axis-aligned crop, so a slanted
    band is truncated at the crop edges and its minimum-area rectangle is the
    crop itself.
    """
    import numpy as np

    if not lines:
        return None
    merged = _merged_lines(mask)

    angles = []
    for x, y, w, h in lines:
        region = merged[y:y + h, x:x + w]
        columns = np.arange(region.shape[1], dtype=np.float64)
        weights = (region > 0).astype(np.float64)
        totals = weights.sum(axis=0)
        occupied = totals > 0
        if int(occupied.sum()) < 20:
            continue
        rows = np.arange(region.shape[0], dtype=np.float64).reshape(-1, 1)
        centroids = (weights * rows).sum(axis=0)[occupied] / totals[occupied]
        xs = columns[occupied]
        if float(xs.max() - xs.min()) <= 0:
            continue
        slope, _intercept = np.polyfit(xs, centroids, 1)
        # Image y grows downward, so a line sloping down-right is a clockwise
        # rotation and must report negative.
        angles.append(-float(np.degrees(np.arctan(slope))))

    if not angles:
        return None
    return _clip(float(np.median(angles)), -45.0, 45.0)


def _baseline_drift_and_spacing(mask, lines):
    """(text_baseline_drift, glyph_spacing_variance) or (None, None).

    Baseline drift fits a straight line through the glyph bottoms of each text
    line and measures the RMS residual: a word pasted in from elsewhere rarely
    lands exactly on the line it joined. Spacing variance measures how evenly
    the glyphs are spaced along the line, which retyped text disturbs.

    Both are normalised by the line's own glyph size, so neither is a
    restatement of the page's resolution.

    Both take the WORST line, not the typical one. Tampering is local: a
    forger alters a date or a name, which disturbs one line out of a dozen. A
    median over lines is exactly the statistic that hides that - eleven clean
    lines outvote the altered one and the page looks untouched. The maximum is
    noisier, and it is the only summary that can see a single replaced word.
    """
    import numpy as np

    drifts, spacings = [], []
    for box in lines:
        glyphs = _glyphs_in(mask, box)
        if len(glyphs) < MIN_GLYPHS_PER_LINE:
            continue

        centres = np.array([g[0] + g[2] / 2.0 for g in glyphs], dtype=np.float64)
        bottoms = np.array([g[1] + g[3] for g in glyphs], dtype=np.float64)
        heights = np.array([g[3] for g in glyphs], dtype=np.float64)
        widths = np.array([g[2] for g in glyphs], dtype=np.float64)

        scale = float(np.median(heights))
        if scale <= 0 or float(centres.max() - centres.min()) <= 0:
            continue

        # Least-squares baseline through the glyph bottoms.
        slope, intercept = np.polyfit(centres, bottoms, 1)
        residual = bottoms - (slope * centres + intercept)
        drifts.append(float(np.sqrt(np.mean(residual ** 2))) / scale)

        gaps = []
        for left, right in zip(glyphs, glyphs[1:]):
            gaps.append(float(right[0] - (left[0] + left[2])))
        width_scale = float(np.median(widths))
        if len(gaps) >= 3 and width_scale > 0:
            normalised = np.array(gaps, dtype=np.float64) / width_scale
            spacings.append(float(np.var(normalised)))

    drift = float(max(drifts)) if drifts else None
    spacing = float(max(spacings)) if spacings else None
    return drift, spacing


def _margin_asymmetry(mask):
    """Mean of the left/right and top/bottom margin imbalances, in [0, 1]."""
    import cv2

    points = cv2.findNonZero(mask)
    if points is None:
        return None
    x, y, w, h = cv2.boundingRect(points)
    height, width = mask.shape

    left, right = float(x), float(width - (x + w))
    top, bottom = float(y), float(height - (y + h))

    horizontal = (abs(left - right) / (left + right)) if (left + right) > 0 else 0.0
    vertical = (abs(top - bottom) / (top + bottom)) if (top + bottom) > 0 else 0.0
    return _clip((horizontal + vertical) / 2.0, 0.0, 1.0)


def _copy_move_similarity(grey):
    """Strongest self-similarity between two distinct, non-ornamental regions.

    Overlapping textured blocks are reduced to a small signature, sorted, and
    compared with their neighbours in sorted order - near-duplicates land next
    to each other, which is what keeps the search linear instead of quadratic.
    A pair counts only when three things hold at once:

      * neither block belongs to a signature that repeats across the page.
        A decorative border repeats the same ornament dozens of times on a
        perfectly genuine certificate, and without this the measure saturates
        near 1.0 for every document that has a frame.
      * the two blocks are far enough apart not to be the same block seen
        through overlapping windows.
      * several pairs share one displacement. A region that was moved carries
        all of its blocks by the same vector; two unrelated pieces of ornament
        that happen to match do not.

    Returns 0.0 - not missing - when no such pair exists. "Nothing on this page
    is duplicated anywhere else on it" is a measurement.

    A LIMITATION MEASURED ON THIS CORPUS, NOT A HYPOTHETICAL
    -------------------------------------------------------
    On the 6,000-sample synthetic corpus this feature does not separate
    copy_paste_region from genuine, and the readiness report says so. Three
    things defeat it, all of them properties of the data rather than of the
    method: every template carries a periodic decorative border whose
    self-similarity dwarfs any paste; the capture profile re-encodes and often
    resizes the whole page after the paste, so a pasted region is no longer a
    pixel-exact copy of its source; and the pasted field boxes are small enough
    at this working resolution to span only a handful of blocks. It is
    implemented, deterministic and correct; the corpus cannot exercise it.
    """
    import cv2
    import numpy as np

    height, width = grey.shape
    longest = max(height, width)
    if longest > COPY_MOVE_MAX_DIM:
        factor = COPY_MOVE_MAX_DIM / float(longest)
        work = cv2.resize(grey, (max(1, int(round(width * factor))),
                                 max(1, int(round(height * factor)))),
                          interpolation=cv2.INTER_AREA)
    else:
        work = grey

    h, w = work.shape
    if h < COPY_MOVE_BLOCK * 2 or w < COPY_MOVE_BLOCK * 2:
        return None

    pool = COPY_MOVE_POOL
    cell = COPY_MOVE_BLOCK // pool
    positions, signatures = [], []
    for y in range(0, h - COPY_MOVE_BLOCK + 1, COPY_MOVE_STRIDE):
        for x in range(0, w - COPY_MOVE_BLOCK + 1, COPY_MOVE_STRIDE):
            block = work[y:y + COPY_MOVE_BLOCK, x:x + COPY_MOVE_BLOCK]
            if float(block.std()) < COPY_MOVE_MIN_STD:
                continue
            positions.append((x, y))
            signatures.append(block.astype(np.float32).reshape(
                pool, cell, pool, cell).mean(axis=(1, 3)).ravel())

    if len(signatures) < 2:
        return None

    matrix = np.array(signatures, dtype=np.float32)
    coords = np.array(positions, dtype=np.int32)
    quantised = np.round(matrix / COPY_MOVE_SIGNATURE_ROUND)

    # Drop template ornament: any signature the page repeats more often than a
    # paste plausibly would.
    counts = {}
    for row in quantised:
        key = row.tobytes()
        counts[key] = counts.get(key, 0) + 1
    keep = [i for i in range(len(matrix))
            if counts[quantised[i].tobytes()] <= COPY_MOVE_MAX_REPEATS]
    if len(keep) < 2:
        return 0.0

    index = np.array(keep, dtype=np.int64)
    sort_keys = np.concatenate(
        [quantised[index], coords[index].astype(np.float32)], axis=1)
    # Lexicographic, with the position as the final tie-break so two identical
    # signatures always sort into the same order on every run.
    order = np.lexsort(tuple(sort_keys[:, c]
                             for c in range(sort_keys.shape[1] - 1, -1, -1)))

    shifts = {}
    for rank in range(len(order)):
        i = int(index[order[rank]])
        for ahead in range(1, COPY_MOVE_SORT_WINDOW + 1):
            if rank + ahead >= len(order):
                break
            j = int(index[order[rank + ahead]])
            dx = int(coords[i][0]) - int(coords[j][0])
            dy = int(coords[i][1]) - int(coords[j][1])
            if (dx * dx + dy * dy) < (COPY_MOVE_MIN_OFFSET ** 2):
                continue
            similarity = 1.0 - float(np.abs(matrix[i] - matrix[j]).mean()) / 255.0
            if similarity < COPY_MOVE_MIN_SIMILARITY:
                continue
            # Sign-normalised so a pair and its mirror share one displacement.
            key = (dx, dy) if (dx, dy) >= (-dx, -dy) else (-dx, -dy)
            entry = shifts.setdefault(key, [0, 0.0])
            entry[0] += 1
            entry[1] = max(entry[1], similarity)

    qualifying = {k: v for k, v in shifts.items() if v[0] >= COPY_MOVE_MIN_CLUSTER}
    if not qualifying:
        return 0.0
    # Sorted for a stable tie-break between equally sized clusters.
    best = max(sorted(qualifying), key=lambda k: (qualifying[k][0],
                                                  qualifying[k][1]))
    return _clip(qualifying[best][1], 0.0, 1.0)


def _blockiness_profile(grey):
    """Blocking energy at each of the 8 horizontal and vertical grid phases.

    The raw column-difference profile is dominated by text edges, which fall
    wherever the words happen to be and swamp the periodic ridge a JPEG grid
    leaves behind. So each column is measured against its two neighbours
    instead: d(x) - (d(x-1) + d(x+1)) / 2. That cancels the smooth text-driven
    baseline and leaves the boundary ridge, which is the blocking artifact.
    """
    import numpy as np

    values = grey.astype(np.float32)
    dx = np.abs(np.diff(values, axis=1)).mean(axis=0)
    dy = np.abs(np.diff(values, axis=0)).mean(axis=1)

    def ridge(series):
        if series.size < 3:
            return np.zeros(0, dtype=np.float64)
        return (series[1:-1] - 0.5 * (series[:-2] + series[2:])).astype(np.float64)

    def phases(series):
        peaks = ridge(series)
        out = []
        for phase in range(8):
            # ridge() drops the first sample, so index k here is column k + 1.
            picked = peaks[(phase - 1) % 8::8]
            out.append(float(picked.mean()) if picked.size else 0.0)
        return out

    return phases(dx), phases(dy)


def _phase_peak(profile):
    """(winning phase, how many sigma it stands above the other seven).

    A JPEG grid puts one phase far above the rest. An image that was never
    block-compressed gives eight values scattered around zero and the winner is
    whichever noise sample happened to be largest - which is why the margin,
    not the winner, decides whether the question is worth asking at all.
    """
    import numpy as np

    values = np.array(profile, dtype=np.float64)
    if values.size != 8:
        return None, 0.0
    winner = int(np.argmax(values))
    others = np.delete(values, winner)
    spread = float(others.std())
    if spread <= 0.0:
        return winner, 0.0
    return winner, float((values[winner] - others.mean()) / spread)


def _dct_inconsistency(grey):
    """Disagreement in the 8x8 JPEG grid phase across the page, or None.

    Each tile votes for the phase where its blocking energy peaks. If the page
    was compressed once, every tile votes the same way; a region spliced in
    from a differently-aligned JPEG votes differently.

    Returns None when the page shows no blocking structure at all - an image
    that was never JPEG-compressed has no grid, and asking whether a
    non-existent grid is consistent would manufacture a number out of noise.
    """
    import numpy as np

    height, width = grey.shape
    tile_h, tile_w = height // DCT_TILES, width // DCT_TILES
    if tile_h < DCT_MIN_TILE or tile_w < DCT_MIN_TILE:
        return None

    page_x, page_y = _blockiness_profile(grey)
    _phase_x, margin_x = _phase_peak(page_x)
    _phase_y, margin_y = _phase_peak(page_y)
    if max(margin_x, margin_y) < DCT_PEAK_SIGMA:
        return None

    votes, peaked_tiles = [], 0
    for row in range(DCT_TILES):
        for col in range(DCT_TILES):
            tile = grey[row * tile_h:(row + 1) * tile_h,
                        col * tile_w:(col + 1) * tile_w]
            tile_x, tile_y = _blockiness_profile(tile)
            phase_x, tile_margin_x = _phase_peak(tile_x)
            phase_y, tile_margin_y = _phase_peak(tile_y)
            if phase_x is None or phase_y is None:
                continue
            if max(tile_margin_x, tile_margin_y) >= DCT_PEAK_SIGMA:
                peaked_tiles += 1
            votes.append((phase_x, phase_y))

    # If most tiles show no grid of their own, the disagreement between them is
    # noise rather than evidence of a splice.
    if not votes or peaked_tiles < DCT_MIN_PEAKED_TILES * len(votes):
        return None
    counts = {}
    for vote in votes:
        counts[vote] = counts.get(vote, 0) + 1
    # Sorted so a tie between two phases resolves the same way every run.
    modal = max(sorted(counts), key=lambda key: counts[key])
    disagreeing = sum(count for vote, count in counts.items() if vote != modal)
    return _clip(disagreeing / float(len(votes)), 0.0, 1.0)


# --- entry point -----------------------------------------------------------

def image_forensics(path, file_size=None):
    """Compute the 18 visual FUTURE_DERIVED features for one image file.

    Returns (values, notes). `values` is SPARSE: a feature that could not be
    computed is absent, never zero. `notes` records why, for the readiness
    report - names and reasons only, never a value and never anything from the
    record the file belongs to.
    """
    values, notes = {}, {}

    if not path or not os.path.isfile(str(path)):
        notes["decoded"] = False
        notes["reason"] = "file not found"
        values["color_mode"] = "unknown"
        return values, notes

    extension = extension_of(path)
    if extension not in SUPPORTED_EXTENSIONS:
        # PDF lands here. No rasteriser ships with this project, so every pixel
        # feature stays missing and the container is reported as unknown.
        notes["decoded"] = False
        notes["reason"] = "unsupported container: %s" % (extension or "none")
        values["color_mode"] = "unknown"
        return values, notes

    decoded = _decode(path)
    if decoded is None:
        notes["decoded"] = False
        notes["reason"] = "image could not be decoded"
        values["color_mode"] = "unknown"
        return values, notes

    handle, rgb, grey = decoded
    notes["decoded"] = True
    notes["format"] = getattr(handle, "format", None)
    notes["pil_mode"] = handle.mode

    # --- geometry ----------------------------------------------------------
    height, width = grey.shape
    values["image_width_px"] = int(width)
    values["image_height_px"] = int(height)
    if height > 0:
        values["image_aspect_ratio"] = float(width) / float(height)
    values["image_megapixels"] = (float(width) * float(height)) / 1e6

    if file_size is None:
        try:
            file_size = os.stat(path).st_size
        except OSError:
            file_size = None
    pixels = float(width) * float(height)
    if file_size is not None and pixels > 0:
        values["bytes_per_pixel"] = float(file_size) / pixels

    # --- container ---------------------------------------------------------
    values["color_mode"] = COLOR_MODES.get(handle.mode, "unknown")

    quality = _jpeg_quality(handle)
    if quality is not None:
        values["jpeg_quality_estimate"] = quality
    else:
        notes["jpeg_quality_estimate"] = (
            "no quantisation tables; container is %s"
            % (getattr(handle, "format", None) or "unknown"))

    present, software = _exif(handle)
    values["exif_present"] = bool(present)
    values["exif_software_mismatch"] = bool(_software_is_editor(software))

    # --- pixels ------------------------------------------------------------
    for name, computed in (
        ("recompression_ela_score", _ela_score(rgb)),
        ("noise_residual_uniformity", _noise_uniformity(grey)),
        ("edge_density", _edge_density(grey)),
    ):
        if computed is None:
            notes[name] = "not computable on this image"
        else:
            values[name] = float(computed)

    mask = _binarize(grey)
    lines = _text_lines(mask)
    notes["text_lines_detected"] = len(lines)

    skew = _skew_angle(mask, lines)
    if skew is None:
        notes["skew_angle_deg"] = "no text lines detected"
    else:
        values["skew_angle_deg"] = float(skew)

    drift, spacing = _baseline_drift_and_spacing(mask, lines)
    if drift is None:
        notes["text_baseline_drift"] = "no text line had enough glyphs"
    else:
        values["text_baseline_drift"] = float(drift)
    if spacing is None:
        notes["glyph_spacing_variance"] = "no text line had enough glyph gaps"
    else:
        values["glyph_spacing_variance"] = float(spacing)

    margin = _margin_asymmetry(mask)
    if margin is None:
        notes["margin_asymmetry"] = "no foreground content"
    else:
        values["margin_asymmetry"] = float(margin)

    similarity = _copy_move_similarity(grey)
    if similarity is None:
        notes["copy_move_similarity"] = "no textured, separated block pair"
    else:
        values["copy_move_similarity"] = float(similarity)

    inconsistency = _dct_inconsistency(grey)
    if inconsistency is None:
        notes["block_dct_inconsistency"] = (
            "no 8x8 blocking structure; the image carries no JPEG grid")
    else:
        values["block_dct_inconsistency"] = float(inconsistency)

    try:
        handle.close()
    except Exception:
        pass

    return values, notes
