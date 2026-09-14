# Dataset & feature-schema design

The design came first, and the build has since caught up to most of it.
**SIDTD is acquired (§13), 50 certificate template families exist, and the
full 6,000-sample corpus has been generated from them (§14, §15) —
XGBoost, Isolation Forest, EfficientNet-B0 and two fusion variants have all
been trained and evaluated against it (§17, Phase 2A–2H results).** This
document still defines the rules the corpus and every model built from it
must obey; `securecertify_ml/features/schema.py` is the executable half of
it, and §17 records what was actually trained, what shipped, and what
didn't.

---

## 1. What data actually exists today

Measured against the live database and uploads directory, not assumed:

| | |
|---|---|
| Certificate rows | 8 |
| Files on disk | 8 — but only **6 distinct by content** (three are byte-identical JPGs) |
| Formats | 5 jpg, 2 pdf, 1 png |
| OCR ever run | **1** row, and its status is `unsupported_format` (a PDF) |
| Rows with `ocr_status = 'completed'` | **0** |

Two consequences, stated plainly because they shape everything below:

**There is no OCR-completed record anywhere in the system.** Every feature in
the `ocr` and `consistency` groups currently has zero real observations. They
are correctly specified — `server/ocr.cjs` produces exactly those fields — but
nothing has exercised them yet.

**Six distinct documents is not a corpus.** It is roughly three orders of
magnitude short. No model trained on this would mean anything, and the
duplicate JPGs are themselves a leakage hazard (§5).

---

## 2. Feature schema

Version **1.0.0**, defined in `securecertify_ml/features/schema.py`, which is
the single source of truth. 48 features in a fixed order; index equals position
in the vector.

Every feature carries an **availability** tag:

- `available_now` — computable today from the stored OCR JSON, the
  `certificates` row, the owner's profile name, and `os.stat`. **28 features.**
- `future_derived` — needs image decoding (Pillow/OpenCV), a PDF rasteriser, or
  a trained model. Specified so the schema is complete and reviewable, but
  **not computable in this environment. 20 features.**

Nothing in the second set is claimed to work. `extract()` omits what it cannot
compute; it never fabricates a value.

### 2.1 Groups

| Group | Count | Source | Availability |
|---|---|---|---|
| `ocr` | 16 | `certificates.certificate_ocr_data`, exactly as `server/ocr.cjs` writes it | all available now |
| `consistency` | 10 | document content vs. the trusted DB record | all available now |
| `visual` | 20 | file container, pixels, layout geometry | 2 now, 18 future |
| `derived` | 2 | outputs of the CNN and the Isolation Forest, for fusion only | future |

**OCR group** — `ocr_status`, `ocr_overall_confidence`, `ocr_raw_text_length`,
`ocr_fields_present_count`, `ocr_fields_missing_count`,
`ocr_mean_field_confidence`, `ocr_min_field_confidence`, and per-field
confidences for student name, certificate name, institution, issue date,
certificate number, grade and course, plus `ocr_has_student_id` and
`ocr_has_completion_date`.

The per-field confidences matter because tampering is usually *local*. Editing
one line degrades that line's OCR confidence while the page average barely
moves — which is why `ocr_min_field_confidence` is carried separately from the
mean.

**Consistency group** — `name_word_overlap_ratio`, `name_mismatch`,
`certificate_name_overlap_ratio`, `issue_date_parseable`,
`issue_date_delta_days`, `date_order_violation`,
`student_uid_printed_matches`, `certificate_number_wellformed`,
`grade_parseable`, `file_type_ocr_supported`.

These quantify what `server/certificateAnalysis.cjs` already checks as
booleans. `student_uid_printed_matches` is a *comparison only* — a printed
`USR-` id never resolves an account, per the standing note in
`server/ocr.cjs`.

**Visual group** — available now: `file_size_bytes`, `file_extension`.
Future: dimensions, aspect ratio, megapixels, `bytes_per_pixel`,
`jpeg_quality_estimate`, `recompression_ela_score`,
`noise_residual_uniformity`, `edge_density`, `skew_angle_deg`,
`text_baseline_drift`, `glyph_spacing_variance`, `margin_asymmetry`,
`color_mode`, `exif_present`, `exif_software_mismatch`,
`copy_move_similarity`, `block_dct_inconsistency`.

**Derived group** — `visual_cnn_score`, `anomaly_iforest_score`.

### 2.2 Inputs that are forbidden

`schema.EXCLUDED_INPUTS` refuses these before extraction, and
`assert_no_excluded_inputs()` enforces it:

```
status, certificate_status, revoked_at, revoked_by, revocation_reason,
sha256_hash, qr_token, blockchain_status, blockchain_tx_hash,
blockchain_anchored_at, blockchain_reference,
provider_id, student_id, student_uid, id,
certificate_ai_analysis, certificate_ai_status
```

Three separate reasons, any one sufficient:

1. **Leakage.** A model given `revoked_at` learns "revoked implies fraud" and
   then appears to *detect* something it was simply told.
2. **Circularity.** A reviewer deciding whether to revoke would be acting on a
   score derived from the revocation.
3. **Disclosure.** `qr_token` is a bearer credential. It must never enter a
   feature store, a training set, or a model artifact.

### 2.3 Sparse extraction, explicit densification

`extract()` returns a **sparse** dict. A feature that could not be computed is
omitted, never zero-filled — 0.0 is a legitimate value for most of these, and a
confidence of zero is a different fact from an unknown confidence.

Densification is model-specific and explicit:

| Model | Call | Missing becomes |
|---|---|---|
| XGBoost | `to_vector(f, allow_missing=True)` | `None` → NaN, which the learner splits on natively |
| Isolation Forest | `to_vector(f, ANOMALY_FEATURES, allow_missing=False)` + `missing_mask(...)` | the documented per-feature `imputation`, with a companion 0/1 mask |

The mask is not optional. Without it, an imputed model cannot distinguish
"confidence was genuinely 0.0" from "confidence was unknown".

Categoricals encode to their index in `categories` — which is why that tuple is
part of the fingerprint. Reordering it silently remaps every historical value.

### 2.4 Model views, and the constant-feature exclusion (Phase 1H)

There are **three** layers, and collapsing any two of them is a bug:

| Layer | Where | Size | What it means |
|---|---|---|---|
| Canonical schema | `features/schema.py` | **48** | Everything the pipeline can compute. Fingerprinted. |
| Canonical per-architecture views | `schema.ANOMALY_FEATURES`, `schema.FUSION_FEATURES` | **46 / 48** | What each architecture is *capable* of consuming. Also fingerprinted — `_canonical()` hashes them. |
| **Model training views** | `features/views.py` | **43 / 45 / 0** | What a model is actually trained on and scored with. Separately versioned (`MODEL_VIEW_VERSION`). |

The third layer is a separate module rather than an edit to the second because
`schema._canonical()` hashes the canonical views into `schema_fingerprint()`.
Narrowing `ANOMALY_FEATURES` in place would change that fingerprint, invalidate
every artifact ever trained against it, and silently redefine "the anomaly view"
for code already written against it. The schema fingerprint
`f05735f4…b4d4f0` is unchanged by Phase 1H.

**Three features are excluded from every tabular model view:**

| Feature | Corpus value | Production values it never saw |
|---|---|---|
| `ocr_status` | always `completed` | `missing`, `unsupported_format`, `failed` |
| `file_type_ocr_supported` | always `True` | `False` for every PDF upload |
| `file_extension` | always `png` | `jpg`, `jpeg`, `pdf`, `other` |

Phase 1G measured zero variance on all three across all 6,000 samples. A
constant carries no information, so dropping it costs nothing — but that is not
the reason. The reason is that they are constant *in the corpus* and emphatically
not constant *in production*, and a model that saw one value in training and
meets a different one at serving time does something undefined with it.

#### The production limitation this does NOT fix

Excluding them stops a model keying on a value it never varied over. It does not
make the model valid on those inputs.

> **A score computed for a PDF, for a JPEG, or for a certificate whose OCR
> failed is not equivalent to a score computed for a successfully-OCR'd PNG.**
> The corpus contains no such sample, so the model's behaviour there has never
> been measured.

The three features are still extracted, still in the sparse dict, still in
provenance, and still available to the rule layer and to any caller that wants
to gate on them. **They are pipeline and provenance signals, not model signals.**
A caller needing to act on "this was a PDF" must read the feature and decide for
itself; it must not assume the model accounted for it.

This is a limitation of the **corpus**, not of the schema. The honest fix is a
corpus containing PDFs, JPEGs and failed OCR — not a model view that pretends one
exists.

#### Artifact validation

A view can narrow while the 48-feature schema stands still, so a schema check
alone cannot catch an artifact trained on the wider view: it would pass every
check and then be handed a shorter vector. Trained artifacts therefore record
`features.view_compatibility(view)` in their sidecar, and
`artifacts.verify()` refuses on a mismatched view fingerprint, feature count or
name list — and refuses an artifact that recorded no view at all, rather than
assuming it matches.

---

### 2.5 Image forensics — the 18 visual FUTURE_DERIVED features (Phase 2E)

Until Phase 2E the schema declared 48 features and the extractor computed 28.
The 20 it did not compute were tagged `future_derived`, and they were two
different kinds of thing wearing one label:

| | count | why it was not computed | state after 2E |
|---|---|---|---|
| `visual` group | 18 | needed an image decoder | **implemented** in `features/imaging.py` |
| `derived` group | 2 | needed a trained upstream model | still unimplemented — see below |

The schema did not move. `FEATURE_SCHEMA_VERSION` is still `1.0.0` and
`schema_fingerprint()` is still
`f05735f4fe195441ae029a6d5478638bea9afaabd2068d4fc95caa9f89b4d4f0`. Names,
order, indices, dtypes, bounds, categories and imputation values are exactly as
they were; Phase 2E only supplied values for slots that already existed.

#### What the module is allowed to see

`imaging.image_forensics(path, file_size=None)` — a file path and a byte count.
That is the entire input surface. No OCR, no certificate record, no label, no
manipulation type, no template id, no split name, no parent sample, no model
score, and nothing on `schema.EXCLUDED_INPUTS`.

The path is used to *open* the file and for nothing else: it is not parsed,
hashed, or passed to any computation. `tests/test_imaging.py` proves this
behaviourally by copying an image to a filename containing
`FORGED_tampered_label_1_sha256_deadbeef` and requiring every one of the 18
values to come back bit-identical.

#### Containers

PNG, JPG and JPEG — exactly `preprocessing.SUPPORTED_EXTENSIONS`.

**PDF is not supported and is not claimed to be.** Rasterising one needs a
renderer this project does not ship. A PDF yields `color_mode = "unknown"` (the
schema's own category for "could not be examined") and every pixel feature
missing. The same is true of an undecodable or absent file. Guessing would be
worse than returning nothing.

#### Missing is not zero, and here it matters most

Most of these features have a legitimate 0.0: an edge density of zero, an ELA
score of zero and a copy-move similarity of zero are all real measurements. So
absence is signalled by omission, never by a zero. Three features are absent by
design in identifiable, honest circumstances:

| feature | absent when | why not 0.0 |
|---|---|---|
| `jpeg_quality_estimate` | the container is not a JPEG | quantisation tables exist only in a JPEG. For a PNG the quality is unknown, not zero and not 100 |
| `block_dct_inconsistency` | the page carries no 8×8 blocking structure | an image that was never block-compressed has no grid, so there is nothing to be consistent *or* inconsistent about |
| every pixel feature | the container could not be decoded | nothing was measured |

`copy_move_similarity` is the deliberate counter-example: when nothing on the
page is duplicated anywhere else on it, the strongest self-similarity really is
0.0, and that zero is emitted.

`color_mode`, `exif_present` and `exif_software_mismatch` are `nullable=False`.
`color_mode` always resolves — "unknown" is a real category. The two EXIF
booleans are emitted only when the file was actually opened; when it was not,
they are omitted rather than asserted False, on the same reasoning that makes
`student_uid_printed_matches` a documented exception in §2.3. Claiming "this
file carries no EXIF" about a file nobody opened is an invented measurement.

#### Determinism

Every threshold, kernel size, working resolution and encoder quality is a named
constant at the top of `imaging.py`. Nothing samples, nothing reads the clock,
no ordering falls back to a hash — block matching sorts with the block position
as a final tie-break precisely so equal signatures cannot reorder between runs.
`feature_readiness.py` re-extracts a slice of the corpus and requires every
value back bit-identical.

#### Two implementation notes worth keeping

Both were bugs found by measurement, and both would have produced plausible
numbers rather than obvious failures:

* **Text lines are found with `RETR_LIST`, not `RETR_EXTERNAL`.** A certificate
  has a decorative border. After the glyph-merging close, that border is a
  single page-sized outer contour with every line of text nested inside it.
  Asking only for external contours returns the frame and hides the document —
  which silently turned `text_baseline_drift` into a measurement of the border,
  at roughly 100× its true value.
* **Blockiness is measured against a local baseline**, `d(x) − (d(x−1) +
  d(x+1))/2`, not as a raw column mean. The raw profile is dominated by text
  edges, which fall wherever the words happen to be and swamp the periodic
  ridge a JPEG grid leaves behind.

#### The two that remain unimplemented

`visual_cnn_score` and `anomaly_iforest_score` are upstream **model outputs**,
not image measurements. Populating them inside the extractor would be fusion —
and fusion built from models fitted on the same rows has leakage questions that
belong to a phase of their own (Phase 2D built one explicitly, and rejected it).
`provenance()` reports them separately from the 18 for exactly this reason:
"attempted and unavailable" and "not attempted" are different facts.

#### Effect on the already-trained models: none, and it was measured

All 18 features sit in both model views — 18 of the 43 anomaly features and 18
of the 45 fusion features. That looks like a train/serve break, because those
artifacts were fitted when all 18 were absent. It is not, and the check is
recorded here because the reasoning is not obvious:

* **XGBoost** saw them as all-NaN columns and never split on one. The saved
  artifact's own gain table lists 20 features used, and none of the 18 is among
  them, so their values cannot reach any decision.
* **Isolation Forest** saw them as constant imputed columns. A feature with no
  spread in training yields no discriminating split, so the fitted trees carry
  no test that a new value could change the outcome of.

Scoring 80 validation rows twice — once with the new values, once with the 18
forced back to their pre-2E state — returns **bit-identical scores from both
models**. The Phase 2A–2D results therefore still describe the artifacts on
disk. Any *future* retrain will consume these features and produce a different,
and hopefully better, model.

#### What the 6,000-sample corpus actually says

`feature_readiness.py` runs the whole corpus through the extractor and writes
`ml/data/results/image_forensics_readiness.json`. Headline: 6,000/6,000
extracted, **0 extraction errors, 0 zero-vs-missing violations, 0 determinism
failures**, and one shortcut finding.

Coverage splits three ways:

| coverage | features |
|---|---|
| **100%** | 16 of the 18 |
| **9.9%** | `block_dct_inconsistency` |
| **0%** | `jpeg_quality_estimate` |

Both gaps are properties of the corpus, not defects:

* Every sample is a **PNG**, so there are no quantisation tables and
  `jpeg_quality_estimate` is unavailable by definition. It will populate the
  moment a JPEG upload appears.
* The capture profiles encode at quality 58–95 and several resize afterwards.
  At those qualities, on a near-flat synthetic render, the 8×8 blocking ridge
  does not clear a 3σ significance test on ~90% of pages. The gate is
  deliberately strict: the alternative is to report the argmax of noise as if
  it were a grid phase.

Three features are **constant across all 6,000 rows**: `color_mode` (always
`rgb`), `exif_present` (always `False`) and `exif_software_mismatch` (always
`False`) — the generator writes PNG and no EXIF. This is the same situation
Phase 1H found with `ocr_status`, `file_type_ocr_supported` and
`file_extension`, and it has the same shape: constant in the corpus, emphatically
not constant in production. Whether they should join `MODEL_EXCLUDED_FEATURES`
is a **model-view decision for a later phase**, and Phase 2E deliberately did
not make it — changing a view is not a feature-implementation task.

**The one shortcut finding.** `bytes_per_pixel` separates the `archival_png`
capture profile perfectly (gap 0.043, 964 in / 5,036 out). It is the only
lossless profile, so it sits above every lossy one — the feature is behaving
exactly as designed. It is **not** a label shortcut: the scan found no feature
separating any label or manipulation class, and capture profile is drawn
independently of the label by construction (§ capture profiles). The one
inference it enables is "high bytes-per-pixel ⟹ archival_png ⟹ not
`benign_recompression`", and since both `none` and `benign_recompression` are
label 0, that distinguishes two genuine sub-populations and cannot separate
genuine from forged.

**And the finding that matters most: no single feature separates genuine from
forged on this corpus.** Every one of the 15 numeric features has a
genuine-vs-forged Cohen's *d* below 0.23, and eleven are below 0.15 —
negligible by any convention. `copy_move_similarity` is identical to four
decimal places (0.9973 vs 0.9973).

An aggregate label comparison averages eleven different edits into one number,
though, so the report also measures each feature against the untouched pages
per manipulation class. That surfaces two real signals and one systematic
distortion:

| feature × manipulation | Cohen's *d* vs `none` |
|---|---|
| `margin_asymmetry` × `copy_paste_region` | **+0.394** |
| `glyph_spacing_variance` × `partial_replacement` | **+0.215** |
| everything else, any tampering class | < 0.14 |

Those two are small effects, not detectors, but they are the right ones and
they are mechanistically sensible: pasting a region moves content off-centre,
and replacing part of a line disturbs how its glyphs are spaced. They are worth
carrying into a retrain.

The systematic distortion is the more important half. The **largest** effects
in the whole table belong to `benign_recompression` — `bytes_per_pixel` +0.543,
`block_dct_inconsistency` +0.395, `image_megapixels` −0.265,
`noise_residual_uniformity` −0.203 — and `benign_recompression` is **label 0**.
These features are doing exactly what they were designed to do: they detect
*recompression*. On this corpus recompression is a property of the delivery
channel, drawn independently of the label, so what they detect is not forgery.

The cause is in the generator, not the features: the capture profile re-encodes
the **whole page after** the tamper, which erases the local compression
discontinuity that ELA, DCT-grid and noise-residual analysis exist to find. A
tamper pipeline that re-encodes globally after editing defeats
compression-based forensics by construction.

So the honest summary is: implemented, deterministic, correct, and largely
unexercised by this corpus. What they need is a corpus in which the tampered
region is composited at a *different* quality from the page — as a real
forger's would be. That is a dataset change, not a feature change, and it is
the single highest-value next step for this family of features.

### 2.6 Tamper-capture realism mode, and the pilot that tested it (Phase 2F)

Phase 2E ended with a diagnosis: the generator delivers a tampered page through
ONE whole-page capture profile, so the edited region and the paper around it
share an identical compression history and there is no local discontinuity for
ELA, DCT-grid or noise-residual analysis to find. Phase 2F built the fix,
tested it, and it did not work. Both halves are recorded here because the
negative result is the useful part.

#### What was built

`generate(..., realism=False)` — opt-in, off by default. When on, every
**tampered** child has the pixels it actually moved re-encoded with their own
JPEG quality and noise before the page-wide delivery capture, via
`render.apply_local_capture`. The region is found by differencing the clean
render against the tampered one, so it works for all eleven manipulations
without each having to report a box.

Four local histories, drawn from a stream of their own so switching the mode on
disturbs no other seeded decision:

| name | JPEG quality | noise σ |
|---|---|---|
| `source_fine` | 92 | 0.0 |
| `source_office` | 84 | 0.8 |
| `source_web` | 72 | 1.5 |
| `source_poor` | 62 | 2.5 |

Qualities deliberately overlap the page profiles' 58–95 band: a region encoded
outside it would be detectable on quality alone, and the experiment would then
measure a giveaway rather than a forensic signal. The crop is **not** snapped to
the 8-pixel grid, so the region's lattice is offset from the one the page-wide
encode later imposes — that misalignment is exactly what
`block_dct_inconsistency` exists to measure.

`tamper.apply` refuses a local capture on `benign_recompression`, and genuine
parents never enter the tamper path at all. **A label-0 sample can never
acquire a local splice artifact**, which is checked at both levels.

#### The pilot was a paired experiment, not two corpora

Two 1,000-sample arms — `synthetic_control_pilot` and
`synthetic_realism_pilot` — from the same seeds, templates, records,
manipulations, severities and delivery profiles. The only difference is the
local capture. Verified: **1,000 shared sample ids, all 500 genuine samples
byte-identical, all 500 tampered samples differing**, labels, splits, lineage
and manipulation types identical throughout. The byte-identical genuine half is
a built-in null — any feature that moves on it would be a broken measurement,
and none did.

#### The result: no signal

Genuine-vs-forged Cohen's *d*, control → realism, for every numeric feature:

| feature | control | realism |
|---|---|---|
| `bytes_per_pixel` | −0.193 | −0.118 |
| `image_megapixels` | +0.146 | +0.146 |
| `noise_residual_uniformity` | +0.087 | +0.018 |
| `recompression_ela_score` | +0.082 | +0.064 |
| `block_dct_inconsistency` | +0.018 | −0.011 |
| every other feature | < 0.10 | < 0.10 |

**Not one feature reaches |d| ≥ 0.20 in either arm, and several got worse.**
The pixels did change — `bytes_per_pixel` moved on 100% of tampered samples,
`noise_residual_uniformity` on 70% — but the change is not discriminative.

#### Why, in three measured steps

1. **Dilution.** The edited region has a median area of 10,466 px — **0.95% of
   a ~1.1 MP page**. A page-level percentile cannot see a region that small.
2. **The page-wide capture erases it.** Four of the six delivery profiles
   resize before encoding, which destroys the local lattice outright. Only
   41% of tampered samples (`archival_png` and `scan_fine`, which do not
   resize) could carry the local history through at all — and within that
   subset the in-region ELA ratio was still unchanged: control 2.567, realism
   2.770 mean, medians 2.461 vs 2.312.
3. **The signal was already there, and it is not compression.** In the CONTROL
   arm the tampered region is already 2.5–4× more ELA-responsive than the page
   around it. Freshly drawn synthetic text is crisp and re-encodes strongly
   whatever its history, so adding a compression history has nothing to add.

A more localised summary statistic does not rescue it either: replacing the
p99 hot-spot measure with the block maximum lifts genuine-vs-forged *d* from
+0.122 to only +0.164, still below materiality, and the realism arm is no
better (+0.150).

#### What this actually says about the corpus

The root cause is deeper than capture ordering: **the whole page is synthetic,
so the tampered region is not materially different in origin from the genuine
content around it.** On a real document, genuine text has been through the same
acquisition as the page it sits on and a spliced region has not. Here every
glyph — original or forged — is drawn by the same renderer at the same
sharpness, so there is no provenance boundary for compression forensics to
find, and manufacturing one inside a 1% region does not create it.

Scaling this pilot to 6,000 samples would multiply the sample count of an
effect that is not there. The generator mode is kept, off by default and
documented, because it is the right mechanism; what it needs is a corpus whose
genuine content has an acquisition history of its own — scanned or photographed
pages rather than clean renders — so that a spliced region differs from its
surroundings in provenance and not only in content.

## 3. Model suitability

### EfficientNet-B0 — visual analysis

**Consumes no tabular feature.** It reads the preprocessed page image:
224×224, RGB, ImageNet normalisation (fine-tuning pretrained weights), as
recorded in `schema.IMAGE_INPUT`. It **produces** `visual_cnn_score`.

Worth stating because it is a common confusion: features are for the tabular
models; the CNN is fed pixels. Its role is localised manipulation — splice
boundaries, cloned regions, text pasted at a different resolution from the page
it sits on — and it is built **last**: most expensive, least interpretable,
easiest to fool.

### Isolation Forest — anomaly detection

Consumes `ANOMALY_FEATURES`: the `ocr`, `consistency` and `visual` groups,
**excluding `derived`**. An anomaly score must not be an input to the anomaly
model that produces it.

Requirements it imposes: dense input (hence the imputation policy above), and
low dimensionality — isolation depth degrades as dimensions grow.

**Phase 2E made that concrete.** The 18 image-forensic features have landed, and
they are 18 of the anomaly view'''s 43 columns. The artifact on disk was fitted
before they existed, so it is unaffected (see §2.5), but the next retrain will
hand Isolation Forest a 43-column input in which 42% of the columns are new and
— on this corpus — carry no genuine/forged signal. Pruning by measured
contribution, rather than feeding all 43 wholesale, is the open question for
that retrain.

It is the stage that can actually be trained here, because it needs **only
genuine documents**. That matters: see §4.

### XGBoost — structured classification and fusion

Consumes `FUSION_FEATURES` — everything, including the two upstream model
scores. Handles NaN natively, so it takes the sparse vector unimputed.

Intended primary signal: trains on modest data, runs in milliseconds on CPU,
and explains itself through per-feature contributions. A readable
logistic-regression baseline comes first; boosting is justified only by beating
it.

---

## 4. Synthetic tampering strategy

Supervised fraud detection needs labelled forgeries. A final-year project will
not have a credible corpus of real ones, so positives are **synthesised** from
genuine documents. This must be stated in any write-up: the model is validated
against synthetic manipulation, not against real-world fraud.

This is also the argument for Isolation Forest carrying real weight — it trains
on genuine documents alone and does not inherit the synthesis bias.

Ten manipulation classes, each with the signal it is meant to expose:

| # | `tamper_class` | Method | Primary expected signal |
|---|---|---|---|
| 1 | `text_replacement` | Inpaint a text region, re-render with a matched font | `text_baseline_drift`, `glyph_spacing_variance`, local OCR confidence |
| 2 | `name_alteration` | Replace the student-name line only | `name_word_overlap_ratio`, `ocr_conf_student_name` |
| 3 | `id_alteration` | Alter the printed `USR-`/roll number | `student_uid_printed_matches` = mismatch |
| 4 | `date_alteration` | Change issue or completion date digits | `issue_date_delta_days`, `date_order_violation` |
| 5 | `grade_alteration` | Change grade/CGPA/percentage digits | `ocr_conf_grade`, `block_dct_inconsistency` |
| 6 | `certificate_number_alteration` | Alter the reference number | `certificate_number_wellformed`, `ocr_conf_certificate_number` |
| 7 | `seal_signature_manipulation` | Move, rescale, or transplant a seal/signature | `copy_move_similarity`, `noise_residual_uniformity` |
| 8 | `copy_paste_region` | Clone a region from elsewhere on the same page | `copy_move_similarity` |
| 9 | `font_layout_inconsistency` | Re-render a line in a near-miss font or weight | `glyph_spacing_variance`, `margin_asymmetry` |
| 10 | `partial_replacement` | Composite a block from a *different* certificate | `block_dct_inconsistency`, `recompression_ela_score` |

Plus one non-manipulation transform, which must be labelled **genuine**:

| — | `benign_recompression` | Re-encode, resize, rescan-simulate | Trains the model that recompression alone is not fraud |

That last row is the most important in the table. Without it the model learns
"JPEG artifacts ⇒ forged" and every legitimately re-saved certificate is
accused.

### Severity tiers

Each sample carries `tamper_severity` ∈ {`subtle`, `moderate`, `obvious`}.
Recall must be reported **per tier**. A model that catches only `obvious` is
worth knowing about, and an aggregate number hides it.

### Generation rules

- Manipulate a **copy**. The source file is never modified; the platform's
  stored SHA-256 describes bytes on disk.
- Record, per sample: `source_id`, `template_id`, `tamper_class`,
  `tamper_severity`, transform parameters, and the RNG seed. Unreproducible
  data is unreviewable.
- Generate an equal number of `benign_recompression` samples to the
  manipulated ones, so compression artifacts do not correlate with the label.

---

## 5. Labels, splits, and leakage

### Labels

| Field | Values |
|---|---|
| `label` | `0` genuine · `1` manipulated |
| `tamper_class` | `none` + the ten above |
| `tamper_severity` | `none` · `subtle` · `moderate` · `obvious` |
| `source_id` | the genuine document this derives from |
| `template_id` | the layout family the source belongs to |
| `source_sha256` | content hash of the genuine source |

### Split rule

**Group split by `template_id`, before any augmentation. 60 / 20 / 20.**

Grouping by `template_id` rather than `source_id` is deliberate and stricter.
Two certificates issued from the same institutional template share layout,
fonts and margins; a model can memorise the template and score well without
learning anything about manipulation. Grouping by source alone would let that
through.

Additionally: **hold out at least one entire template family from training**,
as an unseen-template test set. Performance on a template the model has never
seen is the only honest estimate of how it behaves on a new institution.

Stratify `tamper_class` and `tamper_severity` *within* groups so no split ends
up without a class.

### Leakage prevention — checks that must pass before any training run

1. `train.source_id ∩ val.source_id = ∅`, and likewise for every other pair.
2. `train.template_id ∩ val.template_id = ∅`, and likewise.
3. **No `source_sha256` appears in more than one split.** This is not
   theoretical here — the uploads directory already contains three
   byte-identical JPGs under different filenames. Splitting on filename would
   put the same image in train and test today.
4. Splits are computed on genuine sources **before** augmentation; a derived
   sample inherits its source's split assignment and may never be reassigned.
5. No feature derives from a field in `EXCLUDED_INPUTS` (§2.2) — those encode
   the answer.
6. Assignments are recorded in a manifest and reused, not recomputed per run.

These belong in a script that runs and fails loudly, not in a checklist someone
reads.

---

## 6. Evaluation

Minimum reportable set, on the held-out test split **and** separately on the
unseen-template split:

| Metric | Why |
|---|---|
| Precision | Of those flagged, how many were actually manipulated |
| Recall | Of manipulations, how many were caught |
| F1 | Balance, per class and macro-averaged |
| ROC-AUC | Threshold-independent ranking quality |
| PR-AUC | More informative than ROC under class imbalance — report both |
| Confusion matrix | Full, not summarised |
| **False-positive rate** | **The headline number** |

**FPR is the headline because a false positive accuses a real student.** This
is not a symmetric cost problem: a missed forgery leaves the existing
authoritative checks — SHA-256, ledger, revocation, access control — exactly as
they were, whereas a false accusation is a new harm the system did not
previously cause.

Operating point selection follows from that: fix a maximum acceptable FPR
first, then report the recall achieved at that threshold. Do not tune for
accuracy or F1 and report the FPR that results.

Also required:

- **Per-`tamper_class` and per-`tamper_severity` recall.** Aggregates hide that
  a model catches only the obvious cases.
- **Comparison against the existing rule-based layer.** If the model does not
  beat `server/certificateAnalysis.cjs`, it does not ship.
- **Never accuracy alone.** With realistic class balance it is uninformative.

---

## 7. Schema versioning and artifact compatibility

### Version semantics

| Change | Bump | Fingerprint | Effect |
|---|---|---|---|
| Feature renamed, reordered, retyped, re-scaled, or its meaning/preprocessing changed | **MAJOR** | changes | every artifact invalid; retrain |
| Feature appended at the end | **MINOR** | changes | vector length moves; retrain |
| Description or docs only | PATCH | unchanged | artifacts stay valid |

Descriptions sit outside the hash deliberately, so fixing a typo does not
invalidate every trained model.

### The compatibility rule

`schema_fingerprint()` is SHA-256 over the canonical schema: version, and for
every feature its index, name, group, availability, dtype, bounds, categories,
nullability and imputation — plus the `anomaly`/`fusion` views and the CNN
input spec.

Every artifact must sit beside a JSON sidecar carrying
`schema.compatibility()`:

```json
{
  "feature_schema_version": "1.0.0",
  "feature_schema_fingerprint": "<64 hex>",
  "feature_count": 48
}
```

**The loader must refuse on mismatch.** `artifacts.verify(name)` raises
`SchemaError` unless the sidecar's fingerprint equals the current one; a
missing fingerprint is also a refusal, never a pass. `artifacts.is_loadable()`
wraps it, and the three stage `is_available()` checks call *that* — so a schema
mismatch surfaces as `model_status: "unavailable"` with **no score at all**,
rather than a plausible-looking number from a stale model.

The fingerprint is compared rather than the version string because the mistake
being guarded against is exactly a contributor editing a feature and forgetting
to bump the version. A version check alone would not catch it; the hash does.

Every response also reports the schema *this build* speaks
(`model.feature_schema_version` / `_fingerprint`), so a stale deployment is
distinguishable from a stale model.

---

## 8. Candidate datasets (research survey)

Surveyed September 2026 against official sources — the paper, the authors' own
repository, or the hosting institution. Acquisition outcomes are in §13.

> **The headline finding: no open-access academic-certificate forgery dataset
> was found.** Not one. The nearest usable corpora are general document
> tampering (DocTamper), receipts (Find it again!, T-SROIE), and identity
> documents (SIDTD, DocXPand-25k). Any claim that a public
> certificate-specific forgery benchmark exists should be treated as
> unsupported until someone produces the source.

### Class A — certificate-specific and directly useful

**Empty.** Nothing surveyed qualifies.

One candidate was examined and rejected: a "Certificate Forgery Detection"
object-detection set on Roboflow Universe (publisher `bnm`, April 2023). The
page could not be retrieved for verification (HTTP 403), and it carries no
paper, no documented provenance, and no description of how its forgeries were
produced. **Unverifiable provenance is disqualifying** for a project whose
entire claim rests on where its data came from → Class D.

The consequence: **the certificate-domain data must be created by this
project** (§4, §10, §11). That is a finding about the field, not a gap in the
search.

### Class B — document forgery, useful for pretraining and evaluation

| Dataset | Source | Size | Labels / manipulations | Format | Licence | Academic use |
|---|---|---|---|---|---|---|
| **DocTamper** (CVPR 2023, Qu et al.) | [github.com/qcf-568/DocTamper](https://github.com/qcf-568/DocTamper) · [CVPR 2023 paper](https://openaccess.thecvf.com/content/CVPR2023/html/Qu_Towards_Robust_Tampered_Text_Detection_in_Document_Image_New_Dataset_CVPR_2023_paper.html) | 170,000 images; 120,000 train, test split as DocTamper-Test 30,000 / FCD 2,000 / SCD 18,000. Built from 50,562 collected documents | Tampered-text localisation; copy-move, splicing, generative text edits. Contracts, invoices, receipts (bilingual) | JPEG | Non-commercial; verbatim: *"licensed to universities and research institutions"* | **Conditional** — password by request from an education email; applicant must be *"a full-time employee of a university or research institute"* and sign a form |
| **Find it again!** (ICDAR 2023, L3i La Rochelle) | [l3i-share.univ-lr.fr/2023Finditagain](https://l3i-share.univ-lr.fr/2023Finditagain/index.html) · [Springer](https://link.springer.com/chapter/10.1007/978-3-031-41682-8_28) | 988 scanned receipts, **163 forged**. Derived from SROIE | Forged/authentic + bounding box of the modification, entity modified, method used, modified-vs-copied region | PNG + transcriptions | **Not stated on the dataset page** — confirm with the authors before use | Likely, unconfirmed |
| **SIDTD** (Sci. Data 2024) | [github.com/Oriolrt/SIDTD_Dataset](https://github.com/Oriolrt/SIDTD_Dataset) · [arXiv 2401.01858](https://arxiv.org/abs/2401.01858) | Extends MIDV-2020's 1,000 mock documents; **exact bona-fide/forged counts not confirmed from the primary source in this review** | Bona fide vs forged; Crop & Replace, inpainting. 10 nationalities | Images | Repository states **CC-BY-4.0** | Yes |
| **DocXPand-25k** (2024) | [github.com/QuickSign/docxpand](https://github.com/QuickSign/docxpand) · [arXiv 2407.20662](https://arxiv.org/abs/2407.20662) | **24,994** labelled ID images; 9 fictitious designs (4 ID cards, 2 residence permits, 3 passports) | Rich field labels; synthetic generation rather than forgery labels | Images | Dataset **CC-BY-NC-SA 4.0**; code MIT | Yes, non-commercial |
| **MIDV-2020** | [l3i-share.univ-lr.fr/MIDV2020](https://l3i-share.univ-lr.fr/MIDV2020/midv2020.html) · [arXiv 2107.00396](https://arxiv.org/abs/2107.00396) | 1,000 mock documents × (1,000 clips + 1,000 scans + 1,000 photos), 10 countries | Genuine only — the bona fide half of SIDTD | Images / video | Licence acceptance via form | Yes, after accepting |
| **T-SROIE** (2022) | [github.com/wangyuxin87/Tampered_sroie](https://github.com/wangyuxin87/Tampered_sroie) | 462 images / 4,343 cropped patches (per survey) | Text tampering via SRNet; localisation | Images | Not stated | Likely, unconfirmed |

Generic (non-document) image forensics, from the maintained
[Image-Forgery-Datasets-List](https://github.com/greatzh/Image-Forgery-Datasets-List).
Useful only as an out-of-domain sanity check — natural photographs, not
documents:

| Dataset | Size | Manipulations | Year |
|---|---|---|---|
| CASIA v2.0 | 7,491 authentic / 5,123 forged | splicing, copy-move, removal | 2013 |
| IMD2020 | 35,000 authentic / 35,000 forged | splicing, copy-move, removal | 2020 |
| DEFACTO | 229,000 forged | splicing, copy-move, removal | — |
| CoMoFoD | 260 authentic / 260 forged | copy-move | 2013 |
| COVERAGE | 100 pairs | copy-move | 2016 |
| Columbia (gray) | 933 authentic / 912 spliced | splicing | 2004 |

That survey notes **no explicit licence terms** for most of these. Each must be
confirmed individually before use.

### Class C — OCR / structured-document support

| Dataset | Source | Size | Use here |
|---|---|---|---|
| **SROIE** (ICDAR 2019) | ICDAR 2019 Robust Reading Challenge, Task 1–3 | 1,000 scanned receipts (626 train / 347 test) | Exercises the OCR + consistency feature groups end to end — which **zero** platform records currently do (§1) |
| **FUNSD** | [arXiv 1905.13538](https://arxiv.org/pdf/1905.13538) | 199 annotated forms, 9,707 entities, 31,485 word-level annotations, 4 entity types | Noisy-scan field extraction; calibrating the confidence features |
| **RVL-CDIP** | [huggingface.co/datasets/aharley/rvl_cdip](https://huggingface.co/datasets/aharley/rvl_cdip) | 400,000 grayscale images, 16 classes, 25k/class (320k/40k/40k) | Document-domain visual pretraining. Subset of IIT-CDIP from the Legacy Tobacco Documents Library — check the [UCSF terms](https://www.industrydocuments.ucsf.edu/help/copyright/) |

### Class D — unsuitable

- **Roboflow "certificate forgery detection"** — unverifiable provenance (above).
- **Face-forgery corpora** (FaceForensics++, OpenForensics, ForgeryNet) — wrong
  domain entirely; faces, not documents.
- **Blockchain-credential papers** surfaced by certificate-fraud searches —
  these describe verification *architectures*, not datasets. Several are
  relevant as related work for the report; none provides data.

### Acquisition recommendation

Request or download in this order; each earns its place:

1. **Find it again!** — smallest, closest to the task (real localised document
   forgery with annotated modification types), immediately usable. *Confirm the
   licence with the authors first.*
2. **SIDTD** — CC-BY-4.0, no gatekeeping, genuine-vs-forged pairs on structured
   documents. The cleanest licence of the group.
3. **SROIE** — makes the OCR and consistency features exercisable at all.
4. **DocTamper** — the strongest corpus by far, and the right source for
   EfficientNet-B0 domain pretraining. **Request early**, because access needs a
   university-affiliated applicant. If a supervisor will apply, this is the
   highest-value item; if not, it is unavailable and the plan must not depend
   on it.
5. **RVL-CDIP** — only if visual pretraining proves data-starved.
6. **DocXPand-25k / MIDV-2020** — optional; useful if the fusion model needs
   more structured-document variety.

Everything else: not now.

---

## 9. Privacy and licensing rules

Non-negotiable, and they bind before any file is fetched.

1. **Real student certificates are not training data.** They are personal data.
   They may be used only with explicit, documented, informed permission and a
   stated retention period. Absent that, they are not used — there is no implied
   consent from a document having been uploaded to a demo.
2. **The application's `uploads/` directory stays out of the research set.**
   Production certificates are never copied into `ml/data/`. The six distinct
   files there are demonstration material for the *application*, not corpus
   material for the *model*.
3. **No personally identifying data is committed, ever.** `ml/data/**` is
   gitignored except for its README files and `.gitkeep` markers. Names, student
   IDs and institutions on any document entering the tree must be synthetic.
4. **Every corpus records its licence before use.** A `LICENSE` or `SOURCE.md`
   in `raw/<dataset_name>/`, and the manifest's `license` field is required —
   validation rejects a row without one.
5. **Honour the non-commercial terms.** DocTamper and DocXPand-25k are
   non-commercial; academic work fits, but the restriction follows any derived
   artifact and must be stated in the report.
6. **Cite every dataset** in the report, with the paper and the URL.
7. **Retention:** external corpora stay in `raw/` for the project's duration and
   are deleted at its end unless the licence permits retention. Synthetic data
   is regenerable from seeds and need not be archived.

---

## 10. Synthetic certificate generation

Detailed in §4. The point that matters for acquisition: **the
certificate-domain positives and negatives are both created here**, because
Class A is empty.

Sources must be **self-authored templates** — certificate layouts written for
this project with fictitious institutions, names and identifiers. Not scraped
certificates, and not real ones with names painted over: residual text,
metadata and compression history survive that.

Inheritance rule for every generated variant, enforced by
`dataset.validate_manifest`:

| Inherited unchanged from the parent | Newly assigned |
|---|---|
| `source_id` | `sample_id` — deterministic, from `sample_id_for()` |
| `source_sha256` | `sample_sha256` — this file's own hash |
| `template_id` | `manipulation_type`, `tamper_severity` |
| `split` — by construction, since split is a function of `template_id` | `parent_sample_id` → the parent |
| `license`, `provenance` | `generator_seed`, `generator_params` |

A child that disagrees with its parent on `source_id`, `template_id`,
`source_sha256` or `split` is a validation failure, not a warning.

---

## 11. Target dataset size

Planning targets for a final-year project on CPU, set before generation. The
certificate-domain tiers are now measurements — `corpus6000.report.json` — not
projections; the external-corpus tiers are still targets, unchanged since
acquisition stalled on licence gates (§13).

| Tier | Target | Purpose | Status |
|---|---|---|---|
| **Self-authored certificate templates** | 40–60 distinct layouts | The split-grouping unit. Breadth matters far more than volume — 60 templates × 30 renders generalises better than 6 × 300 | **50 built** (§15) |
| **Genuine certificate renders** | 1,500–2,500 | Trains Isolation Forest (genuine-only); the negative class | **1,500 generated** — at the lower edge of target |
| **Synthetic manipulations** | 2,000–3,000 | ~1 per genuine across the ten classes, stratified by severity | **3,000 generated**, 273–332 per class (§14 table) |
| **Benign recompressions** | ≈ equal to manipulations | Labelled genuine, so compression never correlates with the label | **1,500 generated** — equal to the genuine renders, not to the 3,000 manipulated total |
| **Certificate-domain total** | **≈ 5,000–8,000** | | **6,000 generated** (3,000 genuine incl. benign recompression + 3,000 forged), extracted with 0 errors (§17) |
| **External document forgery** | 988 (Find it again!) + SIDTD; DocTamper's 170,000 *if* access is granted | Out-of-domain evaluation; CNN domain pretraining | SIDTD acquired (§13); Find it again! and DocTamper still pending, unchanged |
| **External OCR support** | SROIE, 1,000 | Exercises OCR/consistency features, which have **zero** real observations today | still pending — ICDAR portal account (§13) |
| **Platform demo certificates** | 6 distinct (already on disk) | **Demonstration only. Never in train, val, or test.** | present, excluded |

Hold out **8–12 whole template families** as `unseen_template` — **10 held
out** in the generated corpus (§15).

Sizing rationale: EfficientNet-B0 fine-tuning on a binary task with heavy
augmentation is workable in the low thousands; XGBoost over 48 features is
comfortable at 2,000+ rows; Isolation Forest needs only a few hundred genuine
vectors. The binding constraint is **template diversity, not sample count** —
which is exactly what the split rule measures.

---

## 12. What each model consumes

| Model | Input | Data needed | Trainable without forgeries? |
|---|---|---|---|
| **EfficientNet-B0** | 224×224 RGB image tensor (`schema.IMAGE_INPUT`), **no tabular feature** | Balanced genuine/manipulated certificate renders; optional DocTamper or RVL-CDIP domain pretraining | No — needs both classes |
| **Isolation Forest** | `ANOMALY_FEATURES` (46), dense + missing-mask | **Genuine only**, 500+ vectors | **Yes** — which is why it carries real weight |
| **XGBoost** | `FUSION_FEATURES` (48), sparse with NaN | Labelled both classes, 2,000+ rows, including the two upstream scores | No |
| **Hybrid evaluation** | — | Held-out test **and** unseen-template split, plus an external corpus as an out-of-domain sanity check | — |

Isolation Forest is the one stage that does not inherit synthesis bias, because
it never sees a synthetic forgery. When it and the classifier disagree, that
difference is informative and should be reported, not averaged away.

---

## 13. Acquisition status (Phase 1E)

Acquisition ran against the §8 recommendation. **One of four corpora was
acquired; the other three are blocked** by access conditions that were not
worked around, which is the correct outcome rather than a shortfall.

SIDTD is complete and verified:

```
templates.zip   1,273,966,468 bytes (matches the origin's Content-Length exactly)
sha256          e21a1c8bb85a184137faac160641f67bfe39b96b50ce1f645626e10a35567c0f
integrity       3,461/3,461 entries pass their stored CRC-32
manifest        2,222 rows, validation PASSED, 0 leakage, 0 orphans
```

The origin is slow and reset the connection several times. Every interruption
was recovered by `curl -C -` resuming from the partial file; the transfer was
never restarted from zero. Because a resumed transfer can append at the wrong
offset and leave an archive that opens fine but is corrupt inside, the result
was checked both by size and by full CRC verification.

| Corpus | Status | Reason |
|---|---|---|
| **SIDTD** | **ACQUIRED / READY** | CC-BY-4.0, direct HTTP, no registration |
| Find it again! | **PENDING** | No licence stated by the publisher |
| SROIE | **PENDING** | ICDAR RRC portal account required |
| DocTamper | **PENDING** | Applicant must be a full-time university/research employee |

Each corpus has a `raw/<name>/SOURCE.md` recording its licence, source URL,
paper, status, and — where pending — the exact blocker and what would unblock
it. `require_provenance()` refuses a corpus whose SOURCE.md is missing or
incomplete, so an undocumented dataset cannot enter the pipeline at all.

### On the three that were not acquired

**Find it again!** is the notable one. The download link is public and ungated —
`http://l3i-share.univ-lr.fr/2023Finditagain/findit2.zip` — so acquiring it
would have been trivial. It was not acquired because the publisher states **no
licence, no terms of use, and no conditions of use**; the only obligation
mentioned is a funder acknowledgement. No stated licence means no granted
rights, and §8's own rule is to acquire nothing whose licence cannot be
verified. One email to the L3i authors resolves it.

**SROIE** requires an ICDAR Robust Reading Competition portal account.
Third-party GitHub mirrors exist and were deliberately not used: taking data
from a mirror to sidestep the publisher's access route defeats the restriction
and destroys the provenance claim.

**DocTamper** releases its password only to a full-time employee of a
university or research institute, on a signed application from an institutional
email. A student cannot satisfy that, and mirrors or shared passwords would
breach the authors' terms. It needs a supervisor to apply — and the plan must
not depend on it arriving.

### What SIDTD actually contains

Read from the archive's own central directory and annotations via HTTP range
requests — measured, not repeated from a claim. Phase 1D recorded
these counts as *unconfirmed*; they are now measured:

| | |
|---|---|
| Genuine | **1,000** — 10 templates × 100 |
| Forged | **1,222** |
| Templates | **10** — `alb_id`, `aze_passport`, `esp_id`, `est_id`, `fin_id`, `grc_passport`, `lva_passport`, `rus_internalpassport`, `srb_passport`, `svk_id` |
| Annotations | one JSON per forgery + one VIA region file per template |

Each forgery's annotation records `ctype` (how it was made), `src` (**the exact
genuine file it derives from**), and `field` (which field was altered). That is
real lineage, so `parent_sample_id`, `source_id` and `source_sha256` are
populated from the corpus's own metadata rather than inferred from filenames.

### A taxonomy gap this surfaced

SIDTD's manipulation vocabulary (`Inpaint_and_Rewrite`, `Crop_and_Replace`,
over fields like `expiry_date` and `number`) does not map cleanly onto a
certificate-specific taxonomy. Two options were available: force each into the
nearest bucket, or refuse the sample. Both are wrong — the first fabricates a
label, the second discards a real forgery.

Manifest schema **1.1.0** adds a third: `manipulation_type: "unspecified"`,
meaning *known to be manipulated, but the source corpus does not describe how in
terms this taxonomy can express*. It is never a default. `sidtd.map_manipulation`
maps what it can from the corpus's own `field` and `ctype`, and every unmapped
pair is counted and reported in the quality report.

The bump is additive — every 1.0.0 row stays valid. Note that
`MANIFEST_SCHEMA_VERSION` participates in `sample_id_for()`, so ids differ
between 1.0.0 and 1.1.0. No manifest existed at 1.0.0, so nothing is
invalidated.

### Handling guarantees

- **Raw archives are never modified or extracted.** Inspection reads entries in
  place with `zipfile`, so each recorded SHA-256 stays meaningful and disk usage
  is not doubled. Verified: an archive's hash is identical before and after a
  full scan.
- **No provenance, no use.** Enforced before any sample is read.
- **No invented labels.** A sample the classifier cannot resolve is counted as
  unclassified and produces no manifest row.
- **Production uploads are not training data.** Nothing from the application's
  `uploads/` directory entered `ml/data/`.

---

## 14. Synthetic certificate generator (Phase 1F-A)

Built and validated on a **dry-run only**. The full 5,000–8,000 target has not
been generated.

`securecertify_ml.dataset.{templates,render,tamper,generate}` +
`ml/generate_certificates.py` + `ml/tests/test_generator.py`.

### Everything is invented, and says so

Six self-authored templates with fictional institutions, invented given/family
names, and randomly generated `USR-XXXXXXXX` identifiers. No real institution,
person, logo, seal or credential is depicted, and the production `uploads/`
directory is not touched.

**Every rendered page carries a permanent banner:**

```
SYNTHETIC RESEARCH SAMPLE - NOT A REAL CREDENTIAL
```

plus a footer naming the generator. It is drawn on genuine and tampered pages
alike, deliberately — a marker present on only one class would become a feature
the model separates classes by, which would be worse than useless.

### Templates

| slug | id | layout |
|---|---|---|
| `aventine_diploma` | `synthcert:aventine_diploma_v1` | 1400×990 landscape |
| `brackenmoor_award` | `synthcert:brackenmoor_award_v1` | 1500×1000 landscape |
| `calder_transcript` | `synthcert:calder_transcript_v1` | 1000×1420 portrait |
| `dunmere_record` | `synthcert:dunmere_record_v1` | 1020×1440 portrait |
| `eastwold_certificate` | `synthcert:eastwold_certificate_v1` | 1180×840 compact |
| `fairholt_diploma` | `synthcert:fairholt_diploma_v1` | 1440×960 wide |

Nine text fields (institution, certificate name, student name, student UID,
course, issue date, certificate number, grade, signatory) plus two drawn
regions (seal, signature).

Template IDs are deterministic and are the **split-grouping key**. Changing a
layout means minting a new id with a bumped version, never editing one in
place — otherwise previously generated samples would disagree with the layout
their id claims.

### Determinism

Same template + same seed → **byte-identical PNG**. Three things make that
hold:

- **Only Pillow's bundled scalable font.** System fonts differ per machine; a
  render that used them would reproduce here and nowhere else.
- **Every random choice from an explicitly seeded `random.Random`.** Nothing
  reads the global RNG, the clock, or the filesystem.
- **PNG for genuine samples** — lossless and deterministic, so a sample's
  SHA-256 is a stable identity. JPEG appears only where a manipulation
  deliberately introduces compression.

Seeds are **derived, not drawn**: `genuine_seed(template_id, index,
master_seed)` hashes its inputs, so regenerating sample 7 of a template
reproduces exactly sample 7 even if the rest of the run is generated in a
different order or not at all.

### The renderer records field boxes

`render()` returns the bounding box of every field it draws. The tamper engine
targets those boxes, so "grade alteration" provably alters the grade rather
than a patch of background near it. Without this the labels would be
aspirational.

### Tampering — 11 operations

The ten manipulations from §4 plus `benign_recompression`:

| operation | target | label |
|---|---|---|
| `text_replacement` | course / title / institution / signatory | 1 |
| `name_alteration` | student_name | 1 |
| `id_alteration` | student_uid | 1 |
| `date_alteration` | issue_date | 1 |
| `grade_alteration` | grade | 1 |
| `certificate_number_alteration` | certificate_number | 1 |
| `seal_signature_manipulation` | seal / signature region | 1 |
| `copy_paste_region` | clones a region onto the same page | 1 |
| `font_layout_inconsistency` | re-renders a line off-metric | 1 |
| `partial_replacement` | composites a block from a **different** template | 1 |
| `benign_recompression` | JPEG re-encode / resize / blur | **0** |

Severity tiers are real, not decorative: `subtle` edits preserve length and
metrics (a one-digit date change that leaves the layout untouched), `obvious`
ones are visibly off-metric. Recall is to be reported per tier, so the tiers
have to differ — verified by three distinct output hashes per operation.

`partial_replacement` **refuses** to run without a donor page rather than
silently degrading into something else. Unknown operations and severities are
rejected outright.

`benign_recompression` is label 0 with `tamper_severity: none`. Without it the
model learns "JPEG artifacts imply forged" and accuses every legitimately
re-saved certificate.

### Lineage

A tampered sample is a **child** of a specific genuine page, not a standalone
image with a label:

```
genuine    parent_sample_id = None      manipulation = none                   label 0
tampered   parent_sample_id = <parent>  manipulation = <op>                   label 1
benign     parent_sample_id = <parent>  manipulation = benign_recompression   label 0
```

Children inherit `source_id`, `template_id`, `source_sha256` and `split`
unchanged; they receive their own `sample_id`, `sample_sha256`,
`manipulation_type`, `tamper_severity`, `generator_seed` and
`generator_params`. Splits are never assigned by hand — `split_for(template_id)`
is a pure function of the template, so a child necessarily lands in its
parent's split and leakage is prevented by construction.

### Dry-run results

```
24 samples · 6 templates · 12 genuine / 12 forged
splits          {'train': 8, 'val': 4, 'test': 12}
severities      {'none': 12, 'subtle': 4, 'moderate': 5, 'obvious': 3}
manifest validation : PASSED
leakage check       : PASSED
sha256 vs disk      : PASSED (24 files)
test_generator.py   : 163 passed, 0 failed
```

A run above 200 samples requires `--i-mean-it`. The full target stays
ungenerated until that is a deliberate decision.

---

## 15. Template library expansion (Phase 1F-B)

**6 template families → 50.** No dataset beyond a 200-sample pilot has been
generated, and no model has been trained.

### Why this had to happen before generation, not after

`template_id` is the split-grouping key, so the number of families *is* the
resolution of the split. At six, `split_for` produced **train 2 · val 1 ·
test 3** — a 33/17/50 split — and §11's requirement to hold out 8–12 whole
families as `unseen_template` was arithmetically impossible. Generating
thousands of samples first would have baked that split into every
`sample_id`, and because ids are deterministic over generation parameters,
re-splitting later means regenerating everything.

### Twelve archetypes, not fifty hand-placed layouts

The new families are built from twelve layout archetypes that compute field
positions from the page size: `centered_formal`, `left_ledger`, `two_column`,
`header_band`, `side_rail`, `footer_ledger`, `hero_name`, `minimal`,
`dense_form`, `right_aligned`, `corner_stamp`, `split_panel`. Two families
sharing an archetype differ in page geometry, palette, frame, seal,
signature and banner placement; two that do not differ in where the title
sits, how the text is aligned, what order the fields come in, and how dense
they are. **No two families share a whole style row**, and that is asserted.

Fifty hand-placed layouts would have been fifty chances to put two fields on
top of each other. Instead `_build` measures the **widest value each field can
ever hold** — not a sample one — and steps the type size down until it fits
its measure. A layout that merely happened to fit the first record generated
would collide later, on a sample nobody looked at.

### What the renderer gained, and what it kept

`border_style` (8), `seal_style` (4), `signature_style` (4) and
`banner_position` (2) are new, and **every one defaults to the behaviour the
renderer had at six templates**. The founding six render byte-for-byte as they
did at 1F-A — verified, not assumed — so their sample ids stay valid. Editing
one in place would make previously generated samples disagree with the layout
their `template_id` claims.

Typography is the axis the determinism rule constrains hardest: only Pillow's
bundled font exists here, so family and weight cannot vary. Size, case, colour,
alignment and **tracking** can, and tracking is rendered glyph by glyph so the
advance is explicit rather than a font feature that might differ between
builds.

### The warning is now structurally guaranteed

The banner was drawn on every page at 1F-A, but nothing stopped a manipulation
from covering it. Two changes close that:

- The banner is recorded in the renderer's box map under a **reserved** key and
  excluded from the tamper engine's targetable fields. `font_layout_inconsistency`
  re-renders whatever field it is handed using `record.get(field)`; pointed at
  the banner it would have found no such key and blanked the warning off the page.
- `tamper.apply` **re-asserts** the banner after every pixel-editing operation.
  This is byte-neutral on pages that never covered it — the band is filled
  before the text is drawn, so the glyph antialiasing composites onto flat fill
  both times. `benign_recompression` is excluded because it rescales the whole
  page and the banner scales with it.

### Three label-correctness defects the expansion surfaced

Sweeping 50 families × 11 operations × 3 severities found three ways to produce
a **label-1 sample byte-identical to its label-0 parent** — a pair that teaches
the model one image belongs to both classes, and that nothing downstream would
attribute to the tamper engine:

| Defect | Cause | Fix |
|---|---|---|
| `name_alteration` / `subtle` | The replacement surname was drawn from the full pool, which contains the one already on the page | Exclude the current value, as the other branches already did |
| `id_alteration` / all tiers | Each altered character was drawn from the full 32-character alphabet, reproducing itself 1 time in 32 | Exclude the character being replaced |
| `copy_paste_region`, `partial_replacement` | A paste can land back on its source, or composite a block onto background it matches | Draw offsets one at a time, take the first that changes the page |

`apply()` now also refuses, rather than returns, if a manipulation left the
page unchanged: a silently corrupt dataset is worse than a loud abort. Only
`id_alteration` changed output for inputs that already worked — the rest fire
only in cases that were previously wrong.

A fourth, in the generator rather than the engine: two children of one parent
could land on identical bytes, because some operations have a small parameter
space (`font_layout_inconsistency` is determined entirely by field and
severity). `generate` now re-derives a colliding child's seed deterministically.
Scope is the lineage, not the run, so regenerating one lineage still reproduces
it exactly whether or not the rest of the run happens.

### Splits and the unseen-template holdout

| | families | % of seen |
|---|---:|---:|
| train | 25 | 62.5% |
| val | 8 | 20.0% |
| test | 7 | 17.5% |
| `unseen_template` | 10 | — |

The holdout holds out **two whole archetypes** — every `right_aligned` and
every `minimal` family — plus one family each from four others. That
distinction matters: holding out one `right_aligned` family while three others
stayed in train would mean the model had already learned right-aligned pages
and the holdout measured only an unseen palette. For those two archetypes the
structure itself is genuinely unseen; for the other four it is a weaker
holdout, and should be reported that way.

Choosing *which* families to hold out is also the only free lever over split
balance, and it was used: `split_for` hashes the 50 families to 56/28/16, and
drawing the four singles from the over-full val bucket returns the seen
families to roughly 60/20/20. Stated plainly because it **is** a choice — the
ratio is not something the hash produced on its own. It biases nothing: which
bucket a template hashes into is arbitrary and uncorrelated with any property
of the layout. The salt and ratios were not touched, because changing them
would silently re-split the SIDTD manifest as well.

### Pilot results

```
200 samples · 50 templates · 100 genuine / 100 forged
sample splits   {'train': 100, 'val': 32, 'test': 28, 'unseen_template': 40}
template splits train 25 · val 8 · test 7 · unseen 10
severities      {'none': 100, 'subtle': 38, 'moderate': 42, 'obvious': 20}
all 10 manipulations + benign_recompression represented
manifest validation : PASSED
leakage check       : PASSED
sha256 vs disk      : PASSED (200 files)
duplicate content   : 0 of 200
test_generator.py   : 196 passed, 0 failed
```

This is the 200-sample pilot only. The full 6,000-sample corpus generated
from these same 50 families is recorded in §17.

---
## 16. Open decisions

Three things are unresolved and are decisions, not tasks:

1. **Where genuine documents come from.** Six distinct files is not a corpus,
   and real student certificates are personal data — using them for training
   needs consent and a retention position, not just a directory.
2. **Synthetic ≠ real.** The classifier has been validated only against
   manipulations this project's own generator produced (§17). Report it that
   way — the Phase 2B numbers are an upper bound on real-forgery performance,
   not a measurement of it.
3. **A high score on a genuine certificate is the failure that matters.** Rare
   courses, old templates and poor scans all look anomalous. This is why the
   output stays advisory, why every indicator names its driving feature, and
   why FPR is the headline metric.

---

## 17. What was actually trained and evaluated (Phase 2A–2H)

Everything below ran against the 6,000-sample corpus described in §14/§15 and
extracted in full (`corpus6000.report.json`: 6,000/6,000 extracted, 0 errors).
`ml/data/results/*.json` are the primary source; `ml/securecertify_ml/inference.py`
records which of these actually run in production. Full detail on the two
negative dataset findings (2E, 2F) stays in §2.5 and §2.6 — this section does
not repeat them, only places them in sequence.

**2A — corpus + Isolation Forest.** The 6,000-sample corpus: 3,000 genuine
(1,500 untouched renders + 1,500 `benign_recompression`) and 3,000 forged
across the ten manipulation classes (273–332 samples each). An Isolation
Forest was fit on genuine training rows over `ANOMALY_FEATURES`. **Served**,
as a second, unfused number in every response — `roc_auc` 0.53–0.57 across
splits, weak as expected of an unsupervised model on synthetic tampering, kept
because it never sees a synthetic forgery and so carries no synthesis bias.

**2B — XGBoost, the production classifier.** Trained over the 45-feature
fusion view (six-candidate grid, selected on validation PR-AUC:
`max_depth=2, learning_rate=0.1, n_estimators=300`). **Served, and frozen** —
this is the model behind every `HIGH`/`MEDIUM`/`LOW` band the application
returns:

| split | roc_auc | pr_auc | recall @ 1% FPR target | recall @ 5% FPR target |
|---|---|---|---|---|
| test | 0.683 | 0.715 | 0.186 (realized FPR 2.4%) | 0.312 (realized FPR 8.3%) |
| unseen_template | 0.650 | 0.690 | 0.178 (realized FPR 2.0%) | 0.268 (realized FPR 7.2%) |

The realized false-positive rate runs **1.4×–2.4× above its calibration
target** on both held-out splits — the thresholds were chosen on `val` and
transfer imperfectly, which is disclosed at runtime via
`RISK_BAND_PROVENANCE` in `inference.py` rather than presented as calibrated.
Every later phase (2D, 2E, 2G, 2H) measures itself against this exact frozen
artifact; none has replaced it.

**2C — EfficientNet-B0, trained but not served.** Fine-tuned from a locally
supplied, SHA-256-verified ImageNet checkpoint (network downloads disabled
during training). Train ROC-AUC 0.70, but `test`/`unseen_template` ROC-AUC
only 0.578/0.565 — a large train/generalisation gap on a corpus whose visual
signal is largely absent (§2.5/§2.6) — and its validation-calibrated
thresholds land at **3.6× their target false-positive rate on test**. Not
served for two independent reasons: Stage 1 preprocessing (the code path that
would turn an upload into a decoded page inside the request) is not
implemented, and even if it were, this generalisation gap would need
addressing first.

**2D — equal-weight fusion, rejected.** XGBoost + EfficientNet-B0 + Isolation
Forest scores, each passed through a validation-fitted Platt calibration and
averaged with equal weight. Measured against frozen Phase 2B XGBoost on
`unseen_template` and **did not beat it** — blending diluted the strongest
model rather than adding signal to it. Not served; `fusion.analyze()` raises
`NotImplementedError` (the same Stage-1 blocker as 2C, since fusion needs the
CNN score as an input).

**2G — XGBoost v2 (`classifier_v2`), rejected.** After Phase 2E populated the
18 image-forensic features, the frozen Phase 2B artifact was refit unchanged
on the same 45-feature configuration to isolate the effect of the new
features. Result: `test` PR-AUC **+0.012**, but `unseen_template` PR-AUC
**−0.026** — below the 0.02 material-gain bar — with recall dropping at every
fixed-FPR operating point on both splits. Verdict recorded in
`classifier_v2_comparison.json`: *"keep the Phase 2B artifact; the
image-forensic features did not materially improve generalisation."* The
Phase 2B artifact was verified byte-identical (`artifact_sha256` unchanged)
after the comparison run.

**2H — weighted evidence fusion (`fusion_v2`), rejected.** Ablated the 2D
equal-weight scheme with per-model weights over the three frozen base models.
Best-performing arm on `unseen_template` (`xgb_cnn`, PR-AUC 0.694) still fell
short of frozen Phase 2B XGBoost's 0.690 by less than the 0.02 material-gain
bar, and the selected equal-weight arm scored **−0.004** against it. No
fusion model ships from either attempt.

### Summary: what's actually live

| Stage | Trained? | Served? | Status |
|---|---|---|---|
| XGBoost (Phase 2B) | yes | **yes** | production classifier, frozen |
| Isolation Forest (Phase 2A) | yes | **yes** | secondary, unfused score |
| EfficientNet-B0 (Phase 2C) | yes | no | generalisation gap + Stage 1 not implemented |
| XGBoost v2 (Phase 2G) | yes | no | rejected — no material gain on `unseen_template` |
| Fusion, equal-weight (Phase 2D) | yes | no | rejected — didn't beat frozen XGBoost |
| Fusion, weighted (Phase 2H) | yes | no | rejected — didn't beat frozen XGBoost |

Every number above describes performance against **synthetic manipulations
this project generated itself** (§4, §16 item 2) — not real-world fraud.
