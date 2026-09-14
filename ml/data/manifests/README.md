# Manifest schema

Version **1.0.0** — defined in
[`securecertify_ml/dataset/manifest.py`](../../securecertify_ml/dataset/manifest.py),
which is the source of truth. This file explains it.

One row per sample. The manifest is the dataset's index *and* its audit trail:
where every file came from, what was done to it, what licence it arrived under,
and which split it belongs to. **No manifest file is committed** — only this
description.

```python
from securecertify_ml.dataset import assert_valid, sample_id_for, split_for
assert_valid(rows)            # raises ManifestError listing every problem
```

## Columns

| Field | Type | Req | Meaning |
|---|---|:--:|---|
| `sample_id` | str | ● | Unique, **deterministic**. From `sample_id_for()`; never random |
| `source_id` | str | ● | Genuine document this descends from. Shared by a whole lineage |
| `source_sha256` | 64 hex | ● | Hash of the genuine **source** file. Identical across a lineage |
| `sample_sha256` | 64 hex | | Hash of **this** sample's file. Differs for every derivative |
| `dataset_name` | str | ● | `doctamper`, `finditagain`, `sidtd`, `securecertify_synthetic`, … |
| `document_type` | enum | ● | certificate · transcript · identity_document · receipt · invoice · contract · form · other |
| `label` | 0/1 | ● | 0 genuine, 1 manipulated |
| `manipulation_type` | enum | ● | `none`, `benign_recompression`, + the ten manipulations |
| `tamper_severity` | enum | ● | none · subtle · moderate · obvious |
| `template_id` | str | ● | Layout family — **the split grouping key** |
| `parent_sample_id` | str/None | ● | Sample this was derived from; `None` for an original |
| `split` | enum | ● | train · val · test · unseen_template · unassigned |
| `license` | str | ● | Verbatim or SPDX-style. **A sample with no licence may not be used** |
| `provenance` | str | ● | URL, paper, or how it was generated |
| `generator_seed` | int/None | | RNG seed for a synthesised sample |
| `generator_params` | JSON str | | Transform parameters |
| `created_at` | str | | ISO-8601 |

## Deterministic identity

```python
sample_id_for(source_id, manipulation_type, variant_index=0, generator_seed=None)
# -> "s_8add5f17a825f5be204c"
```

Derived from lineage plus generation parameters, so **regenerating the dataset
reproduces the same ids**. Random ids would make a regenerated dataset
incomparable with results already reported from the previous one. Same inputs
give the same id; a different variant or manipulation gives a different one.

## Deterministic, grouped splits

```python
split_for(template_id, ratios=(0.6, 0.2, 0.2), unseen_templates=("tpl_007",))
```

A pure function of `template_id`. Two consequences that matter:

- A template always lands in the same split regardless of row order or when it
  was added.
- **Every derivative of a template lands with it, by construction.** Leakage is
  prevented by the assignment function itself, not by a check run afterwards.

Grouping at *template* level rather than *source* level is deliberate and
stricter: same-template documents share fonts, margins and geometry, so a model
can score well by memorising a layout while learning nothing about
manipulation.

Measured over 1,000 synthetic template ids: `train 601 · val 201 · test 198`.

## What validation catches

`validate_manifest()` returns every problem; `assert_valid()` raises. All twelve
are exercised and confirmed:

| Check | Example message |
|---|---|
| Child split ≠ parent split | `LEAKAGE: s2 is in split 'test' but its parent s1 is in 'train'` |
| Template spans splits | `LEAKAGE: template_id 'tpl_1' appears in splits test, train` |
| Same content hash in two splits | `LEAKAGE: source_sha256 'aaaa…' appears in splits test, train` |
| Duplicate id | `duplicate sample_id 's1'` |
| Orphan parent | `parent_sample_id 'nope' is not in this manifest` |
| Label ≠ manipulation | `manipulation_type='date_alteration' is a manipulation but label=0` |
| Genuine with a severity | `genuine sample must have tamper_severity 'none'` |
| Original with a manipulation | `an original (no parent) must have manipulation_type 'none'` |
| Missing licence | `missing required field 'license'` |
| Split left unassigned | `1 sample(s) still 'unassigned'` |
| Malformed hash | `source_sha256 must be 64 lowercase hex chars` |
| Unknown column | `unknown field(s) notes` |

The content-hash check is not theoretical. The application's `uploads/`
directory already holds **three byte-identical JPGs under different
filenames** — splitting on filename would put the same image in train and test.

Lineage consistency is enforced too: a child must inherit its parent's
`source_id`, `template_id` and `source_sha256` unchanged.
