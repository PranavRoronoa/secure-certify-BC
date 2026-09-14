# `ml/data/` — dataset workspace

**SIDTD (CC-BY-4.0) acquired and verified — 2,222 samples, manifest validation
PASSED. Three corpora PENDING on access conditions that were not worked around.
No synthetic sample has been generated.**

Current state and the exact blocker for each pending corpus:
[`../DATASET.md`](../DATASET.md) §13, and each `raw/<name>/SOURCE.md`.

Only this file, `manifests/README.md`, `raw/*/SOURCE.md`, and the `.gitkeep`
markers are tracked.
Everything else here is gitignored — no certificate image, extracted feature,
manifest row, or split file is ever committed. The *layout* is in the
repository so the design is reviewable; the *data* never is.

Strategy and dataset candidates: [`../DATASET.md`](../DATASET.md).
Manifest schema: [`manifests/README.md`](manifests/README.md).

## Layout

```
ml/data/
  raw/           as-downloaded, byte-for-byte unmodified. NEVER written to.
    sidtd/       templates.zip (1.19 GB) + LICENSE + SOURCE.md   ACQUIRED
    finditagain/ SOURCE.md only                                  PENDING
    sroie/       SOURCE.md only                                  PENDING
    doctamper/   SOURCE.md only                                  PENDING
  processed/     decoded, deskewed, resized derivatives + extracted features
  synthetic/     self-authored certificates + their manipulated children
    dryrun/      output of `generate_certificates.py --dry-run`
  manifests/     one row per sample: lineage, label, licence, split
                 + quality_report.json / .md
  splits/        materialised split assignments (derived, reproducible)
```

Inspect acquired corpora:

```bash
ml/.venv/Scripts/python.exe ml/inspect_datasets.py          # all corpora
ml/.venv/Scripts/python.exe ml/inspect_datasets.py sidtd    # one
```

Generate synthetic certificates from the **50 template families** (dry-run is
the default posture — 200 samples, one per family per class; a full run needs
`--i-mean-it`):

```bash
ml/.venv/Scripts/python.exe ml/generate_certificates.py --dry-run --keep-preview
ml/.venv/Scripts/python.exe ml/tests/test_generator.py      # 196 assertions
```

Ten whole families are held out of training as `unseen_template` by default
(`--no-unseen-holdout` disables it), so the test set can answer "does this work
on a layout never trained on?" — see [`../DATASET.md`](../DATASET.md) §15.

**Every generated page carries a permanent `SYNTHETIC RESEARCH SAMPLE - NOT A
REAL CREDENTIAL` banner**, on genuine and tampered samples alike — so it can
never act as a discriminative feature, and a leaked file cannot be mistaken
for a credential. Institutions, names and identifiers are all invented.

### `raw/` is immutable

Downloaded corpora land here and are never modified in place. **Archives are not
even extracted** — inspection reads entries in place with `zipfile`, so each
recorded SHA-256 stays meaningful and disk usage is not doubled. Verified: an
archive hashes identically before and after a full scan. Every
transformation writes to `processed/` or `synthetic/`. This is the same rule
the application follows with `uploads/`: the stored SHA-256 describes the bytes
on disk, and a pipeline that rewrites its own inputs cannot be audited.

One subdirectory per corpus, matching `dataset_name` in the manifest:

```
raw/doctamper/  raw/finditagain/  raw/sidtd/  raw/securecertify_templates/
```

Each must carry a `LICENSE` or `SOURCE.md` recording where it came from and
under what terms. **A corpus with no recorded licence may not be used** — the
manifest's `license` field is required, and validation rejects rows without it.

### `synthetic/` mirrors `raw/` lineage

Generated manipulations. Every file corresponds to exactly one manifest row
whose `parent_sample_id` points at the sample it was derived from, and whose
`source_id`, `template_id` and `source_sha256` are inherited unchanged from
that lineage. Its own `sample_id` is new and deterministic.

### `splits/` is derived, not authoritative

Split assignment is a pure function of `template_id`
(`dataset.split_for`), so `splits/` can be regenerated at any time and is a
convenience, not a source of truth. The manifest's `split` column is what
training reads, and `dataset.assert_valid` checks the two agree.

## Rules

1. **Nothing in here is committed.** Verify with `git status` before any
   commit; the ignore rules are in `../../.gitignore`.
2. **The application's `uploads/` directory is not a data source.** Production
   certificates stay out of the research set entirely — see the privacy rules
   in `../DATASET.md`.
3. **No personally identifying data.** Names, student IDs and institutions on
   any real document must be synthetic or removed before a file enters this
   tree.
4. **Every corpus records its licence** in its `raw/<name>/` directory, before
   any sample from it is added to a manifest.
5. **Validate before training.** `assert_valid()` on the manifest, every run —
   not as a checklist somebody reads.
