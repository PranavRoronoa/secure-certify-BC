#!/usr/bin/env python
"""Phase 2F tamper-capture realism mode tests.

    ml/.venv/Scripts/python.exe ml/tests/test_realism.py

Exit 0 only when every assertion passes. Same convention as the other suites.

WHAT THESE TESTS ARE FOR
------------------------
The realism mode is an experiment bolted onto a generator that four trained
artifacts already depend on, so the tests are mostly about what it must NOT
disturb.

  1. THE BASELINE IS BYTE-IDENTICAL. With `realism=False` every sample_id and
     every sha256 must match what the 6,000-sample corpus recorded. If this
     fails, every model on disk was fitted on a corpus that no longer exists.
  2. LABELS DO NOT MOVE. The mode changes pixels, never a label, a
     manipulation type, a severity, a split or a lineage edge.
  3. BENIGN STAYS BENIGN. `benign_recompression` and untouched parents are
     label 0. A local splice artifact on a label-0 sample would make the corpus
     actively wrong, so it is checked at the generator AND refused inside
     `tamper.apply`.
  4. GENERATION IS DETERMINISTIC. Two runs from one seed produce identical
     bytes, in both modes.
  5. NO FORBIDDEN INPUT REACHES EXTRACTION. Same guarantee as Phase 2E, re-checked
     on the new corpus.

Deliberately NOT asserted: that the realism arm produces a bigger effect size.
That is the experiment's result, it lives in the comparison report, and pinning
it here would make the test suite assert a finding rather than a contract.
"""

from __future__ import annotations

import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import smoke_test as SM                                        # noqa: E402
from securecertify_ml import features as F                     # noqa: E402
from securecertify_ml.dataset import generate as G             # noqa: E402
from securecertify_ml.dataset import render as R               # noqa: E402
from securecertify_ml.dataset import tamper as TA              # noqa: E402
from securecertify_ml.dataset import templates as T            # noqa: E402
from securecertify_ml.features import imaging as I             # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402

ML_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MANIFESTS = os.path.join(ML_DIR, "data", "manifests")
BASELINE = os.path.join(MANIFESTS, "synthetic.manifest.json")
CONTROL = os.path.join(MANIFESTS, "synthetic_control_pilot.manifest.json")
REALISM = os.path.join(MANIFESTS, "synthetic_realism_pilot.manifest.json")
REALISM_IMAGES = os.path.join(ML_DIR, "data", "synthetic", "realism1000")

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


# --- the mode is opt-in -----------------------------------------------------

section("the realism mode is explicit and off by default")

import inspect                                                 # noqa: E402

signature = inspect.signature(G.generate)
check("generate() takes a realism flag", "realism" in signature.parameters)
check("it defaults to off",
      signature.parameters["realism"].default is False)
check("tamper.apply takes a local_capture and defaults to None",
      inspect.signature(TA.apply).parameters["local_capture"].default is None)
check("render exposes the local capture family",
      len(R.LOCAL_CAPTURES) >= 3
      and all(c.jpeg_quality is not None for c in R.LOCAL_CAPTURES))
check("local qualities overlap the page-profile range, so quality alone is "
      "not a giveaway",
      min(c.jpeg_quality for c in R.LOCAL_CAPTURES)
      >= min(p.jpeg_quality for p in R.LOSSY_PROFILES)
      and max(c.jpeg_quality for c in R.LOCAL_CAPTURES)
      <= max(p.jpeg_quality for p in R.LOSSY_PROFILES))
check("choosing a local capture is deterministic",
      R.choose_local_capture(random.Random(7)).name
      == R.choose_local_capture(random.Random(7)).name)


# --- the baseline corpus is byte-identical ----------------------------------

section("the existing baseline generator output is unchanged")

if not os.path.exists(BASELINE):
    check("the baseline manifest is present", False)
else:
    baseline = SM.load_manifest(BASELINE)
    by_id = {r["sample_id"]: r for r in baseline}
    unseen = sorted({r["template_id"] for r in baseline
                     if r["split"] == "unseen_template"})

    # All 50 templates, indexes 0..1. The full template list matters:
    # partial_replacement draws its donor from the list it is given, so a
    # subset would legitimately produce different bytes and the check would
    # fail for a reason that is not a regression.
    rows, _files = G.generate(
        "", templates=T.TEMPLATES, per_template=2, tampered_per_genuine=2,
        include_benign=True, master_seed=20260906,
        unseen_templates=unseen, write=False)

    unknown = [r["sample_id"] for r in rows if r["sample_id"] not in by_id]
    changed = [r["sample_id"] for r in rows
               if r["sample_id"] in by_id
               and by_id[r["sample_id"]]["sample_sha256"] != r["sample_sha256"]]
    check("every regenerated sample_id exists in the baseline manifest",
          not unknown, str(unknown[:3]))
    check("every regenerated sha256 matches the baseline byte for byte",
          not changed, str(changed[:3]))
    check("regeneration covered a meaningful slice", len(rows) == 400)

    # And the same call twice must agree with itself.
    again, _f2 = G.generate(
        "", templates=T.TEMPLATES[:6], per_template=1, tampered_per_genuine=2,
        include_benign=True, master_seed=20260906,
        unseen_templates=unseen, write=False)
    third, _f3 = G.generate(
        "", templates=T.TEMPLATES[:6], per_template=1, tampered_per_genuine=2,
        include_benign=True, master_seed=20260906,
        unseen_templates=unseen, write=False)
    check("baseline generation is deterministic across two runs",
          [r["sample_sha256"] for r in again]
          == [r["sample_sha256"] for r in third])


# --- realism generation is deterministic ------------------------------------

section("realism generation is deterministic")

kwargs = dict(templates=T.TEMPLATES[:6], per_template=1, tampered_per_genuine=2,
              include_benign=True, master_seed=20260906, write=False)
run_a, _a = G.generate("", realism=True, **kwargs)
run_b, _b = G.generate("", realism=True, **kwargs)
check("two realism runs produce identical sample ids",
      [r["sample_id"] for r in run_a] == [r["sample_id"] for r in run_b])
check("two realism runs produce identical bytes",
      [r["sample_sha256"] for r in run_a] == [r["sample_sha256"] for r in run_b])
check("two realism runs record identical parameters",
      [r["generator_params"] for r in run_a] == [r["generator_params"] for r in run_b])


# --- the mode changes tampered pages only -----------------------------------

section("only tampered pages change; labels and lineage do not")

control_run, _c = G.generate("", realism=False, **kwargs)
control_by = {r["sample_id"]: r for r in control_run}
realism_by = {r["sample_id"]: r for r in run_a}
shared = sorted(set(control_by) & set(realism_by))

check("the two modes produce the same sample set",
      len(shared) == len(control_run) == len(run_a))

genuine = [s for s in shared if control_by[s]["label"] == 0]
forged = [s for s in shared if control_by[s]["label"] == 1]

check("every genuine sample is byte-identical between modes",
      all(control_by[s]["sample_sha256"] == realism_by[s]["sample_sha256"]
          for s in genuine),
      "%d differ" % sum(1 for s in genuine
                        if control_by[s]["sample_sha256"]
                        != realism_by[s]["sample_sha256"]))
check("every tampered sample differs between modes",
      all(control_by[s]["sample_sha256"] != realism_by[s]["sample_sha256"]
          for s in forged),
      "%d identical" % sum(1 for s in forged
                           if control_by[s]["sample_sha256"]
                           == realism_by[s]["sample_sha256"]))

for field in ("label", "manipulation_type", "tamper_severity", "split",
              "template_id", "parent_sample_id", "source_id"):
    check("%s is unchanged by the mode" % field,
          all(control_by[s][field] == realism_by[s][field] for s in shared))

check("genuine samples record no local capture",
      all("local_capture" not in json.loads(realism_by[s]["generator_params"] or "{}")
          for s in genuine))
check("tampered samples record which local capture they were given",
      all(json.loads(realism_by[s]["generator_params"] or "{}").get("local_capture")
          in R.LOCAL_CAPTURES_BY_NAME for s in forged))
check("benign_recompression is never given one",
      all("local_capture" not in json.loads(realism_by[s]["generator_params"] or "{}")
          for s in shared
          if realism_by[s]["manipulation_type"] == "benign_recompression"))

# The refusal is in tamper.apply itself, not only in the caller.
template = T.TEMPLATES[0]
seed = G.genuine_seed(T.template_id(template), 0, 20260906)
record = T.synthetic_record(template, random.Random(seed))
page, boxes = R.render(template, record, seed)
benign_plain, _p1 = TA.apply(page, boxes, record, "benign_recompression",
                             "moderate", seed)
benign_local, _p2 = TA.apply(page, boxes, record, "benign_recompression",
                             "moderate", seed,
                             local_capture=R.LOCAL_CAPTURES[0])
check("tamper.apply refuses a local capture on benign_recompression",
      R.to_png_bytes(benign_plain) == R.to_png_bytes(benign_local))

tampered_plain, _p3 = TA.apply(page, boxes, record, "date_alteration",
                               "obvious", seed)
tampered_local, params_local = TA.apply(page, boxes, record, "date_alteration",
                                        "obvious", seed,
                                        local_capture=R.LOCAL_CAPTURES[0])
check("tamper.apply does apply one to a real manipulation",
      R.to_png_bytes(tampered_plain) != R.to_png_bytes(tampered_local))
check("and records the region it re-encoded",
      params_local.get("local_capture_applied") is True
      and len(params_local.get("local_region") or []) == 4)
check("the region is inside the page",
      0 <= params_local["local_region"][0] < params_local["local_region"][2]
      <= page.width
      and 0 <= params_local["local_region"][1] < params_local["local_region"][3]
      <= page.height)
check("applying it twice from one seed is deterministic",
      R.to_png_bytes(TA.apply(page, boxes, record, "date_alteration", "obvious",
                              seed, local_capture=R.LOCAL_CAPTURES[0])[0])
      == R.to_png_bytes(tampered_local))


# --- the generated pilots ---------------------------------------------------

section("the generated pilot corpora")

if not (os.path.exists(CONTROL) and os.path.exists(REALISM)):
    check("both pilot manifests exist", False, "(run generate_certificates.py)")
else:
    control_rows = SM.load_manifest(CONTROL)
    realism_rows = SM.load_manifest(REALISM)
    cby = {r["sample_id"]: r for r in control_rows}
    rby = {r["sample_id"]: r for r in realism_rows}

    check("the pilot is exactly 1,000 samples",
          len(realism_rows) == 1000 and len(control_rows) == 1000)
    check("it is balanced 500/500",
          sum(1 for r in realism_rows if r["label"] == 1) == 500
          and sum(1 for r in realism_rows if r["label"] == 0) == 500)
    check("all 50 template families are present",
          len({r["template_id"] for r in realism_rows}) == 50)
    check("the 10 unseen-template families are held out",
          len({r["template_id"] for r in realism_rows
               if r["split"] == "unseen_template"}) == 10)
    check("no unseen family appears in train, val or test",
          not ({r["template_id"] for r in realism_rows
                if r["split"] == "unseen_template"}
               & {r["template_id"] for r in realism_rows
                  if r["split"] != "unseen_template"}))
    check("every manipulation class is present",
          len({r["manipulation_type"] for r in realism_rows}) == 12)
    check("the two arms share every sample id", set(cby) == set(rby))
    check("no duplicate content hash inside an arm",
          len({r["sample_sha256"] for r in realism_rows}) == len(realism_rows))

    lineage = [r for r in realism_rows if r.get("parent_sample_id")]
    check("every child names a parent that exists",
          all(r["parent_sample_id"] in rby for r in lineage))
    check("every child shares its parent's split",
          all(rby[r["parent_sample_id"]]["split"] == r["split"] for r in lineage))
    check("every child shares its parent's template family",
          all(rby[r["parent_sample_id"]]["template_id"] == r["template_id"]
              for r in lineage))
    check("every child's source_sha256 is its parent's content hash",
          all(rby[r["parent_sample_id"]]["sample_sha256"] == r["source_sha256"]
              for r in lineage))
    check("labels match between arms on every shared id",
          all(cby[s]["label"] == rby[s]["label"] for s in cby))
    check("the baseline manifest was not overwritten",
          os.path.exists(BASELINE)
          and len(SM.load_manifest(BASELINE)) == 6000)


# --- extraction on the new corpus -------------------------------------------

section("feature extraction over the realism corpus")

if not os.path.isdir(REALISM_IMAGES):
    check("realism images are on disk", False)
else:
    rows = SM.load_manifest(REALISM)
    records = SM.ground_truth(rows)
    sample = rows[:12]
    extracted = []
    for row in sample:
        request = SM.build_request(row, records[row["sample_id"]], None,
                                   REALISM_IMAGES)
        sparse, provenance = F.extract_detailed(request)
        extracted.append((row, sparse, provenance))

    check("extraction succeeds on the new corpus",
          len(extracted) == len(sample))
    check("the image-forensic features are computed",
          all(p["image_forensic_computed_count"] >= 14 for _r, _s, p in extracted))
    check("nothing landed outside the schema",
          all(set(s) <= set(S.FEATURE_NAMES) for _r, s, _p in extracted))
    check("no value was rejected as out-of-domain",
          all(p["invalid"] == [] for _r, _s, p in extracted))
    check("extraction is deterministic on the new corpus",
          all(F.extract(SM.build_request(r, records[r["sample_id"]], None,
                                         REALISM_IMAGES)) == s
              for r, s, _p in extracted))

    check("no excluded input became a feature",
          not S.EXCLUDED_INPUTS.intersection(
              set().union(*[set(s) for _r, s, _p in extracted])))
    check("certificate.id is passed but never reaches the vector",
          all("id" not in s for _r, s, _p in extracted))
    check("the image-forensics module still sees only a path and a size",
          I.image_forensics.__code__.co_varnames[
              :I.image_forensics.__code__.co_argcount] == ("path", "file_size"))
    check("the schema fingerprint is unchanged",
          S.schema_fingerprint()
          == "f05735f4fe195441ae029a6d5478638bea9afaabd2068d4fc95caa9f89b4d4f0")


print("\n" + "-" * 58)
print("  %d passed, %d failed" % (PASSED, FAILED))
print("-" * 58)
sys.exit(1 if FAILED else 0)
