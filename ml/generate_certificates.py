#!/usr/bin/env python
"""Generate synthetic certificates and their manifest.

    python ml/generate_certificates.py --dry-run       # 24 samples, validated
    python ml/generate_certificates.py --dry-run --keep-preview
    python ml/generate_certificates.py --per-template 60 --tampered 3 --i-mean-it

Dry-run is the default posture. Producing the full 5,000-8,000 target needs
`--i-mean-it`, because a large run takes real time and disk and should be a
deliberate act, not something that happens because a flag was forgotten.

Everything written lands under ml/data/synthetic/ and ml/data/manifests/, both
gitignored. Nothing here trains a model, touches the application, or reads the
production uploads directory.

Every page carries a permanent "SYNTHETIC RESEARCH SAMPLE - NOT A REAL
CREDENTIAL" banner, and every institution, name and identifier is invented.
"""

from __future__ import annotations

import argparse
import collections
import io
import json
import os
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from securecertify_ml import dataset as D                    # noqa: E402
from securecertify_ml.dataset import generate as G           # noqa: E402
from securecertify_ml.dataset import templates as T          # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
SYNTH_DIR = os.path.join(ML_DIR, "data", "synthetic")
MANIFEST_DIR = os.path.join(ML_DIR, "data", "manifests")

# Above this, a run must be explicitly confirmed.
DRY_RUN_LIMIT = 200


def summarise(rows):
    out = io.StringIO()
    w = out.write
    labels = collections.Counter(r["label"] for r in rows)
    manip = collections.Counter(r["manipulation_type"] for r in rows)
    sev = collections.Counter(r["tamper_severity"] for r in rows)
    splits = collections.Counter(r["split"] for r in rows)
    templates = collections.Counter(r["template_id"] for r in rows)

    # Templates per split, not only samples per split. The split groups by
    # template, so the family counts are what the ratio actually describes -
    # sample counts merely echo them multiplied by the per-template setting.
    fam = collections.defaultdict(set)
    for r in rows:
        fam[r["split"]].add(r["template_id"])
    seen = sum(len(v) for k, v in fam.items() if k != "unseen_template")

    w("  samples        : %d\n" % len(rows))
    w("  genuine (0)    : %d\n" % labels.get(0, 0))
    w("  forged  (1)    : %d\n" % labels.get(1, 0))
    w("  templates      : %d\n" % len(templates))
    w("  splits         : %s\n" % dict(splits))
    w("  template split :\n")
    for name in ("train", "val", "test", "unseen_template"):
        if name not in fam:
            continue
        share = (" (%.1f%% of seen)" % (100.0 * len(fam[name]) / seen)
                 if name != "unseen_template" and seen else "")
        w("      %-16s %3d families%s\n" % (name, len(fam[name]), share))
    w("  severities     : %s\n" % dict(sev))
    w("  manipulations  :\n")
    for name, count in sorted(manip.items(), key=lambda kv: (-kv[1], kv[0])):
        tag = "  (genuine)" if name in ("none", "benign_recompression") else ""
        w("      %-32s %4d%s\n" % (name, count, tag))
    return out.getvalue()


def leakage_report(rows):
    by_id = {r["sample_id"]: r for r in rows}
    problems = []
    for key in ("template_id", "source_id", "source_sha256"):
        spanning = {}
        for r in rows:
            spanning.setdefault(r[key], set()).add(r["split"])
        for value, splits in spanning.items():
            if len(splits) > 1:
                problems.append("%s %r spans %s" % (key, value, sorted(splits)))
    for r in rows:
        parent_id = r.get("parent_sample_id")
        if parent_id and by_id.get(parent_id, {}).get("split") != r["split"]:
            problems.append("child %s split differs from parent" % r["sample_id"])
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--dry-run", action="store_true",
                    help="small validated run (default when no size is given)")
    ap.add_argument("--per-template", type=int, default=1)
    ap.add_argument("--tampered", type=int, default=2,
                    help="tampered children per genuine page")
    ap.add_argument("--no-benign", action="store_true",
                    help="skip benign recompression samples (not recommended)")
    ap.add_argument("--master-seed", type=int, default=20260906)
    ap.add_argument("--out", default=None)
    ap.add_argument("--keep-preview", action="store_true",
                    help="keep the generated PNGs instead of deleting them")
    ap.add_argument("--i-mean-it", action="store_true",
                    help="required for runs above the dry-run limit")
    ap.add_argument("--realism", action="store_true",
                    help="Phase 2F: give each tampered region its own "
                         "compression and noise history before delivery")
    ap.add_argument("--name", default=None,
                    help="manifest stem; defaults to synthetic / "
                         "synthetic_dryrun. Use a distinct name for an "
                         "experiment so the baseline manifest is not replaced")
    ap.add_argument("--no-unseen-holdout", action="store_true",
                    help="do not hold whole template families out of training "
                         "(not recommended: the unseen-template split is what "
                         "measures generalisation to a layout never trained on)")
    args = ap.parse_args(argv)

    unseen = () if args.no_unseen_holdout else T.UNSEEN_TEMPLATES
    templates = T.TEMPLATES
    per_genuine = 1 + args.tampered + (0 if args.no_benign else 1)
    projected = len(templates) * args.per_template * per_genuine

    if projected > DRY_RUN_LIMIT and not args.i_mean_it:
        print("Refusing to generate %d samples without --i-mean-it "
              "(dry-run limit is %d)." % (projected, DRY_RUN_LIMIT))
        print("A large run costs real time and disk; make it deliberate.")
        return 2

    out_dir = args.out or os.path.join(SYNTH_DIR, "dryrun" if args.dry_run else "run")
    if os.path.isdir(out_dir):
        shutil.rmtree(out_dir)

    print("SecureCertify synthetic certificate generator")
    print("  generator      : v%s" % G.GENERATOR_VERSION)
    print("  templates      : %d" % len(templates))
    print("  unseen holdout : %d families" % len(unseen))
    print("  master seed    : %d" % args.master_seed)
    print("  realism mode   : %s" % ("ON - tampered regions carry their own "
                                     "capture history" if args.realism
                                     else "off (baseline)"))
    print("  projected      : %d samples" % projected)
    print("  output         : %s" % out_dir)
    print("")

    rows, files = G.generate(
        out_dir, templates=templates, per_template=args.per_template,
        tampered_per_genuine=args.tampered, include_benign=not args.no_benign,
        master_seed=args.master_seed, unseen_templates=unseen, write=True,
        realism=args.realism,
    )

    print(summarise(rows))

    # --- validation -------------------------------------------------------
    problems = D.validate_manifest(rows)
    print("  manifest validation : %s" % ("PASSED" if not problems
                                          else "%d problem(s)" % len(problems)))
    for p in problems[:8]:
        print("      -", p)

    leaks = leakage_report(rows)
    print("  leakage check       : %s" % ("PASSED" if not leaks
                                          else "%d problem(s)" % len(leaks)))
    for p in leaks[:8]:
        print("      -", p)

    # Every recorded hash must match the bytes actually on disk.
    import hashlib
    mismatched = []
    for r in rows:
        path = files.get(r["sample_id"])
        if not path:
            continue
        with open(path, "rb") as fh:
            if hashlib.sha256(fh.read()).hexdigest() != r["sample_sha256"]:
                mismatched.append(r["sample_id"])
    print("  sha256 vs disk      : %s"
          % ("PASSED (%d files)" % len(files) if not mismatched
             else "%d mismatch(es)" % len(mismatched)))

    os.makedirs(MANIFEST_DIR, exist_ok=True)
    name = args.name or ("synthetic_dryrun" if args.dry_run else "synthetic")
    manifest_path = os.path.join(MANIFEST_DIR, "%s.manifest.json" % name)
    # An experiment must not overwrite the corpus every trained artifact was
    # fitted on. Replacing it is possible, but only by naming it explicitly.
    if os.path.exists(manifest_path) and args.name is None and not args.dry_run:
        print("\n  refusing to overwrite %s without an explicit --name"
              % os.path.basename(manifest_path))
        return 2
    with io.open(manifest_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(rows, fh, indent=1)
        fh.write("\n")
    print("\n  wrote %s" % manifest_path)

    if not args.keep_preview:
        shutil.rmtree(out_dir, ignore_errors=True)
        print("  images discarded (pass --keep-preview to keep them)")
    else:
        print("  images kept in %s" % out_dir)

    failed = bool(problems or leaks or mismatched)
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
