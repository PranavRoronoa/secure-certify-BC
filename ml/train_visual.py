#!/usr/bin/env python
"""Fine-tune EfficientNet-B0 as the visual forgery detector.

    ml/.venv/Scripts/python.exe ml/train_visual.py

Fits on the TRAIN split only. The VALIDATION split chooses one thing - which
epoch to keep - and is never fitted on. Test and unseen_template are not read
by this file at all; `EVAL_SPLITS` does not exist here on purpose.

INITIALISATION IS VERIFIED, NEVER DOWNLOADED
--------------------------------------------
The ImageNet checkpoint is checked by SHA-256 before the model is built, and
torchvision's download path is replaced with a function that raises. If the
weights are absent this script stops; it does not fall back to random
initialisation, because a randomly-initialised B0 on 3,000 CPU images would
produce a number that looks like a result and means nothing.

WHY THERE IS NO HYPERPARAMETER GRID
-----------------------------------
train_classifier.py searches six candidates because each XGBoost fit costs two
seconds. One fit here costs about fifty minutes of CPU, so a six-candidate grid
is five hours to select among configurations that a small corpus cannot
distinguish anyway. Stated rather than quietly skipped: the only thing
validation selects is the epoch, through early stopping, and the configuration
below was fixed in advance from standard fine-tuning practice.

WHAT THE MODEL IS ALLOWED TO SEE
--------------------------------
Pixels. The training loop indexes a uint8 array and a label list. It never
touches sample ids, template ids, hashes, filenames, OCR or the feature vector,
and `visual_corpus` keeps those in a separate structure so that reaching for
them would have to be deliberate.
"""

from __future__ import annotations

import argparse
import copy
import datetime
import json
import os
import platform
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import smoke_test as SM                                        # noqa: E402
import visual_corpus as VC                                     # noqa: E402
from securecertify_ml import artifacts as A                    # noqa: E402
from securecertify_ml import visual as VIS                     # noqa: E402
from securecertify_ml.features import schema as S              # noqa: E402
from securecertify_ml.features import views as V               # noqa: E402

ML_DIR = os.path.dirname(os.path.abspath(__file__))
ARTIFACT_NAME = "visual"
MODEL_VIEW = "visual"

SEED = 20260906

# Fixed in advance. Modest by design: a low uniform learning rate is the
# standard way to fine-tune a pretrained backbone without destroying the
# features that make the initialisation worth having.
CONFIG = {
    "optimizer": "AdamW",
    "learning_rate": 1e-4,
    "weight_decay": 1e-4,
    "batch_size": 16,
    "max_epochs": 12,
    "loss": "BCEWithLogitsLoss",
    "trainable": "all layers",
    "lr_schedule": "constant",
    "early_stopping_metric": "val_pr_auc",
    "early_stopping_patience": 3,
    "gradient_clip_norm": 1.0,
}

# Fixed thread count. CPU reduction order depends on how many threads split the
# work, so a run with a different count is not bitwise comparable to this one.
NUM_THREADS = 8

# Steps used by the determinism probe. Long enough that the optimiser state has
# moved, short enough to cost a minute.
PROBE_STEPS = 20


def _now():
    return datetime.datetime.now(datetime.timezone.utc).replace(
        microsecond=0).isoformat()


def _version(module):
    try:
        return __import__(module).__version__
    except Exception:                                 # pragma: no cover
        return None


def block_downloads():
    """Make any attempt to fetch weights a loud failure.

    Belt and braces: the checkpoint has already been verified on disk, so
    nothing should reach for the network. If something does, it must crash
    rather than quietly pull a file the user did not authorise.
    """
    import torch.hub

    def deny(*_a, **_k):
        raise RuntimeError(
            "a download was attempted during training; Phase 2C forbids it")

    torch.hub.download_url_to_file = deny
    return deny


def verify_checkpoint():
    """SHA-256 the local ImageNet weights. Returns the report, or raises."""
    path = VIS.imagenet_checkpoint_path()
    if not path or not os.path.isfile(path):
        raise SystemExit(
            "ImageNet checkpoint %s is not present at %s. Phase 2C requires "
            "locally-available weights; nothing will be downloaded."
            % (VIS.IMAGENET_CHECKPOINT, path))
    digest = VC.file_sha256(path)
    if digest != VIS.IMAGENET_CHECKPOINT_SHA256:
        raise SystemExit(
            "ImageNet checkpoint SHA-256 mismatch.\n  found    %s\n  expected %s"
            % (digest, VIS.IMAGENET_CHECKPOINT_SHA256))
    return {
        "file": VIS.IMAGENET_CHECKPOINT,
        "path": path,
        "sha256": digest,
        "sha256_verified": True,
        "bytes": os.path.getsize(path),
        "downloaded_by_this_run": False,
    }


def seed_everything(seed):
    import numpy as np
    import torch

    random.seed(seed)
    np.random.seed(seed % (2 ** 32))
    torch.manual_seed(seed)
    torch.set_num_threads(NUM_THREADS)
    mode = "strict"
    try:
        torch.use_deterministic_algorithms(True)
    except Exception:
        torch.use_deterministic_algorithms(True, warn_only=True)
        mode = "warn_only"
    return mode


def epoch_order(indices, epoch, seed=SEED):
    """A shuffle that depends only on (seed, epoch), never on wall time."""
    import numpy as np

    rng = np.random.default_rng(seed + epoch)
    order = np.array(indices, dtype=np.int64)
    rng.shuffle(order)
    return order.tolist()


def train_one_epoch(model, optimizer, lossf, cache, order, labels_by_row,
                    batch_size, clip):
    import numpy as np
    import torch

    model.train()
    total, seen = 0.0, 0
    for start in range(0, len(order), batch_size):
        rows = order[start:start + batch_size]
        batch = np.asarray(cache["pixels"][rows])
        x = VIS.to_tensor(batch)
        y = torch.tensor([[float(labels_by_row[r])] for r in rows])
        optimizer.zero_grad(set_to_none=True)
        loss = lossf(model(x), y)
        loss.backward()
        if clip:
            torch.nn.utils.clip_grad_norm_(model.parameters(), clip)
        optimizer.step()
        total += float(loss.detach()) * len(rows)
        seen += len(rows)
    return total / max(seen, 1)


def score_rows(model, cache, rows, batch_size=32):
    import numpy as np
    import torch

    model.eval()
    out = []
    with torch.no_grad():
        for start in range(0, len(rows), batch_size):
            chunk = rows[start:start + batch_size]
            batch = np.asarray(cache["pixels"][chunk])
            logits = model(VIS.to_tensor(batch)).squeeze(-1)
            out.extend(float(p) for p in torch.sigmoid(logits))
    return out


def determinism_probe(cache, order, labels_by_row, batch_size, checkpoint):
    """Fit PROBE_STEPS twice from the same seed; compare weights bitwise.

    This is the cheap version of train_classifier.py's refit check. A full
    refit would double a fifty-minute run for the same information about
    whether the loop is reproducible.
    """
    import numpy as np
    import torch

    signatures = []
    for _ in range(2):
        seed_everything(SEED)
        model = VIS.build_model(pretrained=True)
        opt = torch.optim.AdamW(model.parameters(), lr=CONFIG["learning_rate"],
                                weight_decay=CONFIG["weight_decay"])
        lossf = torch.nn.BCEWithLogitsLoss()
        model.train()
        for step in range(PROBE_STEPS):
            rows = order[step * batch_size:(step + 1) * batch_size]
            if not rows:
                break
            x = VIS.to_tensor(np.asarray(cache["pixels"][rows]))
            y = torch.tensor([[float(labels_by_row[r])] for r in rows])
            opt.zero_grad(set_to_none=True)
            lossf(model(x), y).backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(),
                                           CONFIG["gradient_clip_norm"])
            opt.step()
        flat = torch.cat([p.detach().reshape(-1)
                          for p in model.parameters()])
        signatures.append(flat)
    identical = bool(torch.equal(signatures[0], signatures[1]))
    max_delta = float((signatures[0] - signatures[1]).abs().max())
    return {"steps": PROBE_STEPS, "bitwise_identical": identical,
            "max_parameter_delta": max_delta,
            "num_threads": NUM_THREADS,
            "note": ("two runs of %d steps from the same seed; compares every "
                     "parameter" % PROBE_STEPS),
            "checkpoint_sha256": checkpoint["sha256"]}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--manifest", default=VC.DEFAULT_MANIFEST)
    ap.add_argument("--images", default=VC.DEFAULT_IMAGES)
    ap.add_argument("--out", default=A.DATA_MODELS_DIR)
    ap.add_argument("--rebuild-cache", action="store_true")
    ap.add_argument("--skip-probe", action="store_true")
    args = ap.parse_args(argv)

    try:
        import numpy as np
        import torch
        import torchvision
        from sklearn.metrics import average_precision_score, roc_auc_score
    except ImportError as exc:
        print("torch / torchvision / numpy / scikit-learn are required: %s" % exc)
        return 2

    print("SecureCertify - EfficientNet-B0 visual forgery detector")
    print("  architecture   : %s" % VIS.ARCHITECTURE)
    print("  initialisation : %s" % VIS.INITIALIZATION)

    block_downloads()
    checkpoint = verify_checkpoint()
    print("  checkpoint     : %s" % checkpoint["file"])
    print("  sha256         : %s (verified)" % checkpoint["sha256"][:32])

    print("  torch          : %s / torchvision %s"
          % (torch.__version__, torchvision.__version__))
    print("  preprocessing  : %dpx %s, no crop, no augmentation (%s...)"
          % (VIS.INPUT_SIZE, VIS.RESAMPLE, VIS.preprocessing_fingerprint()[:12]))

    rows = SM.load_manifest(args.manifest)

    # --- leakage, before anything is fitted --------------------------------
    leakage = VC.leakage_report(rows, args.images)
    print("\n  image leakage checks:")
    for key in leakage["checks_run"]:
        found = leakage[key]
        print("    %-32s %s" % (key, "clean" if not found else "FOUND %d" % len(found)))
    if not leakage["clean"]:
        raise SystemExit("image leakage detected; refusing to train")

    cache = VC.ensure_cache(rows=rows, images_dir=args.images,
                            rebuild=args.rebuild_cache)
    print("  pixel cache    : %s" % cache["pixel_sha256"][:32])

    train = VC.split_view(cache, "train")
    val = VC.split_view(cache, "val")

    # Loud guards. Each one, if it fires, means every number downstream is
    # meaningless - and a crash here is far cheaper than a plausible result.
    if any(r["split"] != "train" for r in train["rows"]):
        raise SystemExit("fit set contaminated: rows outside train")
    if any(r["split"] != "val" for r in val["rows"]):
        raise SystemExit("selection set contaminated: rows outside val")
    shared = set(r["template_id"] for r in train["rows"]) & \
        set(r["template_id"] for r in val["rows"])
    if shared:
        raise SystemExit("template leakage between train and val: %s"
                         % sorted(shared)[:3])
    if set(train["indices"]) & set(val["indices"]):
        raise SystemExit("train and val share rows")

    labels_by_row = {i: int(r["label"]) for i, r in enumerate(cache["rows"])}
    n_pos = sum(train["y"])
    print("\n  train          : %d rows (%d genuine / %d forged), %d families"
          % (train["n"], train["n"] - n_pos, n_pos,
             len({r["template_id"] for r in train["rows"]})))
    print("  val            : %d rows (%d families, none shared with train)"
          % (val["n"], len({r["template_id"] for r in val["rows"]})))

    mode = seed_everything(SEED)
    print("  determinism    : seed %d, %d threads, %s algorithms"
          % (SEED, NUM_THREADS, mode))

    probe = None
    if not args.skip_probe:
        print("  probing determinism (%d steps x2)..." % PROBE_STEPS)
        started = time.time()
        probe = determinism_probe(cache, epoch_order(train["indices"], 0),
                                  labels_by_row, CONFIG["batch_size"], checkpoint)
        print("    bitwise identical: %s (max delta %.3e, %.0fs)"
              % (probe["bitwise_identical"], probe["max_parameter_delta"],
                 time.time() - started))

    # --- fit ---------------------------------------------------------------
    seed_everything(SEED)
    model = VIS.build_model(pretrained=True)
    optimizer = torch.optim.AdamW(model.parameters(),
                                  lr=CONFIG["learning_rate"],
                                  weight_decay=CONFIG["weight_decay"])
    lossf = torch.nn.BCEWithLogitsLoss()

    print("\n  %-6s %10s %10s %10s %8s" % ("epoch", "train loss", "val ROC",
                                           "val PR", "secs"))
    history, best = [], None
    patience = CONFIG["early_stopping_patience"]
    started_all = time.time()

    for epoch in range(1, CONFIG["max_epochs"] + 1):
        t0 = time.time()
        order = epoch_order(train["indices"], epoch)
        loss = train_one_epoch(model, optimizer, lossf, cache, order,
                               labels_by_row, CONFIG["batch_size"],
                               CONFIG["gradient_clip_norm"])
        proba = score_rows(model, cache, val["indices"])
        roc = float(roc_auc_score(val["y"], proba))
        prc = float(average_precision_score(val["y"], proba))
        seconds = time.time() - t0
        history.append({"epoch": epoch, "train_loss": loss, "val_roc_auc": roc,
                        "val_pr_auc": prc, "seconds": round(seconds, 1)})
        print("  %-6d %10.5f %10.4f %10.4f %8.0f" % (epoch, loss, roc, prc, seconds))

        if best is None or prc > best["val_pr_auc"]:
            best = {"epoch": epoch, "val_pr_auc": prc, "val_roc_auc": roc,
                    "state": copy.deepcopy(model.state_dict())}
        elif epoch - best["epoch"] >= patience:
            print("  early stop: no val PR-AUC improvement for %d epochs" % patience)
            break

    total_seconds = time.time() - started_all
    print("  best epoch     : %d (val PR-AUC %.4f)"
          % (best["epoch"], best["val_pr_auc"]))
    print("  total fit time : %.1f min" % (total_seconds / 60.0))

    # Restore the selected epoch. Early stopping that does not restore is just
    # a slower way of keeping the last epoch.
    model.load_state_dict(best["state"])
    model.eval()

    os.makedirs(args.out, exist_ok=True)
    model_path = os.path.join(args.out, "%s.pt" % ARTIFACT_NAME)
    torch.save(model.state_dict(), model_path)

    # Does the artifact on disk reproduce the in-memory model exactly? This is
    # the cheap end-to-end check that save/load did not change the answer.
    reloaded = VIS.build_model(pretrained=False)
    reloaded.load_state_dict(torch.load(model_path, map_location="cpu",
                                        weights_only=True))
    reloaded.eval()
    probe_rows = val["indices"][:64]
    same = score_rows(model, cache, probe_rows) == score_rows(reloaded, cache,
                                                              probe_rows)
    print("  reload matches : %s" % same)
    if not same:
        raise SystemExit("saved artifact does not reproduce in-memory scores")

    meta = V.view_compatibility(MODEL_VIEW)
    meta.update({
        "name": ARTIFACT_NAME,
        "model_type": VIS.ARCHITECTURE,
        "initialization": VIS.INITIALIZATION,
        "imagenet_checkpoint": checkpoint,
        "model_version": VIS.VISUAL_MODEL_VERSION,
        "version": VIS.VISUAL_MODEL_VERSION,
        "trained_at": _now(),
        "artifact_file": os.path.basename(model_path),
        "artifact_format": "torch state_dict (weights_only-loadable)",
        "score_direction": VIS.SCORE_DIRECTION,
        "labels": {"genuine": 0, "forged": 1},
        "hyperparameters": dict(CONFIG),
        "random_seed": SEED,
        "input_contract": VIS.INPUT_CONTRACT,
        "selection": {
            "method": "early stopping on validation PR-AUC",
            "selection_split": "val",
            "selection_metric": "average_precision (PR-AUC)",
            "patience": patience,
            "max_epochs": CONFIG["max_epochs"],
            "epochs_run": len(history),
            "chosen_epoch": best["epoch"],
            "best_val_pr_auc": best["val_pr_auc"],
            "best_val_roc_auc": best["val_roc_auc"],
            "history": history,
            "hyperparameter_search": None,
            "hyperparameter_search_note": (
                "No grid was run. One fit costs roughly 50 minutes of CPU here "
                "against 2 seconds for an XGBoost candidate, so a six-way grid "
                "would be five hours to choose between configurations this "
                "corpus cannot separate. The configuration was fixed in "
                "advance; validation selected only the epoch."),
            "note": "test and unseen_template were not read during training",
        },
        "training": {
            "fit_splits": ["train"],
            "fit_rule": "split == 'train' (both classes)",
            "n_samples": train["n"],
            "class_counts": {"genuine": train["n"] - n_pos, "forged": n_pos},
            "train_template_families": len({r["template_id"]
                                            for r in train["rows"]}),
            "val_template_families": len({r["template_id"] for r in val["rows"]}),
            "val_samples": val["n"],
            "manifest_fingerprint": _manifest_fingerprint(rows),
            "manifest_path": os.path.relpath(args.manifest, ML_DIR),
            "images_dir": os.path.relpath(args.images, ML_DIR),
            "pixel_cache_sha256": cache["pixel_sha256"],
            "fit_seconds": round(total_seconds, 1),
            "seconds_per_epoch": round(total_seconds / max(len(history), 1), 1),
            "reload_reproduces_scores": same,
        },
        "preprocessing": dict(
            VIS.PREPROCESSING,
            preprocessing_fingerprint=VIS.preprocessing_fingerprint()),
        "determinism": dict(probe or {}, algorithms=mode, seed=SEED,
                            num_threads=NUM_THREADS,
                            epoch_shuffle="numpy default_rng(seed + epoch)"),
        "leakage_checks": {k: leakage[k] for k in leakage["checks_run"]},
        "leakage_clean": leakage["clean"],
        "known_limitations": [
            "Input is %dpx. A certificate renders at 800-1500px, so the page is "
            "downsampled 4-7x before the network sees it. A changed digit or "
            "word does not survive that: this model can see the physical trace "
            "of an edit, never its meaning." % VIS.INPUT_SIZE,
            "Every forgery came from this project's own generator, so the "
            "traces learned are that generator's traces. Real forgery tooling "
            "leaves different ones, and these numbers are an upper bound.",
            "No augmentation, 3,000 training images, 5.3M parameters. Early "
            "stopping is the only thing standing between this and memorisation.",
            "No hyperparameter search was run; only the epoch was selected.",
            "No decision threshold has been chosen; outputs are uncalibrated "
            "sigmoid probabilities.",
            "Serving is not implemented: Stage 1 preprocessing does not exist, "
            "so inference.analyze() cannot reach this model.",
        ],
        "environment": {
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "platform": sys.platform,
            "numpy": _version("numpy"),
            "scikit_learn": _version("sklearn"),
            "torch": torch.__version__,
            "torchvision": torchvision.__version__,
            "device": "cpu",
            "num_threads": NUM_THREADS,
        },
    })

    sidecar_path = os.path.join(args.out, "%s.json" % ARTIFACT_NAME)
    for _ in range(2):
        with open(sidecar_path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(meta, fh, indent=1)
            fh.write("\n")
        meta["artifact_sha256"] = A.digest(ARTIFACT_NAME)

    print("  artifact       : %s" % model_path)
    print("  sha256         : %s" % meta["artifact_sha256"][:32])

    VIS.load(force=True)
    print("  loads back     : %s" % VIS.is_available())
    return 0


def _manifest_fingerprint(rows):
    """Same definition corpus_matrix uses, imported lazily to avoid the
    feature-extraction import chain in a file that consumes no features."""
    import corpus_matrix as CM

    return CM.manifest_fingerprint(rows)


if __name__ == "__main__":
    raise SystemExit(main())
