"""Stage 3 - visual analysis.

An EfficientNet-B0 (torchvision, ImageNet-initialised) fine-tuned to score how
manipulated a certificate PAGE LOOKS, from pixels alone.

WHAT GOES IN, AND WHAT EMPHATICALLY DOES NOT
--------------------------------------------
The only input is the decoded image. No OCR text, no extracted feature vector,
no filename, no SHA-256, no certificate id, no template id, no split name, no
manipulation label, no file size, no path component. `INPUT_CONTRACT` states
this and `assert_image_only()` enforces it at the point of scoring, because
"the CNN only sees pixels" is the one claim that makes a visual score
independent evidence rather than a laundered copy of the tabular model.

That independence is the entire reason this stage is worth its cost. The
Phase 2B classifier reads OCR-derived consistency features, so it can only
detect a manipulation that disturbs something the platform separately knows -
a date, a name, an id. It is at or below chance on grade_alteration,
text_replacement and certificate_number_alteration, because nothing in the
48-feature schema witnesses them. Those edits do, however, leave marks on the
page: a resampled glyph, a splice boundary, a block at the wrong compression
level. Pixels are the only place that evidence exists.

THE RESOLUTION LIMIT, STATED UP FRONT
-------------------------------------
Input is 224x224 - what the ImageNet weights were trained at. A certificate
renders at roughly 800-1500px wide, so the whole page is downsampled by a
factor of four to seven before the network sees it. A digit changed from 1 to
2 does not survive that. This model therefore cannot read a document; it can
only see whether the page bears the physical traces of an edit. Any
manipulation whose only evidence is the semantic content of a glyph is below
this model's resolution by construction, and a low score is not evidence of
authenticity.

WHAT IT IS NOT
--------------
Not a verdict, not an integrity check, and not a substitute for the SHA-256
fingerprint, the ledger record, revocation state or access authorisation,
which remain the only authoritative checks. This produces one advisory number.

THE BIAS IT SHARES WITH THE CLASSIFIER
--------------------------------------
Every forgery it was fitted on came from this project's own generator, so the
traces it learns are that generator's traces. Real forgery tooling leaves
different ones. Numbers here are an upper bound.

SERVING IS NOT WIRED UP
-----------------------
`analyze()` is the production entry point and still raises. It needs Stage 1
preprocessing, which is not implemented - `preprocessing.prepare()` raises
MODEL_UNAVAILABLE - so `inference.analyze()` cannot reach this stage regardless
of what is on disk. Offline scoring goes through `score_paths()`, which does
its own deterministic decode. The blocker is Stage 1, not the model.
"""

from __future__ import annotations

import hashlib
import json
import os

from ..features import views as V
from ..features.schema import SchemaError

ARTIFACT_NAME = "visual"
MODEL_VIEW = "visual"
VISUAL_MODEL_VERSION = "1.0.0"

# Higher = the page looks more manipulated. Recorded so no consumer has to
# infer the direction, and so a change of convention would be visible.
SCORE_DIRECTION = "higher_is_more_likely_manipulated"

ARCHITECTURE = "torchvision.models.efficientnet_b0"
INITIALIZATION = "EfficientNet_B0_Weights.IMAGENET1K_V1"

# The checkpoint this stage requires, verified rather than downloaded. Recorded
# so the artifact names the exact bytes it was initialised from.
IMAGENET_CHECKPOINT = "efficientnet_b0_rwightman-7f5810bc.pth"
IMAGENET_CHECKPOINT_SHA256 = (
    "7f5810bc96def8f7552d5b7e68d53c4786f81167d28291b21c0d90e1fca14934"
)

# --- deterministic preprocessing -------------------------------------------
#
# Defined ONCE, here, and used by the trainer, the evaluator and the scorer.
# Preprocessing that differs by a resample filter between fitting and serving
# is train/serve skew of the kind no metric reveals, so there is exactly one
# definition of it and everything reads this one.

INPUT_SIZE = 224
RESAMPLE = "bicubic"

# ImageNet statistics. Not a free choice: the pretrained weights were fitted on
# inputs standardised this way, and feeding them anything else discards most of
# what the initialisation is worth.
NORM_MEAN = (0.485, 0.456, 0.406)
NORM_STD = (0.229, 0.224, 0.225)

PREPROCESSING = {
    "decode": "PIL.Image.open -> convert('RGB')",
    "geometry": "resize the WHOLE page to %dx%d" % (INPUT_SIZE, INPUT_SIZE),
    "resample": RESAMPLE,
    "input_size": INPUT_SIZE,
    "normalize_mean": list(NORM_MEAN),
    "normalize_std": list(NORM_STD),
    "augmentation": "none",
    "crop": "none",
    "geometry_rationale": (
        "torchvision's stock EfficientNet-B0 transform resizes the short side "
        "to 256 and centre-crops 224, which on a landscape certificate throws "
        "away roughly 40% of the page width. A manipulation near the left or "
        "right edge would be cropped out of the input entirely, so the whole "
        "page is resized instead. Aspect ratio is not preserved; every sample "
        "is distorted the same way, and the distortion carries no label "
        "information."
    ),
    "augmentation_rationale": (
        "No augmentation at all. Flips and rotations are wrong for a document "
        "that is never seen mirrored, and random crops would make the input a "
        "sample rather than a function of the file. The corpus already varies "
        "capture quality through capture profiles drawn independently of the "
        "label, which is augmentation applied where it belongs - at generation, "
        "recorded in the manifest. Cost: with 3,000 training images and 5.3M "
        "parameters this overfits quickly, which is what early stopping is for."
    ),
}

# What the model is allowed to be given. Asserted, not just documented.
INPUT_CONTRACT = {
    "consumes": "decoded RGB pixels only",
    "forbidden": [
        "ocr text or any OCR-derived field",
        "the 48-feature vector or any part of it",
        "file name, file path, or any path component",
        "sha256 or any content hash",
        "certificate id, sample id, template id, source id",
        "split name, label, manipulation type, tamper severity",
        "file size, mtime, or any filesystem metadata",
    ],
    "rationale": (
        "A visual score is only independent evidence if it was produced "
        "without the tabular signals. Anything on this list would let the "
        "network recover the label without looking at the page."
    ),
}


class VisualError(SchemaError):
    """The visual artifact is missing, unreadable, or does not match."""


def preprocessing_fingerprint() -> str:
    """SHA-256 over the preprocessing definition.

    Recorded in the artifact and re-checked at load. A model fitted on
    bicubic-224 and served bilinear-256 would load cleanly and score wrongly,
    and nothing in the schema or view fingerprints can see that.
    """
    payload = json.dumps(PREPROCESSING, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def assert_image_only(payload) -> None:
    """Refuse anything that is not pixels.

    The guard is deliberately crude - it rejects dicts, strings and objects
    carrying feature-shaped attributes - because the failure it prevents is not
    subtle. If a caller ever manages to hand this stage a feature dict, the
    resulting score is not a visual score and must not be reported as one.
    """
    if isinstance(payload, (dict, str, bytes)):
        raise VisualError(
            "visual scoring takes decoded pixels, not %s; %s"
            % (type(payload).__name__, INPUT_CONTRACT["rationale"])
        )
    for attribute in ("feature_names", "values", "ocr", "sample_id", "sha256"):
        if hasattr(payload, attribute):
            raise VisualError(
                "input carries %r, which is forbidden: %s"
                % (attribute, INPUT_CONTRACT["rationale"])
            )


def load_image(path):
    """One image file -> uint8 array of shape (INPUT_SIZE, INPUT_SIZE, 3).

    Stops at uint8 deliberately. The cache written by visual_corpus.py stores
    exactly these bytes, so the pixels the trainer saw can be hashed and
    compared with the pixels the scorer sees - which is the only way to show
    that training and serving preprocessing did not drift apart.
    """
    import numpy as np
    from PIL import Image

    resample = getattr(Image.Resampling, RESAMPLE.upper())
    with Image.open(path) as handle:
        rgb = handle.convert("RGB").resize((INPUT_SIZE, INPUT_SIZE), resample)
        return np.asarray(rgb, dtype=np.uint8)


def to_tensor(batch):
    """uint8 (N, H, W, 3) -> normalised float32 (N, 3, H, W)."""
    import numpy as np
    import torch

    array = np.asarray(batch, dtype=np.uint8)
    if array.ndim == 3:
        array = array[None, ...]
    # A copy, because the cache is a read-only memmap and torch.from_numpy on a
    # non-writable buffer is undefined behaviour the moment anything mutates it.
    tensor = torch.from_numpy(np.array(array, dtype=np.uint8)).float().div_(255.0)
    tensor = tensor.permute(0, 3, 1, 2).contiguous()
    mean = torch.tensor(NORM_MEAN).view(1, 3, 1, 1)
    std = torch.tensor(NORM_STD).view(1, 3, 1, 1)
    return tensor.sub_(mean).div_(std)


def build_model(pretrained=True):
    """EfficientNet-B0 with a single-logit head.

    `pretrained=True` reads the local checkpoint. It never downloads: the
    caller is responsible for having verified the file, and torchvision's
    loader is left to fail loudly if it is absent rather than reaching for the
    network behind our back.
    """
    import torch.nn as nn
    from torchvision.models import EfficientNet_B0_Weights, efficientnet_b0

    weights = EfficientNet_B0_Weights.IMAGENET1K_V1 if pretrained else None
    model = efficientnet_b0(weights=weights)
    # 1000-way ImageNet head -> one logit. BCEWithLogits, not a 2-way softmax:
    # one number, one direction, nothing to get the sign of backwards.
    in_features = model.classifier[1].in_features
    model.classifier[1] = nn.Linear(in_features, 1)
    return model


def imagenet_checkpoint_path():
    """Where torchvision will look for the ImageNet weights."""
    try:
        import torch
    except ImportError:
        return None
    return os.path.join(torch.hub.get_dir(), "checkpoints", IMAGENET_CHECKPOINT)


def imagenet_checkpoint_present() -> bool:
    path = imagenet_checkpoint_path()
    return bool(path and os.path.isfile(path))


def sidecar() -> dict:
    from .. import artifacts

    return artifacts.sidecar(ARTIFACT_NAME)


def verify() -> None:
    """Raise unless a loadable artifact matching this build is on disk.

    Three checks, not one. The canonical schema fingerprint and the model-view
    fingerprint come from `artifacts.verify`; the preprocessing fingerprint is
    checked here because it is the one this stage owns and the one neither of
    the others can see.
    """
    from .. import artifacts

    artifacts.verify(ARTIFACT_NAME)

    meta = artifacts.sidecar(ARTIFACT_NAME)
    block = meta.get("preprocessing") if isinstance(meta, dict) else None
    if not isinstance(block, dict):
        raise VisualError(
            "visual artifact records no preprocessing block; refusing to load it"
        )
    found = block.get("preprocessing_fingerprint")
    expected = preprocessing_fingerprint()
    if not found:
        raise VisualError(
            "visual artifact records no preprocessing_fingerprint; refusing it"
        )
    if found != expected:
        raise VisualError(
            "visual artifact was fitted under preprocessing %s... ; this build "
            "defines %s... . Retrain, or load a matching artifact."
            % (str(found)[:12], expected[:12])
        )


def is_available() -> bool:
    """True once torch/torchvision are installed AND an artifact matches."""
    try:
        import torch  # noqa: F401
        import torchvision  # noqa: F401
    except ImportError:
        return False
    try:
        verify()
    except Exception:
        return False
    return True


_CACHE = {}


def load(force=False):
    """Load the fitted network in eval mode, after verifying it matches."""
    verify()
    from .. import artifacts

    path = artifacts.path_for(ARTIFACT_NAME)
    meta = artifacts.sidecar(ARTIFACT_NAME)
    if path is None:
        raise VisualError("no visual artifact on disk")

    key = (path, os.path.getmtime(path))
    if not force and key in _CACHE:
        return _CACHE[key], meta

    try:
        import torch
    except ImportError as exc:                        # pragma: no cover
        raise VisualError("torch is required to load the visual model") from exc

    # Weights only: the artifact is a state_dict, and unpickling arbitrary
    # objects out of a model file is not something a scoring path should do.
    try:
        state = torch.load(path, map_location="cpu", weights_only=True)
        model = build_model(pretrained=False)
        model.load_state_dict(state)
    except Exception as exc:
        raise VisualError(
            "visual artifact could not be loaded: %s" % exc) from exc

    model.eval()
    _CACHE.clear()
    _CACHE[key] = model
    return model, meta


def score_arrays(batch, model=None):
    """uint8 (N, H, W, 3) -> [probability, ...].

    Probabilities are the network's own sigmoid outputs: uncalibrated, and with
    no threshold applied. Choosing an operating point is a separate decision
    that needs its own analysis, and doing it inside the scorer is how an
    advisory signal quietly stops being advisory.
    """
    import torch

    assert_image_only(batch)
    if model is None:
        model, _meta = load()
    model.eval()
    with torch.no_grad():
        logits = model(to_tensor(batch)).squeeze(-1)
        return [float(p) for p in torch.sigmoid(logits)]


def score_paths(paths, model=None, batch_size=32):
    """Image paths -> [probability, ...], decoded through `load_image`.

    The path is used to READ the file and for nothing else. It is not hashed,
    parsed, or passed to the network in any form.
    """
    import numpy as np

    if model is None:
        model, _meta = load()
    out = []
    for start in range(0, len(paths), batch_size):
        chunk = paths[start:start + batch_size]
        batch = np.stack([load_image(p) for p in chunk])
        out.extend(score_arrays(batch, model=model))
    return out


def analyze(prepared):
    """Return (score in 0..1 or None, [indicator, ...]).

    None means "this stage did not run", which is not the same as 0.0 and must
    not be collapsed into one by the caller.
    """
    raise NotImplementedError(
        "Visual serving needs Stage 1 preprocessing, which is not implemented. "
        "The trained EfficientNet-B0 artifact exists and scores image files "
        "through visual.score_paths(); what is missing is the production path "
        "that turns an upload into a decoded page. Wiring this into "
        "inference.analyze() also means combining it with the other stages, "
        "which is fusion and a separate decision."
    )


def describe() -> dict:
    meta = sidecar()
    if not isinstance(meta, dict):
        meta = {}
    training = meta.get("training", {})
    block = meta.get("preprocessing", {})
    view = meta.get("model_view", {})
    return {
        "stage": ARTIFACT_NAME,
        "available": is_available(),
        "score_direction": SCORE_DIRECTION,
        "architecture": meta.get("model_type"),
        "initialization": meta.get("initialization"),
        "trained_at": meta.get("trained_at"),
        "training_sample_count": training.get("n_samples"),
        "input_size": block.get("input_size") if isinstance(block, dict) else None,
        "preprocessing_fingerprint": (
            block.get("preprocessing_fingerprint") if isinstance(block, dict) else None
        ),
        "model_view": view.get("view") if isinstance(view, dict) else None,
        "model_view_fingerprint": (
            view.get("model_view_fingerprint") if isinstance(view, dict) else None
        ),
        "feature_schema_fingerprint": meta.get("feature_schema_fingerprint"),
        "serving_implemented": False,
    }
