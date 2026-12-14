"""Hugging Face vision-language model (VLM) wrapper.

Two interchangeable backends, both lazy and both optional:

  1. **Hosted Inference API** (preferred) — used when ``HF_TOKEN`` is set. It
     calls the Hugging Face ``InferenceClient`` chat-completions endpoint with
     the page image, so no heavy local ML stack is needed. The model is chosen
     with ``HF_MODEL_NAME`` (e.g. ``google/gemma-4-31B-it:together``).
  2. **Local transformers pipeline** — used when no token is set but
     ``transformers``/``torch`` are installed. Runs the model on this machine.

If neither backend can load (no token and no local stack, or the call fails),
this returns None and the extraction service falls back to a deterministic
heuristic parse of the OCR text. The service therefore RUNS without any ML
present — it simply reports a lower-confidence, degraded result rather than
failing, which matches the platform's "missing is not zero" rule.

The VLM is asked to return ONLY structured JSON of the allowed fields, is told
explicitly not to guess, and its output is validated by the extraction service.
The model is never asked to, and its output is never trusted to, judge
authenticity.
"""

from __future__ import annotations

import base64
import io
import json
import logging
import os
import re
from typing import Any, Dict, Optional

from schemas.certificate_schema import ALLOWED_FIELDS

# Backend state. Exactly one of these is populated after a successful load.
_client = None          # huggingface_hub.InferenceClient (hosted API)
_pipeline = None        # transformers pipeline (local)
_model_name: Optional[str] = None
_backend: Optional[str] = None  # "hosted" | "local"
_tried = False
_last_error: Optional[str] = None

log = logging.getLogger("uvicorn.error")

DEFAULT_MODEL = "google/gemma-4-31B-it"

PROMPT = (
    "Extract certificate information from this document. Return ONLY valid JSON.\n"
    "Fields: certificate_id, student_name, student_uid, institution_name, "
    "certificate_name, course_name, registration_number, issue_date, valid_until, "
    "grade, marks, issuer_name, suspicious_observations.\n"
    "Rules: Do not guess missing values. Use null when a value is not visible. "
    "Preserve the original text where possible. Do not modify certificate IDs. "
    "Do not invent dates. Put anything that looks altered or inconsistent into "
    "suspicious_observations as short strings. Return valid JSON only."
)


def configured_model_name() -> str:
    return os.environ.get("HF_MODEL_NAME", DEFAULT_MODEL)


def _try_load():
    global _client, _pipeline, _model_name, _backend, _tried
    if _tried:
        return
    _tried = True
    if os.environ.get("AI_VLM_DISABLED", "").lower() == "true":
        return

    name = configured_model_name()

    # 1) Hosted API — preferred when a token or a custom endpoint is configured.
    #    HF_VLM_BASE_URL points at any OpenAI-compatible server (a local Ollama,
    #    for one). The Hugging Face token is never sent to such an endpoint.
    base_url = os.environ.get("HF_VLM_BASE_URL", "").strip()
    token = os.environ.get("HF_TOKEN")
    if base_url or token:
        try:
            from huggingface_hub import InferenceClient

            if base_url:
                _client = InferenceClient(
                    base_url=base_url, api_key=os.environ.get("HF_VLM_API_KEY") or "local"
                )
            else:
                _client = InferenceClient(api_key=token)
            _model_name = name
            _backend = "hosted"
            return
        except Exception:
            _client = None
            _model_name = None
            _backend = None

    # 2) Local transformers pipeline — fallback when the stack is installed.
    try:
        import torch  # noqa: F401
        from transformers import pipeline

        # image-text-to-text is the modern task id for VLMs in transformers.
        _pipeline = pipeline("image-text-to-text", model=name)
        _model_name = name
        _backend = "local"
    except Exception:
        _pipeline = None
        _model_name = None
        _backend = None


def is_available() -> bool:
    _try_load()
    return _client is not None or _pipeline is not None


def model_name() -> Optional[str]:
    _try_load()
    return _model_name


def backend() -> Optional[str]:
    """Which backend is active: 'hosted', 'local', or None."""
    _try_load()
    return _backend


def _extract_json(text: str) -> Optional[Dict[str, Any]]:
    """Pulls the first JSON object out of the model's free-text output."""
    if not text:
        return None
    # Fenced ```json ... ``` first, then the first { ... } span.
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    candidate = fenced.group(1) if fenced else None
    if candidate is None:
        brace = re.search(r"\{.*\}", text, re.DOTALL)
        candidate = brace.group(0) if brace else None
    if candidate is None:
        return None
    try:
        return json.loads(candidate)
    except Exception:
        return None


def _filter_fields(parsed: Any) -> Optional[Dict[str, Any]]:
    """Keeps only allowed fields; None if the parse is not a usable object."""
    if not isinstance(parsed, dict):
        return None
    result: Dict[str, Any] = {}
    for f in ALLOWED_FIELDS:
        if f in parsed and parsed[f] not in (None, "", "null"):
            result[f] = parsed[f]
    if "suspicious_observations" in parsed:
        result["suspicious_observations"] = parsed["suspicious_observations"]
    return result


def _build_prompt(ocr_text: str) -> str:
    prompt = PROMPT
    if ocr_text:
        prompt = prompt + "\n\nOCR text for reference:\n" + ocr_text[:4000]
    return prompt


def _run_hosted(png_bytes: bytes, ocr_text: str) -> Optional[Dict[str, Any]]:
    """Calls the Hugging Face hosted chat-completions endpoint with the image."""
    # Send the page image inline as a base64 data URL — no public URL needed.
    data_url = "data:image/png;base64," + base64.b64encode(png_bytes).decode("ascii")
    messages = [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": _build_prompt(ocr_text)},
                {"type": "image_url", "image_url": {"url": data_url}},
            ],
        }
    ]
    options: Dict[str, Any] = {}
    effort = os.environ.get("HF_VLM_REASONING_EFFORT", "").strip().lower()
    if effort:
        options["extra_body"] = {"reasoning_effort": effort}
    completion = _client.chat.completions.create(
        model=_model_name,
        messages=messages,
        max_tokens=512,
        **options,
    )
    raw = ""
    if completion and completion.choices:
        raw = completion.choices[0].message.content or ""
    return _filter_fields(_extract_json(raw))


def _run_local(png_bytes: bytes, ocr_text: str) -> Optional[Dict[str, Any]]:
    """Runs the local transformers pipeline on one page image."""
    from PIL import Image

    image = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    messages = [
        {
            "role": "user",
            "content": [
                {"type": "image", "image": image},
                {"type": "text", "text": _build_prompt(ocr_text)},
            ],
        }
    ]
    out = _pipeline(text=messages, max_new_tokens=512)
    # transformers returns a list of dicts; the generated text lives under
    # 'generated_text' (possibly a chat list). Normalise to a string.
    raw = ""
    if isinstance(out, list) and out:
        gen = out[0].get("generated_text", "")
        if isinstance(gen, list) and gen:
            raw = gen[-1].get("content", "") if isinstance(gen[-1], dict) else str(gen[-1])
        else:
            raw = str(gen)
    return _filter_fields(_extract_json(raw))


def extract_fields_from_image(png_bytes: bytes, ocr_text: str = "") -> Optional[Dict[str, Any]]:
    """Runs the active VLM backend on one page image. Returns allowed fields, or None.

    None means "the model did not run or did not return usable JSON" — the
    caller then relies on the heuristic parse. Never raises.
    """
    global _last_error
    _last_error = None
    _try_load()
    try:
        if _backend == "hosted" and _client is not None:
            return _run_hosted(png_bytes, ocr_text)
        if _backend == "local" and _pipeline is not None:
            return _run_local(png_bytes, ocr_text)
        return None
    except Exception as exc:
        # The exception type and HTTP status only: a provider's message may quote
        # the request, which contains the certificate.
        status = getattr(getattr(exc, "response", None), "status_code", None)
        _last_error = f"HTTP {status}" if status else type(exc).__name__
        log.warning("Vision model call failed: model=%s error=%s", _model_name, _last_error)
        return None


def last_error() -> Optional[str]:
    """Why the most recent extraction could not call the model, or None."""
    return _last_error
