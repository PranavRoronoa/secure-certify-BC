"""SecureCertify AI extraction service (FastAPI).

A LOCAL, single-purpose service that reads an uploaded certificate file and
returns structured text fields. It is advisory input to the Node backend; it
never verifies authenticity. See schemas/certificate_schema.py for the contract.

Pipeline:  validate → (PDF→images | image) → OCR → VLM (optional) →
           structured extraction → confidence → schema-valid JSON

The heavy dependencies (PyMuPDF, an OCR engine, transformers/torch) are all
OPTIONAL at runtime. Whatever is installed is used; whatever is missing is
reported as a degraded result rather than crashing. Run with:

    uvicorn main:app --host 127.0.0.1 --port 8000

Bind to loopback only — this service has no auth of its own and is meant to be
reached solely by the local Node backend.
"""

from __future__ import annotations

import os
from typing import Optional

# Load env (HF_TOKEN, HF_MODEL_NAME, ...) from a .env file if python-dotenv is
# present. We check a few locations so the token can live in the AI service's
# own file OR alongside the Node backend's config; the first value found wins
# (load_dotenv does not override already-set vars). Optional: when python-dotenv
# is not installed, the process environment is used as-is.
try:
    from dotenv import load_dotenv

    _here = os.path.dirname(__file__)
    _root = os.path.dirname(_here)
    for _envfile in (
        os.path.join(_here, ".env"),            # ai-service/.env
        os.path.join(_root, "server", ".env"),  # server/.env (Node backend)
        os.path.join(_root, ".env"),            # repo-root .env
    ):
        load_dotenv(_envfile)
except Exception:
    pass

from fastapi import FastAPI, File, Form, UploadFile
from fastapi.responses import JSONResponse

from schemas.certificate_schema import build_response, empty_fields
from services import pdf_processor, ocr_service, extraction_service, confidence_service
from models import ocr_model, vision_model

MAX_FILE_BYTES = 10 * 1024 * 1024  # 10 MB, matching the Node upload cap

MAGIC = {
    b"%PDF": "pdf",
    bytes([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]): "png",
    bytes([0xFF, 0xD8, 0xFF]): "jpg",
}

app = FastAPI(title="SecureCertify AI Extraction", version="1.0")


def _detect_type(data: bytes) -> Optional[str]:
    for sig, kind in MAGIC.items():
        if data[: len(sig)] == sig:
            return kind
    return None


@app.get("/health")
def health():
    return {
        "status": "ok",
        "capabilities": {
            "pdf": pdf_processor.is_available(),
            "ocr_engine": ocr_model.engine_name(),
            "ocr": ocr_model.is_available(),
            "vlm": vision_model.is_available(),
            "vlm_model": vision_model.model_name(),
            "vlm_backend": vision_model.backend(),
        },
        "configured_model": vision_model.configured_model_name(),
    }


@app.post("/extract")
async def extract(
    file: UploadFile = File(...),
    request_id: Optional[str] = Form(None),
    model_name: Optional[str] = Form(None),  # informational; model is env-configured
):
    # --- Read + validate ----------------------------------------------------
    data = await file.read()
    if not data:
        return JSONResponse(
            status_code=400,
            content=build_response(
                status="error", fields=empty_fields(), confidence=None,
                error={"code": "EMPTY_FILE", "message": "The uploaded file was empty."},
                request_id=request_id,
            ),
        )
    if len(data) > MAX_FILE_BYTES:
        return JSONResponse(
            status_code=413,
            content=build_response(
                status="error", fields=empty_fields(), confidence=None,
                error={"code": "TOO_LARGE", "message": "The file exceeds the 10 MB limit."},
                request_id=request_id,
            ),
        )

    kind = _detect_type(data)
    if kind is None:
        return JSONResponse(
            status_code=400,
            content=build_response(
                status="error", fields=empty_fields(), confidence=None,
                error={"code": "UNSUPPORTED", "message": "The file is not a PDF, PNG or JPG."},
                request_id=request_id,
            ),
        )

    warnings = []

    # --- Rasterise to page images ------------------------------------------
    if kind == "pdf":
        pages, total, pdf_warnings = pdf_processor.render_pdf_to_images(data)
        warnings.extend(pdf_warnings)
        if not pages:
            warnings.append("The PDF could not be rendered to images for reading.")
    else:
        pages = [data]

    # --- OCR ----------------------------------------------------------------
    ocr_text, ocr_conf, ocr_warnings = ocr_service.ocr_pages(pages)
    warnings.extend(ocr_warnings)
    ocr_available = ocr_model.is_available() and bool(ocr_text)

    # --- VLM (optional) + heuristic, then merge -----------------------------
    used_vlm = False
    vlm_fields = None
    if pages and vision_model.is_available():
        vlm_fields = vision_model.extract_fields_from_image(pages[0], ocr_text)
        used_vlm = vlm_fields is not None
        if not used_vlm:
            reason = vision_model.last_error()
            warnings.append(
                f"The vision-language model could not be called ({reason}); using the text heuristic."
                if reason
                else "The vision-language model did not return usable JSON; using the text heuristic."
            )

    heuristic = extraction_service.heuristic_extract(ocr_text)
    merged = extraction_service.merge(vlm_fields, heuristic)

    fields = merged["fields"]
    suspicious = merged["suspicious_observations"]

    # --- Confidence + status ------------------------------------------------
    confidence = confidence_service.compute_confidence(
        fields=fields, ocr_confidence=ocr_conf, used_vlm=used_vlm, ocr_available=ocr_available,
    )
    status = confidence_service.status_for(confidence, ocr_available, used_vlm)

    if not ocr_available and not used_vlm:
        warnings.append(
            "Neither an OCR engine nor a vision-language model was available; "
            "extraction is minimal and should be treated as needing manual review."
        )

    model_info = {
        "name": vision_model.model_name() if used_vlm else None,
        "mode": "vlm+ocr" if used_vlm else ("ocr+heuristic" if ocr_available else "unavailable"),
    }

    try:
        response = build_response(
            status=status,
            fields=fields,
            confidence=confidence,
            extracted_text=ocr_text,
            suspicious_observations=suspicious,
            warnings=warnings,
            model=model_info,
            request_id=request_id,
        )
    except ValueError as exc:
        # A forbidden field slipped in — refuse to answer rather than leak it.
        return JSONResponse(
            status_code=500,
            content=build_response(
                status="error", fields=empty_fields(), confidence=None,
                error={"code": "CONTRACT_VIOLATION", "message": str(exc)},
                request_id=request_id,
            ),
        )

    return response
