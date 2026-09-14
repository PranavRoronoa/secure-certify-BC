# SecureCertify AI Extraction Service

A small, local FastAPI service that **reads** a certificate file (PDF/JPG/PNG)
and returns **structured text fields**. It is *advisory input* to the
SecureCertify Node backend's verification pipeline — it never decides whether a
certificate is authentic.

> **The AI only extracts.** Authenticity is determined by the certificate
> record, SHA-256 file integrity, the local hash-linked ledger and the
> certificate lifecycle — in the Node backend, not here. This service is
> contractually incapable of reporting integrity, validity, revocation,
> authorization or ledger state (see `schemas/certificate_schema.py`).

## Pipeline

```
POST /extract (multipart file)
  → validate (type, size, magic bytes)
  → PDF → page images (PyMuPDF)   |   image passthrough
  → OCR (PaddleOCR / EasyOCR / pytesseract)
  → Vision-Language model (Hugging Face, HF_MODEL_NAME)   [optional]
  → structured extraction + heuristic merge
  → confidence + warnings
  → schema-validated JSON
```

Every heavy dependency is **optional and lazily loaded**. With none installed
the service still runs and returns a *degraded*, low-confidence result (the
backend then routes it to manual review) — it never crashes or fabricates data.

## Layout

```
ai-service/
├── main.py                     FastAPI app: /health, /extract
├── requirements.txt
├── .env.example
├── models/
│   ├── ocr_model.py            OCR engine abstraction (Paddle/Easy/tesseract)
│   └── vision_model.py         Hugging Face VLM wrapper (env-configurable)
├── services/
│   ├── pdf_processor.py        PDF → page images (PyMuPDF), page cap
│   ├── ocr_service.py          OCR over pages, mean confidence
│   ├── extraction_service.py   VLM JSON + deterministic heuristic, merged
│   └── confidence_service.py   overall confidence + ok/degraded status
└── schemas/
    └── certificate_schema.py   allowed fields, forbidden keys, response builder
```

## Run

```bash
cd ai-service
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt        # trim to what your machine supports
cp .env.example .env                    # choose HF_MODEL_NAME
uvicorn main:app --host 127.0.0.1 --port 8000
```

Bind to **loopback only**. This service has no authentication of its own; it is
meant to be reached solely by the local Node backend, which owns auth,
authorization, rate limiting and the final verdict.

## Configuration

| Variable          | Default                        | Meaning                                  |
|-------------------|--------------------------------|------------------------------------------|
| `HF_MODEL_NAME`   | `Qwen/Qwen2-VL-2B-Instruct`    | VLM to load (any image-text-to-text id)  |
| `AI_VLM_DISABLED` | `false`                        | skip the VLM, use OCR + heuristic        |

The Node backend reads `AI_SERVICE_URL` (default `http://localhost:8000`),
`AI_CONFIDENCE_THRESHOLD` (default `0.75`), `AI_SERVICE_TIMEOUT_MS` and
`AI_SERVICE_DISABLED`.

## Response shape

```json
{
  "schema_version": "1.0",
  "status": "ok",
  "fields": {
    "certificate_id": "CERT-2026-00125",
    "student_name": "Sambath S",
    "student_uid": "USR-AB12CD34",
    "institution_name": "Mailam Engineering College",
    "certificate_name": "Course Completion Certificate",
    "course_name": "ECE",
    "registration_number": null,
    "issue_date": "10/04/2026",
    "valid_until": null,
    "grade": "A",
    "marks": null,
    "issuer_name": "Mailam Engineering College"
  },
  "confidence": 0.85,
  "missing_fields": ["registration_number", "valid_until", "marks"],
  "suspicious_observations": [],
  "warnings": [],
  "model": { "name": "Qwen/Qwen2-VL-2B-Instruct", "mode": "vlm+ocr" },
  "advisory": true,
  "authoritative": false
}
```
