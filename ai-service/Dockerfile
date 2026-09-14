# SecureCertify AI extraction service (FastAPI, Python).
#
# Reads an uploaded certificate and returns structured text fields. It is
# ADVISORY input to the Node backend and never verifies authenticity. Every
# heavy dependency is optional at runtime and degrades gracefully when absent
# (see models/*.py, services/*.py), so the default image stays lightweight and
# CPU-only.
#
# Capability tiers (mirrors requirements.txt):
#   * default        FastAPI + PDF rendering + hosted VLM (Hugging Face) +
#                    OCR-less text heuristic. Small image, no torch, no GPU.
#                    Set HF_TOKEN to enable the hosted vision-language model.
#   * INSTALL_OCR=1  adds EasyOCR with CPU-only PyTorch for local OCR. Much
#                    larger image; enable only if you need on-box OCR.
#
#   docker build -t securecertify-ai ./ai-service
#   docker build --build-arg INSTALL_OCR=1 -t securecertify-ai ./ai-service

FROM python:3.11-slim AS runtime

# Optional local OCR (EasyOCR + CPU PyTorch). Off by default.
ARG INSTALL_OCR=0

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    HF_HOME=/home/appuser/.cache/huggingface \
    AI_SERVICE_PORT=8000

WORKDIR /app

# Minimal build/runtime libs. PyMuPDF and Pillow ship manylinux wheels, so no
# heavy system packages are needed for the default tier. curl backs the
# HEALTHCHECK.
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

# --- Python dependencies ------------------------------------------------------
# Base tier: the "Required" + "Recommended (PDF)" + hosted-VLM groups from
# requirements.txt. Installed explicitly so the default image excludes the
# heavy OCR/torch group.
RUN pip install --upgrade pip \
    && pip install \
        "fastapi>=0.110" \
        "uvicorn[standard]>=0.29" \
        "python-multipart>=0.0.9" \
        "pillow>=10.0" \
        "python-dotenv>=1.0" \
        "PyMuPDF>=1.24" \
        "numpy>=1.24" \
        "huggingface_hub>=0.25"

# Optional OCR tier: CPU-only PyTorch first (never the CUDA build), then EasyOCR.
RUN if [ "$INSTALL_OCR" = "1" ]; then \
        pip install --index-url https://download.pytorch.org/whl/cpu torch torchvision \
        && pip install "easyocr>=1.7"; \
    fi

# --- Application code ---------------------------------------------------------
COPY . /app

# Drop root and give the app a home for the HF model cache.
RUN useradd --create-home --uid 10001 appuser \
    && chown -R appuser:appuser /app \
    && mkdir -p "$HF_HOME" && chown -R appuser:appuser /home/appuser
USER appuser

EXPOSE 8000

# Bind 0.0.0.0 so the backend container can reach it over the private Docker
# network. The service is NOT published to the host (see docker-compose.yml),
# so this remains internal-only.
HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=5 \
    CMD curl -fsS http://localhost:8000/health || exit 1

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
