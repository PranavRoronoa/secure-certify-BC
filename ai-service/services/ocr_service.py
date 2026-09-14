"""Runs OCR over one or more page images and concatenates the text."""

from __future__ import annotations

from typing import List, Optional, Tuple

from models import ocr_model


def ocr_pages(pages: List[bytes]) -> Tuple[str, Optional[float], List[str]]:
    """OCRs each PNG page. Returns (combined_text, mean_confidence, warnings)."""
    warnings: List[str] = []
    if not ocr_model.is_available():
        return "", None, ["No OCR engine is installed (PaddleOCR / EasyOCR / pytesseract); text could not be read."]

    texts: List[str] = []
    confs: List[float] = []
    for idx, png in enumerate(pages):
        text, conf = ocr_model.run_ocr(png)
        if text:
            texts.append(text)
        if conf is not None:
            confs.append(conf)
        if not text:
            warnings.append(f"No text could be read from page {idx + 1}.")

    combined = "\n".join(texts)
    mean_conf = (sum(confs) / len(confs)) if confs else None
    return combined, mean_conf, warnings
