"""PDF handling: page count + render each page to an image for OCR.

Uses PyMuPDF (``fitz``) when available. If it is not installed, the caller is
told honestly (returns ``available=False``) rather than faking pages — the
degrade path in main.py then reports a limited result instead of inventing one.
"""

from __future__ import annotations

from typing import List, Tuple

# The most pages we will rasterise for one document. A multi-hundred-page PDF is
# not a certificate; bounding this keeps one request from exhausting memory.
MAX_PAGES = 8
# Render DPI. High enough for OCR on printed certificates, low enough to stay
# fast and bounded in memory.
RENDER_DPI = 200


def is_available() -> bool:
    try:
        import fitz  # noqa: F401  (PyMuPDF)
        return True
    except Exception:
        return False


def render_pdf_to_images(pdf_bytes: bytes) -> Tuple[List[bytes], int, List[str]]:
    """Renders up to MAX_PAGES pages to PNG bytes.

    Returns (png_pages, total_page_count, warnings). Never raises for a bad
    document — a corrupt PDF returns ([], 0, [warning]).
    """
    warnings: List[str] = []
    try:
        import fitz
    except Exception:
        return [], 0, ["PDF processing is unavailable (PyMuPDF not installed)."]

    try:
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    except Exception:
        return [], 0, ["The PDF could not be opened; it may be corrupt or encrypted."]

    total = doc.page_count
    if total > MAX_PAGES:
        warnings.append(f"PDF has {total} pages; only the first {MAX_PAGES} were processed.")

    pages: List[bytes] = []
    zoom = RENDER_DPI / 72.0
    matrix = fitz.Matrix(zoom, zoom)
    for i in range(min(total, MAX_PAGES)):
        try:
            page = doc.load_page(i)
            pix = page.get_pixmap(matrix=matrix)
            pages.append(pix.tobytes("png"))
        except Exception:
            warnings.append(f"Page {i + 1} could not be rendered.")

    doc.close()
    return pages, total, warnings
