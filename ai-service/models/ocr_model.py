"""OCR engine abstraction.

Tries open-source OCR engines in order of preference and uses whichever is
installed: PaddleOCR, then EasyOCR, then pytesseract. Each engine is imported
LAZILY and only once; if none is available the service degrades to "no OCR text"
rather than crashing. This is the same posture as the rest of the platform:
missing capability is reported, never faked.

The engine is a process-lifetime singleton so a heavy model is loaded at most
once, not per request.
"""

from __future__ import annotations

import io
from typing import List, Optional, Tuple

_engine = None
_engine_name: Optional[str] = None
_tried = False


def _try_load():
    global _engine, _engine_name, _tried
    if _tried:
        return
    _tried = True

    # 1. PaddleOCR — accurate, fast on CPU for printed text.
    try:
        from paddleocr import PaddleOCR
        _engine = PaddleOCR(use_angle_cls=True, lang="en", show_log=False)
        _engine_name = "paddleocr"
        return
    except Exception:
        pass

    # 2. EasyOCR.
    try:
        import easyocr
        _engine = easyocr.Reader(["en"], gpu=False)
        _engine_name = "easyocr"
        return
    except Exception:
        pass

    # 3. pytesseract (needs the tesseract binary present).
    try:
        import pytesseract  # noqa: F401
        from PIL import Image  # noqa: F401
        _engine = "pytesseract"
        _engine_name = "pytesseract"
        return
    except Exception:
        pass


def engine_name() -> Optional[str]:
    _try_load()
    return _engine_name


def is_available() -> bool:
    _try_load()
    return _engine is not None


def _ocr_paddle(png_bytes: bytes) -> Tuple[str, List[float]]:
    import numpy as np
    from PIL import Image
    image = np.array(Image.open(io.BytesIO(png_bytes)).convert("RGB"))
    result = _engine.ocr(image, cls=True)
    lines: List[str] = []
    confs: List[float] = []
    for block in result or []:
        for line in block or []:
            try:
                text = line[1][0]
                conf = float(line[1][1])
                lines.append(text)
                confs.append(conf)
            except Exception:
                continue
    return "\n".join(lines), confs


def _ocr_easy(png_bytes: bytes) -> Tuple[str, List[float]]:
    import numpy as np
    from PIL import Image
    image = np.array(Image.open(io.BytesIO(png_bytes)).convert("RGB"))
    result = _engine.readtext(image)
    lines: List[str] = []
    confs: List[float] = []
    for item in result or []:
        try:
            lines.append(item[1])
            confs.append(float(item[2]))
        except Exception:
            continue
    return "\n".join(lines), confs


def _ocr_tesseract(png_bytes: bytes) -> Tuple[str, List[float]]:
    import pytesseract
    from PIL import Image
    image = Image.open(io.BytesIO(png_bytes)).convert("RGB")
    data = pytesseract.image_to_data(image, output_type=pytesseract.Output.DICT)
    words: List[str] = []
    confs: List[float] = []
    for text, conf in zip(data.get("text", []), data.get("conf", [])):
        if text and str(text).strip():
            words.append(text)
            try:
                c = float(conf)
                if c >= 0:
                    confs.append(c / 100.0)
            except Exception:
                pass
    return " ".join(words), confs


def run_ocr(png_bytes: bytes) -> Tuple[str, Optional[float]]:
    """OCRs one PNG image. Returns (text, mean_confidence_0_1_or_None).

    Never raises: an engine error yields ("", None) and the caller degrades.
    """
    _try_load()
    if _engine is None:
        return "", None
    try:
        if _engine_name == "paddleocr":
            text, confs = _ocr_paddle(png_bytes)
        elif _engine_name == "easyocr":
            text, confs = _ocr_easy(png_bytes)
        else:
            text, confs = _ocr_tesseract(png_bytes)
    except Exception:
        return "", None
    mean_conf = (sum(confs) / len(confs)) if confs else None
    return text, mean_conf
