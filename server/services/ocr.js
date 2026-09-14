import fs from 'fs';

// The uploaded certificate file is untrusted input. This module only reads
// and interprets bytes that authorize.cjs/certificateAccess.cjs have already
// resolved to a safe on-disk path (see fileAccess.cjs) — it never receives a
// path directly from a client request. Its output (server/certificateAnalysis.cjs
// consumes it) is advisory data only and is never written back into any
// trusted certificate field (ownership, hash, QR token, status).
const SUPPORTED_IMAGE_EXTENSIONS = new Set(['jpg', 'jpeg', 'png']);

// An OCR run is unbounded work over a file the server did not author. The
// upload path already caps size and confirms the magic bytes, but a file can
// be a valid image and still be pathological to recognise, and until now
// worker.recognize() was awaited with no ceiling at all - one request could
// hold a core indefinitely.
//
// 30s is far beyond a normal certificate scan (single-digit seconds) while
// still bounding the damage. A timeout is reported as a normal OCR failure,
// which is a state every caller already handles.
const OCR_TIMEOUT_MS = 30 * 1000;

// Rejects with an OCR_TIMEOUT error if `promise` has not settled in time. The
// timer is always cleared, so a fast OCR never leaves a handle keeping the
// process alive.
function withOcrTimeout(promise, ms) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`OCR timed out after ${Math.round(ms / 1000)}s`);
      err.code = 'OCR_TIMEOUT';
      reject(err);
    }, ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

function getFileTypeCategory(fileType) {
  const ext = (fileType || '').toLowerCase().replace(/^\./, '');
  if (SUPPORTED_IMAGE_EXTENSIONS.has(ext)) return 'image';
  if (ext === 'pdf') return 'pdf';
  return 'unknown';
}

// Small, dependency-free heuristic field extractor. Real-world certificates
// vary enormously in layout, and OCR text is noisy, so this deliberately
// does not attempt general-purpose NLP/NER — it looks for common
// certificate vocabulary and simple "Label: value" patterns, and leaves a
// field null rather than guessing when it isn't reasonably confident.
function extractFields(text, words, documentConfidence) {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  const upperText = text.toUpperCase();

  function findLineContaining(keywords) {
    for (const line of lines) {
      const upper = line.toUpperCase();
      if (keywords.some((k) => upper.includes(k))) return line;
    }
    return null;
  }

  function findAfterLabel(labelPatterns) {
    for (const label of labelPatterns) {
      const regex = new RegExp(label + "\\s*[:\\-]?\\s*([A-Za-z0-9 ,.'/-]{3,60})", 'i');
      const match = text.match(regex);
      if (match && match[1]) {
        const cleaned = match[1].trim().replace(/\s{2,}/g, ' ');
        if (cleaned) return cleaned;
      }
    }
    return null;
  }

  const institution = findLineContaining(['COLLEGE', 'UNIVERSITY', 'INSTITUTE', 'SCHOOL', 'ACADEMY']);
  const certificateName = findLineContaining([
    'CERTIFICATE', 'DEGREE', 'DIPLOMA', 'GRADE SHEET', 'MARKSHEET', 'TRANSCRIPT', 'BACHELOR', 'MASTER',
  ]);
  const course = findAfterLabel(['COURSE', 'PROGRA(?:M|MME)', 'BRANCH', 'DEPARTMENT']);
  const studentName = findAfterLabel([
    'NAME OF (?:THE )?(?:CANDIDATE|STUDENT|REGISTER)', 'STUDENT NAME', 'CANDIDATE NAME', '\\bNAME\\b',
  ]);
  const certificateNumber = findAfterLabel([
    'CERTIFICATE\\s*(?:NO|NUMBER)', 'REFERENCE\\s*(?:NO|NUMBER)', 'FOLIO\\s*NO', 'REG(?:ISTRATION)?\\s*NO',
    'ROLL\\s*NO', 'SL\\.?\\s*NO',
  ]);
  const grade = findAfterLabel(['GRADE', 'CGPA', 'PERCENTAGE', 'SCORE']);

  const dateRegex = /\b(\d{1,2}[/\-.]\d{1,2}[/\-.]\d{2,4}|\d{4}[/\-.]\d{1,2}[/\-.]\d{1,2}|(?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},?\s+\d{4})\b/gi;
  const dateMatches = [...text.matchAll(dateRegex)].map((m) => m[1]);
  const issueDate = dateMatches[0] || null;
  const completionDate = dateMatches[1] || null;

  // This app's own USR-XXXXXXXX format, if visibly printed on the document.
  // This is raw OCR output only — it is never used to look up or trust a
  // real account; that would let untrusted file content masquerade as a
  // verified identity, which is exactly what this module must not do.
  const studentIdMatch = upperText.match(/USR-[A-Z0-9]{8}/);
  const studentId = studentIdMatch ? studentIdMatch[0] : null;

  const fields = {
    studentName, studentId, certificateName, institution, course,
    issueDate, completionDate, certificateNumber, grade,
  };

  const wordAverage = words && words.length
    ? words.reduce((sum, w) => sum + (w.confidence || 0), 0) / words.length
    : null;
  // Prefer Tesseract's own document-level confidence when available; it is
  // more representative than a naive per-word average (which is skewed by
  // noisy single-character fragments on decorative certificate borders).
  const overallConfidence = (typeof documentConfidence === 'number' ? documentConfidence : (wordAverage ?? 0)) / 100;

  const confidence = {};
  for (const [key, value] of Object.entries(fields)) {
    if (!value) continue;
    const valueWords = String(value).toLowerCase().split(/\s+/).filter((w) => w.length > 1);
    const matchedWords = (words || []).filter((w) => valueWords.includes((w.text || '').toLowerCase()));
    const fieldConfidence = matchedWords.length > 0
      ? matchedWords.reduce((sum, w) => sum + (w.confidence || 0), 0) / matchedWords.length / 100
      : overallConfidence * 0.7; // regex-located, not directly word-matched: lower confidence
    confidence[key] = Math.round(Math.min(fieldConfidence, 1) * 100) / 100;
  }

  return { fields, confidence, overallConfidence: Math.round(overallConfidence * 100) / 100 };
}

// Runs OCR + heuristic field extraction on a certificate file already
// resolved to a safe path. Never fabricates a result: unsupported formats,
// missing files, and OCR failures are all reported as explicit statuses.
async function runOcr(filePath, fileType) {
  const category = getFileTypeCategory(fileType);

  if (category === 'unknown') {
    return { status: 'unsupported_format', data: null, error: `Unsupported file type for OCR: ${fileType || 'unknown'}` };
  }
  if (category === 'pdf') {
    // Rendering PDF pages to images for OCR would require an additional
    // rasterization dependency; per the environment-requirement rule, this
    // is reported honestly rather than faked with invented data.
    return {
      status: 'unsupported_format',
      data: null,
      error: 'OCR for PDF certificates is not supported in this environment (requires a PDF-to-image rasterizer, which is not installed).',
    };
  }

  if (!filePath || !fs.existsSync(filePath)) {
    return { status: 'failed', data: null, error: 'Certificate file not found on disk' };
  }

  let createWorker;
  try {
    ({ createWorker } = await import('tesseract.js'));
  } catch (err) {
    return { status: 'failed', data: null, error: 'OCR engine is not available in this environment' };
  }

  let worker;
  try {
    worker = await createWorker('eng');
    // tesseract.js v7's convenience Tesseract.recognize() only returns plain
    // text by default (no per-word confidence). Requesting `blocks: true`
    // via the lower-level worker API is required to get the
    // blocks -> paragraphs -> lines -> words hierarchy used below for
    // per-field confidence.
    const recognition = worker.recognize(filePath, {}, { text: true, blocks: true });
    // If the timeout wins the race this promise is abandoned, and terminating
    // the worker in the finally block below will usually reject it. Attach a
    // no-op handler so that rejection is never reported as unhandled.
    recognition.catch(() => {});
    const result = await withOcrTimeout(recognition, OCR_TIMEOUT_MS);
    const rawText = result?.data?.text || '';

    if (!rawText.trim()) {
      return { status: 'failed', data: null, error: 'OCR produced no readable text' };
    }

    const words = [];
    for (const block of result?.data?.blocks || []) {
      for (const para of block.paragraphs || []) {
        for (const line of para.lines || []) {
          for (const word of line.words || []) {
            words.push({ text: word.text, confidence: word.confidence });
          }
        }
      }
    }

    // result.data.confidence is Tesseract's own overall document-level
    // confidence (0-100) and is used as the primary signal; per-word
    // confidences (also 0-100) refine individual field estimates below.
    const documentConfidence = typeof result?.data?.confidence === 'number' ? result.data.confidence : null;

    const { fields, confidence, overallConfidence } = extractFields(rawText, words, documentConfidence);

    return {
      status: 'completed',
      data: { ...fields, confidence, overallConfidence, rawTextLength: rawText.length },
      error: null,
    };
  } catch (err) {
    if (err && err.code === 'OCR_TIMEOUT') {
      // Reported as a normal OCR failure rather than a distinct state: every
      // caller already handles status 'failed', and the analysis remains
      // advisory either way. The worker is terminated by the finally block.
      return { status: 'failed', data: null, error: err.message };
    }
    return { status: 'failed', data: null, error: 'OCR processing failed' };
  } finally {
    if (worker) {
      try { await worker.terminate(); } catch (e) { /* already terminated */ }
    }
  }
}

export { runOcr, extractFields, getFileTypeCategory, withOcrTimeout, OCR_TIMEOUT_MS };
