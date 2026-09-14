// Bridge to the local Python AI extraction service (ai-service/, FastAPI).
//
// The service's ONLY job is to read a certificate file and return structured
// text fields. It is advisory input to matching, never an authority. This
// module therefore mirrors the security posture of services/mlInference.js:
//
//   * It never throws. Every failure — service down, timeout, bad JSON, an
//     over-reaching response — resolves to a well-formed "unavailable"
//     envelope. Missing is not a clean bill of health; it downgrades the final
//     verdict toward manual review, it never fabricates fields.
//   * It refuses to carry anything authoritative back into the app. The AI must
//     not report integrity, validity, revocation, authorization or ledger
//     state; any such key seen in the response causes the whole response to be
//     discarded (FORBIDDEN_KEYS below), exactly as the ML bridge does.
//   * It only accepts the small allow-list of extraction fields. Nothing else
//     is copied out of the model's response.
//
// Configuration (env, so the model can change without touching code):
//   AI_SERVICE_URL          default http://localhost:8000
//   HF_MODEL_NAME           forwarded to the service (informational here)
//   AI_CONFIDENCE_THRESHOLD default 0.75 (used by the route, exported here)
//   AI_SERVICE_TIMEOUT_MS   default 30000
//   AI_SERVICE_DISABLED     'true' to skip the service entirely

import fs from 'fs';
import path from 'path';

const DEFAULT_URL = 'http://localhost:8000';
const DEFAULT_TIMEOUT_MS = 30 * 1000;

// The only fields the extractor is allowed to return. Everything else is
// dropped. Note the ABSENCE of any integrity/validity/status field.
const ALLOWED_FIELDS = [
  'certificate_id',
  'student_name',
  'student_uid',
  'institution_name',
  'certificate_name',
  'course_name',
  'registration_number',
  'issue_date',
  'valid_until',
  'grade',
  'marks',
  'issuer_name',
];

// Keys the extractor may NEVER emit — a response containing any of these is a
// contract violation and is discarded whole. Identical intent to
// mlInference.js FORBIDDEN_KEYS.
const FORBIDDEN_KEYS = new Set([
  'verified', 'valid', 'is_valid', 'authentic', 'authenticity', 'integrity',
  'sha256', 'sha256_hash', 'hash_match', 'fingerprint',
  'revoked', 'revoked_at', 'revocation', 'status', 'certificate_status',
  'authorized', 'permission', 'permissions', 'access', 'role',
  'blockchain', 'blockchain_status', 'qr_token', 'ledger', 'anchor',
]);

// The key fields whose absence should push the verdict toward manual review
// (per the spec: missing fields reduce confidence / trigger review, they do
// not by themselves mean fake).
const KEY_EXTRACTION_FIELDS = ['certificate_id', 'student_name', 'certificate_name', 'issue_date'];

function serviceUrl() {
  return String(process.env.AI_SERVICE_URL || DEFAULT_URL).replace(/\/+$/, '');
}

function confidenceThreshold() {
  const raw = Number(process.env.AI_CONFIDENCE_THRESHOLD);
  return Number.isFinite(raw) && raw > 0 && raw <= 1 ? raw : 0.75;
}

function timeoutMs() {
  const raw = Number(process.env.AI_SERVICE_TIMEOUT_MS);
  return Number.isFinite(raw) && raw > 0 ? raw : DEFAULT_TIMEOUT_MS;
}

// The honest "no extraction" answer. All fields null, no confidence, an error
// code the caller can surface. `invalidJson` false here (there was simply no
// usable response), distinct from a service that replied with garbage.
function unavailableExtraction(code, message) {
  return {
    available: false,
    status: 'unavailable',
    fields: Object.fromEntries(ALLOWED_FIELDS.map((f) => [f, null])),
    confidence: null,
    missingFields: [...ALLOWED_FIELDS],
    missingKeyFields: true,
    suspiciousObservations: [],
    extractedText: null,
    warnings: [],
    model: null,
    invalidJson: false,
    error: { code, message },
    note:
      'AI extraction was not available. The verdict below relies on the record '
      + 'lookup and the authoritative SHA-256, ledger and lifecycle checks only.',
  };
}

// Validates and narrows a parsed service response into the extraction envelope
// the route consumes. Anything shaped wrong, or carrying a forbidden key, is
// discarded in favour of an unavailable envelope — the guarantee lives on this
// side of the boundary too, not only in Python.
function sanitiseExtraction(parsed) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ...unavailableExtraction('AI_MALFORMED', 'The extractor returned an unreadable response.'), invalidJson: true };
  }

  const fieldsIn = parsed.fields && typeof parsed.fields === 'object' && !Array.isArray(parsed.fields)
    ? parsed.fields
    : {};

  // The envelope's own reserved keys. These are transport metadata, not
  // certificate data, so `status` here means "extraction status" (ok/degraded)
  // — not the forbidden certificate_status. Reserved keys are exempt from the
  // forbidden-key scan; every other top-level key and EVERY field key is not.
  const RESERVED = new Set([
    'status', 'confidence', 'fields', 'extracted_text', 'suspicious_observations',
    'warnings', 'model', 'error', 'request_id', 'schema_version', 'note',
  ]);
  const scanned = [...Object.keys(parsed).filter((k) => !RESERVED.has(k)), ...Object.keys(fieldsIn)];
  for (const key of scanned) {
    if (FORBIDDEN_KEYS.has(key)) {
      return { ...unavailableExtraction('AI_CONTRACT_VIOLATION', 'The extractor returned a field it is not permitted to report; the result was discarded.'), invalidJson: false };
    }
  }

  const fields = {};
  const missingFields = [];
  for (const f of ALLOWED_FIELDS) {
    const v = fieldsIn[f];
    if (v === null || v === undefined || (typeof v === 'string' && v.trim() === '')) {
      fields[f] = null;
      missingFields.push(f);
    } else if (typeof v === 'string' || typeof v === 'number') {
      fields[f] = String(v).trim().slice(0, 500);
    } else {
      // Non-scalar where a scalar was required — treat as missing rather than
      // trusting an unexpected shape.
      fields[f] = null;
      missingFields.push(f);
    }
  }

  const confidence = typeof parsed.confidence === 'number' && Number.isFinite(parsed.confidence)
    ? Math.max(0, Math.min(1, parsed.confidence))
    : null;

  const asStringArray = (v) => (Array.isArray(v)
    ? v.filter((x) => typeof x === 'string').map((x) => x.slice(0, 500)).slice(0, 50)
    : []);

  const missingKeyFields = KEY_EXTRACTION_FIELDS.some((f) => fields[f] === null);

  return {
    available: parsed.status === 'ok' || parsed.status === 'degraded',
    status: typeof parsed.status === 'string' ? parsed.status : 'ok',
    fields,
    confidence,
    missingFields,
    missingKeyFields,
    suspiciousObservations: asStringArray(parsed.suspicious_observations),
    // Bounded: extracted text is untrusted input and is only shown for context.
    extractedText: typeof parsed.extracted_text === 'string' ? parsed.extracted_text.slice(0, 20000) : null,
    warnings: asStringArray(parsed.warnings),
    model: parsed.model && typeof parsed.model === 'object'
      ? { name: typeof parsed.model.name === 'string' ? parsed.model.name : null, mode: typeof parsed.model.mode === 'string' ? parsed.model.mode : null }
      : null,
    invalidJson: parsed.status === 'invalid_json',
    error: parsed.error && typeof parsed.error === 'object'
      ? { code: String(parsed.error.code || 'AI_ERROR'), message: String(parsed.error.message || '') }
      : null,
    note: null,
  };
}

// Sends a file (already validated + resolved to a safe temp path by the route)
// to the extraction service. Resolves with an envelope; never rejects.
//
// `filePath` must live under `allowedRoot` — the one field that decides which
// bytes are read is re-checked here even though the route already placed the
// file there.
async function extractCertificate({ filePath, fileType, requestId, allowedRoot } = {}) {
  if (String(process.env.AI_SERVICE_DISABLED).toLowerCase() === 'true') {
    return unavailableExtraction('AI_DISABLED', 'AI extraction is disabled in this environment.');
  }
  if (typeof filePath !== 'string' || !filePath) {
    return unavailableExtraction('AI_FILE_UNAVAILABLE', 'No readable file was available for extraction.');
  }
  const resolved = path.resolve(filePath);
  if (allowedRoot) {
    const root = path.resolve(allowedRoot);
    if (resolved !== root && !resolved.startsWith(root + path.sep)) {
      return unavailableExtraction('AI_PATH_REJECTED', 'The file path was outside the permitted directory; extraction was refused.');
    }
  }
  if (!fs.existsSync(resolved)) {
    return unavailableExtraction('AI_FILE_UNAVAILABLE', 'The file could not be found on disk.');
  }

  let buffer;
  try {
    buffer = fs.readFileSync(resolved);
  } catch (_err) {
    return unavailableExtraction('AI_FILE_UNAVAILABLE', 'The file could not be read.');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs());
  try {
    const form = new FormData();
    // Node 18+ global Blob/FormData (undici). Filename carries the extension so
    // the service can branch on PDF vs image.
    const ext = (fileType || path.extname(resolved).replace('.', '') || 'bin').toLowerCase();
    form.append('file', new Blob([buffer]), `upload.${ext}`);
    if (requestId) form.append('request_id', String(requestId));
    if (process.env.HF_MODEL_NAME) form.append('model_name', String(process.env.HF_MODEL_NAME));

    const res = await fetch(`${serviceUrl()}/extract`, {
      method: 'POST',
      body: form,
      signal: controller.signal,
    });

    if (!res.ok) {
      return unavailableExtraction('AI_HTTP_ERROR', `The extraction service returned HTTP ${res.status}.`);
    }

    let parsed;
    try {
      parsed = await res.json();
    } catch (_err) {
      return { ...unavailableExtraction('AI_MALFORMED', 'The extraction service returned output that was not valid JSON.'), invalidJson: true };
    }
    return sanitiseExtraction(parsed);
  } catch (err) {
    if (err && err.name === 'AbortError') {
      return unavailableExtraction('AI_TIMEOUT', `The extraction service did not respond within ${timeoutMs()}ms.`);
    }
    return unavailableExtraction('AI_UNAVAILABLE', 'The extraction service could not be reached; the authoritative checks are unaffected.');
  } finally {
    clearTimeout(timer);
  }
}

export {
  extractCertificate,
  sanitiseExtraction,
  unavailableExtraction,
  confidenceThreshold,
  serviceUrl,
  ALLOWED_FIELDS,
  FORBIDDEN_KEYS,
  KEY_EXTRACTION_FIELDS,
};
