// Bridge to the Python ML analyser (ml/analyze.py).
//
// A short-lived child process over JSON stdin/stdout — no HTTP listener, no
// port, no daemon. That is deliberate and mirrors server/ocr.cjs:
//
//   * Nothing new is exposed on the network. A model server would be a second,
//     unauthenticated surface beside an Express app whose authorization was
//     hardened at length; a child process inherits this one's trust boundary
//     instead of creating another.
//   * A wedged or memory-hungry model dies with its process.
//   * Untrusted files get parsed by large C/C++ libraries (Pillow, OpenCV).
//     Process isolation means a crash there cannot take the API down.
//
// SECURITY POSTURE
// ----------------
// Node remains the security boundary. This module never decides anything: it
// asks a question and returns an advisory answer, and every failure mode
// returns a well-formed "no signal" envelope rather than throwing. It is
// called only AFTER authorization has already passed in
// server/certificateAccess.cjs, and it is handed a path that
// resolveSafeFilePath() produced — never a client-supplied one.
//
// The analyser can never report integrity, validity, revocation, authorization
// or ledger state. Python's contract layer refuses to build such a response,
// and `sanitiseEnvelope` below drops any of those keys a future change might
// introduce, so the guarantee holds on both sides of the boundary.
//
// MISSING IS NOT ZERO
// -------------------
// Every fallback returns null scores and risk_level UNKNOWN. A score of 0
// would read as "we checked and it looks clean"; UNKNOWN with null scores
// reads as "we have no signal", which is the truth when the model did not run.

import { spawn } from 'child_process';
import fs from 'fs';
import path from 'path';

const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..');
const ML_DIR = path.join(REPO_ROOT, 'ml');
const ANALYZE_SCRIPT = path.join(ML_DIR, 'analyze.py');
const UPLOADS_ROOT = path.resolve(REPO_ROOT, 'uploads');

// The analyser decodes images and runs a gradient-boosted model. Bounded for
// the same reason OCR is: an unbounded child is a denial-of-service waiting
// for the wrong input file.
const ML_TIMEOUT_MS = 20 * 1000;

// Anything larger than this on stdout is not a response envelope; it is a
// runaway process, and reading it into memory is the failure it would cause.
const MAX_STDOUT_BYTES = 4 * 1024 * 1024;

// Keys the advisory layer may never emit. Python's contract.py refuses to
// build a response containing these; this is the same list enforced again on
// the Node side, because a guarantee that lives in only one process is a
// guarantee that survives exactly one refactor.
const FORBIDDEN_KEYS = new Set([
  'verified', 'valid', 'is_valid', 'authentic', 'integrity',
  'sha256', 'sha256_hash', 'hash_match', 'fingerprint',
  'revoked', 'revoked_at', 'revocation', 'status', 'certificate_status',
  'authorized', 'permission', 'permissions', 'access', 'role',
  'blockchain', 'blockchain_status', 'qr_token',
]);

const RISK_LEVELS = new Set(['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH']);
const MODEL_STATUSES = new Set(['ready', 'unavailable', 'degraded', 'error']);

// Where the interpreter lives. The project venv is preferred because that is
// where xgboost/torch/opencv are installed; a bare `python` almost certainly
// cannot import them and would report "unavailable" for the wrong reason.
function resolvePython() {
  const override = process.env.SECURECERTIFY_ML_PYTHON;
  if (override && fs.existsSync(override)) return override;

  const candidates = process.platform === 'win32'
    ? [path.join(ML_DIR, '.venv', 'Scripts', 'python.exe')]
    : [path.join(ML_DIR, '.venv', 'bin', 'python')];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

// The honest "we have no signal" answer. Never zero scores.
function unavailableEnvelope(code, message, requestId, durationMs) {
  return {
    schema_version: '1.0',
    request_id: requestId || null,
    model_status: 'unavailable',
    advisory: true,
    authoritative: false,
    risk_level: 'UNKNOWN',
    scores: { fraud_probability: null, anomaly_score: null, confidence: null },
    indicators: [],
    model: null,
    error: { code, message, recoverable: code !== 'ML_DISABLED' },
    generated_at: new Date().toISOString(),
    duration_ms: typeof durationMs === 'number' ? durationMs : 0,
    disclaimer:
      'Automated, advisory analysis only. It does not verify authenticity, '
      + 'integrity, or validity, and must not be treated as proof of fraud. '
      + 'SHA-256 fingerprinting, the ledger record, revocation state and access '
      + 'authorization remain the only authoritative checks.',
  };
}

// Accept a parsed envelope only if it is shaped like one AND carries nothing
// authoritative. A malformed or overreaching response is discarded entirely
// rather than partially trusted.
function sanitiseEnvelope(parsed, requestId, durationMs) {
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return unavailableEnvelope('ML_MALFORMED_RESPONSE',
      'The analyser returned a response that could not be interpreted.',
      requestId, durationMs);
  }

  for (const key of Object.keys(parsed)) {
    if (FORBIDDEN_KEYS.has(key)) {
      return unavailableEnvelope('ML_CONTRACT_VIOLATION',
        'The analyser returned a field it is not permitted to report; the result was discarded.',
        requestId, durationMs);
    }
  }

  if (parsed.advisory !== true || parsed.authoritative !== false) {
    return unavailableEnvelope('ML_CONTRACT_VIOLATION',
      'The analyser did not mark its result advisory; the result was discarded.',
      requestId, durationMs);
  }
  if (!RISK_LEVELS.has(parsed.risk_level) || !MODEL_STATUSES.has(parsed.model_status)) {
    return unavailableEnvelope('ML_MALFORMED_RESPONSE',
      'The analyser returned an unrecognised risk level or model status.',
      requestId, durationMs);
  }

  const scores = parsed.scores && typeof parsed.scores === 'object' ? parsed.scores : {};
  const numeric = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : null);
  const normalised = {
    fraud_probability: numeric(scores.fraud_probability),
    anomaly_score: numeric(scores.anomaly_score),
    confidence: numeric(scores.confidence),
  };

  // A score without a model is a fabricated score — the same invariant
  // contract.py enforces, re-checked here.
  if ((parsed.model_status === 'unavailable' || parsed.model_status === 'error')
      && Object.values(normalised).some((v) => v !== null)) {
    return unavailableEnvelope('ML_CONTRACT_VIOLATION',
      'The analyser reported scores without a loaded model; the result was discarded.',
      requestId, durationMs);
  }

  return {
    schema_version: parsed.schema_version || '1.0',
    request_id: parsed.request_id || requestId || null,
    model_status: parsed.model_status,
    advisory: true,
    authoritative: false,
    risk_level: parsed.risk_level,
    scores: normalised,
    indicators: Array.isArray(parsed.indicators) ? parsed.indicators : [],
    model: parsed.model && typeof parsed.model === 'object' ? parsed.model : null,
    error: parsed.error && typeof parsed.error === 'object' ? parsed.error : null,
    generated_at: parsed.generated_at || new Date().toISOString(),
    duration_ms: typeof parsed.duration_ms === 'number' ? parsed.duration_ms : durationMs,
    disclaimer: typeof parsed.disclaimer === 'string' ? parsed.disclaimer : undefined,
  };
}

// Runs the analyser. Resolves with an envelope; never rejects, never throws.
//
// `filePath` must already have come from resolveSafeFilePath(). It is checked
// again for containment here because a path is the one field that decides
// which bytes get opened, and Python re-checks it a third time — three cheap
// checks on the only value that can reach the filesystem.
async function analyzeWithModel({ certificate, filePath, ocrStatus, ocrData, ownerFullName, ownerStudentUid, requestId, timeoutMs } = {}) {
  const started = Date.now();
  const elapsed = () => Date.now() - started;

  if (process.env.SECURECERTIFY_ML_DISABLED === 'true') {
    return unavailableEnvelope('ML_DISABLED',
      'Machine-learning analysis is disabled in this environment.',
      requestId, elapsed());
  }

  const python = resolvePython();
  if (!python || !fs.existsSync(ANALYZE_SCRIPT)) {
    return unavailableEnvelope('ML_UNAVAILABLE',
      'The machine-learning analyser is not installed in this environment; the rule-based checks are unaffected.',
      requestId, elapsed());
  }

  if (typeof filePath !== 'string' || !filePath) {
    return unavailableEnvelope('ML_FILE_UNAVAILABLE',
      'No readable certificate file was available for analysis.',
      requestId, elapsed());
  }
  const resolved = path.resolve(filePath);
  if (resolved !== UPLOADS_ROOT && !resolved.startsWith(UPLOADS_ROOT + path.sep)) {
    return unavailableEnvelope('ML_PATH_REJECTED',
      'The certificate file path was outside the permitted uploads directory; analysis was refused.',
      requestId, elapsed());
  }
  if (!fs.existsSync(resolved)) {
    return unavailableEnvelope('ML_FILE_UNAVAILABLE',
      'The certificate file could not be found on disk.',
      requestId, elapsed());
  }

  // Exactly the fields the analyser's request contract allows. `certificate.id`
  // travels as a correlation identifier and is refused as a feature by the
  // extractor's allow-list; nothing authoritative is sent at all — no hash, no
  // status, no revocation state, no QR token, no provider identity.
  const payload = {
    schema_version: '1.0',
    request_id: requestId || null,
    certificate: {
      id: certificate?.id || null,
      file_type: certificate?.file_type || null,
      certificate_name: certificate?.certificate_name || null,
      issued_at: certificate?.issued_at || null,
    },
    file: { path: resolved },
    ocr: { status: ocrStatus || null, data: ocrData || null },
    context: {
      owner_full_name: ownerFullName || null,
      owner_student_uid: ownerStudentUid || null,
    },
    options: { timeout_ms: timeoutMs || ML_TIMEOUT_MS },
  };

  return new Promise((resolve) => {
    let settled = false;
    const finish = (envelope) => {
      if (settled) return;
      settled = true;
      resolve(envelope);
    };

    let child;
    try {
      child = spawn(python, [ANALYZE_SCRIPT], {
        cwd: ML_DIR,
        stdio: ['pipe', 'pipe', 'pipe'],
        env: {
          ...process.env,
          // Python re-checks containment against this root.
          SECURECERTIFY_ML_FILE_ROOT: UPLOADS_ROOT,
          PYTHONIOENCODING: 'utf-8',
        },
      });
    } catch (err) {
      return finish(unavailableEnvelope('ML_SPAWN_FAILED',
        'The machine-learning analyser could not be started.',
        requestId, elapsed()));
    }

    let stdout = '';
    let stderr = '';
    let overflowed = false;

    const timer = setTimeout(() => {
      // Kill first, report second: a wedged child must not outlive the request.
      try { child.kill('SIGKILL'); } catch (_err) { /* already gone */ }
      finish(unavailableEnvelope('ML_TIMEOUT',
        `Machine-learning analysis exceeded ${timeoutMs || ML_TIMEOUT_MS}ms and was stopped.`,
        requestId, elapsed()));
    }, timeoutMs || ML_TIMEOUT_MS);

    child.stdout.on('data', (chunk) => {
      if (overflowed) return;
      stdout += chunk;
      if (stdout.length > MAX_STDOUT_BYTES) {
        overflowed = true;
        stdout = '';
        try { child.kill('SIGKILL'); } catch (_err) { /* already gone */ }
      }
    });
    child.stderr.on('data', (chunk) => {
      if (stderr.length < 8192) stderr += chunk;
    });

    child.on('error', () => {
      clearTimeout(timer);
      finish(unavailableEnvelope('ML_SPAWN_FAILED',
        'The machine-learning analyser could not be started.',
        requestId, elapsed()));
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (settled) return;

      if (overflowed) {
        return finish(unavailableEnvelope('ML_MALFORMED_RESPONSE',
          'The analyser produced an unexpectedly large response; it was discarded.',
          requestId, elapsed()));
      }
      if (code !== 0) {
        // Exit 2 is "stdin was not valid JSON"; anything else is a crash.
        return finish(unavailableEnvelope('ML_FAILED',
          'Machine-learning analysis did not complete; the rule-based checks are unaffected.',
          requestId, elapsed()));
      }

      let parsed;
      try {
        parsed = JSON.parse(stdout);
      } catch (_err) {
        return finish(unavailableEnvelope('ML_MALFORMED_RESPONSE',
          'The analyser returned output that was not valid JSON.',
          requestId, elapsed()));
      }
      finish(sanitiseEnvelope(parsed, requestId, elapsed()));
    });

    try {
      child.stdin.on('error', () => { /* closed early; `close` reports it */ });
      child.stdin.write(JSON.stringify(payload));
      child.stdin.end();
    } catch (_err) {
      clearTimeout(timer);
      try { child.kill('SIGKILL'); } catch (_e) { /* already gone */ }
      finish(unavailableEnvelope('ML_SPAWN_FAILED',
        'The machine-learning analyser could not be given its input.',
        requestId, elapsed()));
    }
  });
}

export {
  analyzeWithModel,
  unavailableEnvelope,
  sanitiseEnvelope,
  resolvePython,
  ML_TIMEOUT_MS,
  FORBIDDEN_KEYS,
};
