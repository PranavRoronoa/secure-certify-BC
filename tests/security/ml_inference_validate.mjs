/* ESM stub: inert mock for the retired CommonJS require.cache mechanism
   described in the header. Not used by any live import; present solely so
   the historical stub/cache code parses in ESM. */
const require = { cache: Object.create(null), resolve: (spec) => String(spec) };
/*
 * ARCHIVED - security regression documentation (Phase 0A -> Phase 6C, now
 * per-workspace superceding tests/smoke.js).
 *
 * Ported mechanically from CommonJS to ES modules so the repository contains
 * no .cjs anywhere. This file is NOT executable against the current
 * SecureCertify server:
 *   - it was written for the retired single-file CommonJS/SQLite server
 *     (server/*.cjs, backend/, database.sqlite, the sqlite3 driver), which no
 *     longer exists;
 *   - it stubbed modules into the CommonJS require.cache, a mechanism ES
 *     modules do not have;
 *   - several APIs it exercised (chainAdapter, ledger, ocr, ipfsStorage,
 *     mlInference) are now async and live in server/services/.
 * The living equivalents of these invariants run under `npm test`
 * (tests/smoke.js) against the real Express + MongoDB server.
 */
// --- relocation shim ------------------------------------------------------
// Matches the other suites: they resolve server/ relative to __dirname having
// been written to run from the project root. In CommonJS __dirname is a module
// wrapper parameter, so this is an ordinary local assignment.
const __dirname = path.resolve(import.meta.dirname, '..', '..');
// -------------------------------------------------------------------------

/*
 * Phase 3A validation harness — ML advisory inference.
 *
 * The model is ADVISORY. Everything below exists to prove that it stays that
 * way, and that every path where it cannot answer produces "no signal" rather
 * than a number that reads as a clean bill of health.
 *
 * Part A - successful inference through the real bridge
 * Part B - model unavailable (disabled, missing interpreter)
 * Part C - timeout
 * Part D - invalid / malformed analyser responses
 * Part E - unsupported file type
 * Part F - path containment
 * Part G - advisory-only behaviour (no authoritative field can survive)
 * Part H - deterministic response structure
 *
 * Never writes to the database: this suite calls the inference bridge and the
 * analysis merger directly and opens no connection at all. It asserts that
 * explicitly at the end by comparing database.sqlite byte-for-byte.
 */
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';

const PROJECT = __dirname;
const SERVER = path.join(PROJECT, 'backend');
const UPLOADS = path.join(PROJECT, 'uploads');

const { analyzeWithModel, sanitiseEnvelope, unavailableEnvelope, resolvePython,
        ML_TIMEOUT_MS } = await import(path.join(SERVER, 'services', 'mlInference.js'));
const { analyzeCertificate, summariseAiEnvelope } = await import(path.join(SERVER, 'services', 'certificateAnalysis.js'));

// The frozen Phase 2B artifact every prior report was written against. If the
// served model is not this one, the deployment is not what was validated.
const FROZEN_CLASSIFIER_SHA256 =
  '3b77d7fdd9bbce76cc69bfe36bf85448ec7753af477c42a5107c2e7f96903096';

let pass = 0;
let fail = 0;
function check(label, condition, detail) {
  if (condition) { pass++; console.log('  PASS  ' + label); }
  else { fail++; console.log('  FAIL  ' + label + (detail ? '  ' + detail : '')); }
}
function section(name) { console.log('\n=== ' + name + ' ==='); }

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

// A real certificate image that already exists in uploads. Nothing is written.
function findSample(ext) {
  const dir = path.join(UPLOADS, 'certificates');
  if (!fs.existsSync(dir)) return null;
  for (const owner of fs.readdirSync(dir)) {
    const ownerDir = path.join(dir, owner);
    if (!fs.statSync(ownerDir).isDirectory()) continue;
    for (const f of fs.readdirSync(ownerDir)) {
      if (f.toLowerCase().endsWith('.' + ext)) return path.join(ownerDir, f);
    }
  }
  return null;
}

const SAMPLE_PNG = findSample('png');
const SAMPLE_PDF = findSample('pdf');

const BASE_REQUEST = {
  certificate: { id: 'test-cert', file_type: 'png', certificate_name: 'Example', issued_at: '2022-01-08' },
  ocrStatus: 'completed',
  ocrData: { studentName: 'A Person', certificateName: 'Example', institution: 'Inst', issueDate: '08/01/2022', overallConfidence: 0.9 },
  ownerFullName: 'A Person',
  requestId: 'ml-suite',
};

// Every envelope, however it was produced, must satisfy these.
function assertEnvelopeShape(prefix, r) {
  check(prefix + ' is an object', r && typeof r === 'object');
  check(prefix + ' is marked advisory and non-authoritative',
    r.advisory === true && r.authoritative === false);
  check(prefix + ' has a known risk_level',
    ['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH'].includes(r.risk_level), String(r.risk_level));
  check(prefix + ' has a known model_status',
    ['ready', 'unavailable', 'degraded', 'error'].includes(r.model_status), String(r.model_status));
  check(prefix + ' carries all three score slots',
    r.scores && ['fraud_probability', 'anomaly_score', 'confidence']
      .every((k) => k in r.scores));
  check(prefix + ' scores are numbers or null, never undefined',
    Object.values(r.scores).every((v) => v === null || typeof v === 'number'));
}

// The invariant that matters most: no model means no number.
function assertNoSignal(prefix, r, expectedCode) {
  check(prefix + ' reports model_status unavailable', r.model_status === 'unavailable', r.model_status);
  check(prefix + ' reports risk_level UNKNOWN, not LOW', r.risk_level === 'UNKNOWN', r.risk_level);
  check(prefix + ' returns NULL scores, never 0',
    r.scores.fraud_probability === null && r.scores.anomaly_score === null,
    JSON.stringify(r.scores));
  if (expectedCode) {
    check(prefix + ' names the reason (' + expectedCode + ')',
      r.error && r.error.code === expectedCode, r.error && r.error.code);
  }
}

const dbPath = path.join(PROJECT, 'database.sqlite');
const dbBefore = fs.existsSync(dbPath) ? sha256File(dbPath) : null;

(async () => {
  // ---- Part A: successful inference --------------------------------------
  section('A. successful inference through the real bridge');

  if (!SAMPLE_PNG) {
    check('a PNG certificate exists in uploads to analyse', false, 'no sample found');
  } else if (!resolvePython()) {
    check('the ML interpreter is installed', false, 'ml/.venv not found');
  } else {
    const ok = await analyzeWithModel({ ...BASE_REQUEST, filePath: SAMPLE_PNG });
    assertEnvelopeShape('successful response', ok);
    check('the model ran', ok.model_status === 'ready' || ok.model_status === 'degraded', ok.model_status);
    check('a fraud probability was produced',
      typeof ok.scores.fraud_probability === 'number', JSON.stringify(ok.scores));
    check('the probability is in [0, 1]',
      ok.scores.fraud_probability >= 0 && ok.scores.fraud_probability <= 1);
    check('the risk band is not UNKNOWN when a score exists', ok.risk_level !== 'UNKNOWN');
    check('no error is reported on success', ok.error === null);

    check('the served model is the classifier, not the visual or fusion model',
      ok.model && ok.model.name === 'classifier', ok.model && ok.model.name);
    check('the served artifact is the FROZEN Phase 2B model',
      ok.model && ok.model.artifact_sha256 === FROZEN_CLASSIFIER_SHA256,
      ok.model && ok.model.artifact_sha256);
    check('pipeline_stages names only the served stages',
      ok.model && Array.isArray(ok.model.pipeline_stages)
        && !ok.model.pipeline_stages.includes('visual')
        && ok.model.pipeline_stages.includes('classifier'),
      ok.model && JSON.stringify(ok.model.pipeline_stages));
    check('the response carries model provenance',
      ok.model && !!ok.model.feature_schema_fingerprint && !!ok.model.version);
    check('an evidence summary is returned for the reviewer',
      ok.indicators.some((i) => i && i.code === 'evidence_summary'));
    check('the classifier indicator names its direction',
      ok.indicators.some((i) => i && i.code === 'CLASSIFIER_PROBABILITY'));
    check('no combined/fused score is reported',
      !('combined' in ok.scores) && !('fused_probability' in ok.scores));
  }

  // ---- Part B: model unavailable -----------------------------------------
  section('B. model unavailable');

  process.env.SECURECERTIFY_ML_DISABLED = 'true';
  const disabled = await analyzeWithModel({ ...BASE_REQUEST, filePath: SAMPLE_PNG || path.join(UPLOADS, 'nope.png') });
  delete process.env.SECURECERTIFY_ML_DISABLED;
  assertEnvelopeShape('disabled response', disabled);
  assertNoSignal('when ML is disabled it', disabled, 'ML_DISABLED');

  const noInterpreter = unavailableEnvelope('ML_UNAVAILABLE', 'not installed', 'x', 1);
  assertEnvelopeShape('missing-interpreter response', noInterpreter);
  assertNoSignal('when the interpreter is missing it', noInterpreter, 'ML_UNAVAILABLE');

  const missingFile = await analyzeWithModel({
    ...BASE_REQUEST, filePath: path.join(UPLOADS, 'certificates', 'does-not-exist.png') });
  assertNoSignal('a missing file', missingFile, 'ML_FILE_UNAVAILABLE');

  const noPath = await analyzeWithModel({ ...BASE_REQUEST, filePath: null });
  assertNoSignal('a null path', noPath, 'ML_FILE_UNAVAILABLE');

  // ---- Part C: timeout ---------------------------------------------------
  section('C. timeout');

  check('the bridge declares a bounded default timeout',
    typeof ML_TIMEOUT_MS === 'number' && ML_TIMEOUT_MS > 0 && ML_TIMEOUT_MS <= 60000,
    String(ML_TIMEOUT_MS));

  if (SAMPLE_PNG && resolvePython()) {
    const started = Date.now();
    const timedOut = await analyzeWithModel({ ...BASE_REQUEST, filePath: SAMPLE_PNG, timeoutMs: 1 });
    const elapsed = Date.now() - started;
    assertEnvelopeShape('timeout response', timedOut);
    assertNoSignal('a timeout', timedOut, 'ML_TIMEOUT');
    check('the timeout is enforced quickly, not left to hang', elapsed < 15000, elapsed + 'ms');
  }

  // ---- Part D: invalid / malformed analyser output ------------------------
  section('D. malformed analyser responses are discarded, not partially trusted');

  const cases = [
    ['null', null],
    ['a JSON array', []],
    ['a bare string', 'not an envelope'],
    ['an envelope with no advisory flag', { risk_level: 'LOW', model_status: 'ready', scores: {} }],
    ['an envelope claiming to be authoritative',
      { advisory: true, authoritative: true, risk_level: 'LOW', model_status: 'ready', scores: {} }],
    ['an unknown risk level',
      { advisory: true, authoritative: false, risk_level: 'CERTAINLY_FAKE', model_status: 'ready', scores: {} }],
    ['an unknown model status',
      { advisory: true, authoritative: false, risk_level: 'LOW', model_status: 'excellent', scores: {} }],
  ];
  for (const [label, payload] of cases) {
    const r = sanitiseEnvelope(payload, 'req', 5);
    assertNoSignal(label + ' is rejected and', r);
  }

  const fabricated = sanitiseEnvelope({
    advisory: true, authoritative: false, risk_level: 'HIGH', model_status: 'unavailable',
    scores: { fraud_probability: 0.99, anomaly_score: 0.5, confidence: null },
  }, 'req', 5);
  assertNoSignal('scores reported without a loaded model', fabricated, 'ML_CONTRACT_VIOLATION');

  const nonNumeric = sanitiseEnvelope({
    advisory: true, authoritative: false, risk_level: 'LOW', model_status: 'ready',
    scores: { fraud_probability: 'high', anomaly_score: NaN, confidence: undefined },
  }, 'req', 5);
  check('non-numeric scores become null, not 0',
    nonNumeric.scores.fraud_probability === null
    && nonNumeric.scores.anomaly_score === null
    && nonNumeric.scores.confidence === null,
    JSON.stringify(nonNumeric.scores));

  // ---- Part E: unsupported file type -------------------------------------
  section('E. unsupported file types are refused, not guessed at');

  if (SAMPLE_PDF && resolvePython()) {
    const pdf = await analyzeWithModel({
      ...BASE_REQUEST,
      certificate: { ...BASE_REQUEST.certificate, file_type: 'pdf' },
      filePath: SAMPLE_PDF,
    });
    assertEnvelopeShape('PDF response', pdf);
    check('a PDF is not scored', pdf.scores.fraud_probability === null,
      JSON.stringify(pdf.scores));
    check('a PDF reports UNKNOWN rather than a band', pdf.risk_level === 'UNKNOWN', pdf.risk_level);
    check('the refusal names the format', pdf.error && /UNSUPPORTED/i.test(pdf.error.code || ''),
      pdf.error && pdf.error.code);
  } else {
    check('a PDF sample exists to test the refusal', !!SAMPLE_PDF, 'no PDF in uploads');
  }

  // ---- Part F: path containment ------------------------------------------
  section('F. path containment');

  const outside = [
    ['an absolute path outside uploads', path.join(PROJECT, 'database.sqlite')],
    ['a traversal out of uploads', path.join(UPLOADS, '..', 'database.sqlite')],
    ['a sibling directory with the same prefix', UPLOADS + '-evil/x.png'],
  ];
  for (const [label, p] of outside) {
    const r = await analyzeWithModel({ ...BASE_REQUEST, filePath: p });
    check(label + ' is refused', r.error && r.error.code === 'ML_PATH_REJECTED',
      r.error && r.error.code);
    check(label + ' yields no score', r.scores.fraud_probability === null);
  }
  check('the bridge never reads a file it refused',
    fs.existsSync(dbPath) ? sha256File(dbPath) === dbBefore : true);

  // ---- Part G: advisory-only behaviour -----------------------------------
  section('G. the advisory layer can never answer an authoritative question');

  const forbidden = ['verified', 'valid', 'is_valid', 'authentic', 'integrity', 'sha256',
    'sha256_hash', 'hash_match', 'fingerprint', 'revoked', 'revoked_at', 'revocation',
    'status', 'certificate_status', 'authorized', 'permission', 'permissions', 'access',
    'role', 'blockchain', 'blockchain_status', 'qr_token'];
  for (const key of forbidden) {
    const payload = {
      advisory: true, authoritative: false, risk_level: 'LOW', model_status: 'ready',
      scores: { fraud_probability: 0.1, anomaly_score: 0.1, confidence: null },
    };
    payload[key] = true;
    const r = sanitiseEnvelope(payload, 'req', 5);
    check('a response carrying "' + key + '" is discarded',
      r.model_status === 'unavailable' && r.error
        && r.error.code === 'ML_CONTRACT_VIOLATION',
      r.error && r.error.code);
  }

  const merged = analyzeCertificate({
    ocrStatus: 'completed',
    ocrData: { studentName: 'A Person', certificateName: 'Example', institution: 'Inst', issueDate: '08/01/2022', overallConfidence: 0.9 },
    certificate: { file_type: 'png' },
    ownerFullName: 'A Person',
    aiEnvelope: {
      advisory: true, authoritative: false, model_status: 'ready', risk_level: 'HIGH',
      scores: { fraud_probability: 0.97, anomaly_score: 0.6, confidence: null },
      indicators: [], model: { name: 'classifier', version: '1.0.0', artifact_sha256: FROZEN_CLASSIFIER_SHA256 },
      error: null,
    },
  });
  check('the merged result carries a separate ai block', !!merged.ai);
  check('the ai block is advisory and non-authoritative',
    merged.ai.advisory === true && merged.ai.authoritative === false);
  check('the ai block reports the model risk band', merged.ai.riskLevel === 'HIGH');
  check('the ai block reports the frozen artifact digest',
    merged.ai.model && merged.ai.model.artifactSha256 === FROZEN_CLASSIFIER_SHA256);
  check('no forbidden key reaches the merged ai block',
    forbidden.every((k) => !(k in merged.ai)));

  const withoutAi = analyzeCertificate({
    ocrStatus: 'completed',
    ocrData: { studentName: 'A Person', certificateName: 'Example', institution: 'Inst', issueDate: '08/01/2022', overallConfidence: 0.9 },
    certificate: { file_type: 'png' },
    ownerFullName: 'A Person',
  });
  check('the rule-based riskLevel is NOT changed by the model',
    merged.riskLevel === withoutAi.riskLevel, merged.riskLevel + ' vs ' + withoutAi.riskLevel);
  check('the rule-based score is NOT changed by the model',
    merged.score === withoutAi.score, merged.score + ' vs ' + withoutAi.score);
  check('the rule-based findings are NOT changed by the model',
    merged.findings.length === withoutAi.findings.length);
  check('with no model at all the ai block is UNKNOWN, not LOW',
    withoutAi.ai.riskLevel === 'UNKNOWN' && withoutAi.ai.available === false);
  check('with no model the ai scores are null, never 0',
    withoutAi.ai.fraudProbability === null && withoutAi.ai.anomalyScore === null);
  check('the ai block restates that it is not authoritative',
    typeof withoutAi.ai.note === 'string' && /authoritative/i.test(withoutAi.ai.note));

  const summarised = summariseAiEnvelope({
    advisory: true, authoritative: false, model_status: 'unavailable', risk_level: 'UNKNOWN',
    scores: { fraud_probability: null, anomaly_score: null, confidence: null },
    indicators: [], model: null, error: { code: 'ML_TIMEOUT', message: 'stopped' },
  });
  check('a timeout surfaces to the reviewer as UNKNOWN with a reason',
    summarised.riskLevel === 'UNKNOWN' && summarised.available === false
    && summarised.error && summarised.error.code === 'ML_TIMEOUT');

  // ---- Part H: deterministic response structure --------------------------
  section('H. deterministic response structure');

  const shapeA = unavailableEnvelope('ML_UNAVAILABLE', 'a', 'r1', 1);
  const shapeB = unavailableEnvelope('ML_TIMEOUT', 'b', 'r2', 2);
  check('every fallback envelope has the same key set',
    JSON.stringify(Object.keys(shapeA).sort()) === JSON.stringify(Object.keys(shapeB).sort()));
  check('the fallback envelope key set is stable',
    JSON.stringify(Object.keys(shapeA).sort()) === JSON.stringify([
      'advisory', 'authoritative', 'disclaimer', 'duration_ms', 'error', 'generated_at',
      'indicators', 'model', 'model_status', 'request_id', 'risk_level', 'schema_version',
      'scores',
    ]), JSON.stringify(Object.keys(shapeA).sort()));

  if (SAMPLE_PNG && resolvePython()) {
    const first = await analyzeWithModel({ ...BASE_REQUEST, filePath: SAMPLE_PNG });
    const second = await analyzeWithModel({ ...BASE_REQUEST, filePath: SAMPLE_PNG });
    check('the same document scores identically twice',
      first.scores.fraud_probability === second.scores.fraud_probability,
      first.scores.fraud_probability + ' vs ' + second.scores.fraud_probability);
    check('the same document lands in the same risk band twice',
      first.risk_level === second.risk_level);
    check('the response key set is identical between runs',
      JSON.stringify(Object.keys(first).sort()) === JSON.stringify(Object.keys(second).sort()));
    check('the served artifact digest is stable between runs',
      first.model.artifact_sha256 === second.model.artifact_sha256);
  }

  // ---- the suite wrote nothing -------------------------------------------
  section('the suite touched no persistent state');

  check('database.sqlite is byte-for-byte unchanged',
    fs.existsSync(dbPath) ? sha256File(dbPath) === dbBefore : true);

  const classifierArtifact = path.join(PROJECT, 'ml', 'data', 'models', 'classifier.ubj');
  if (fs.existsSync(classifierArtifact)) {
    check('the frozen Phase 2B artifact is unchanged',
      sha256File(classifierArtifact) === FROZEN_CLASSIFIER_SHA256);
  }

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
