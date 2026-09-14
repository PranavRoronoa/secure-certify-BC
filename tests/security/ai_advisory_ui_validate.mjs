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
 * Phase 6C validation harness — the advisory ML block in the analysis UI.
 *
 * The backend already reports the model's opinion as a SEPARATE `ai` object
 * beside the rule-based verdict (server/certificateAnalysis.cjs). This suite
 * proves the frontend renders that object faithfully and cannot turn an
 * advisory signal into a verdict.
 *
 * It renders the REAL component against the REAL summariser output — the panel
 * is compiled with esbuild (already a vite dependency; nothing new is
 * installed) and rendered with react-dom/server. No hand-written `ai` shapes:
 * every envelope below goes through summariseAiEnvelope() first, so a change
 * to the server's allow-list breaks this suite instead of silently drifting
 * away from it.
 *
 * Part A - the four model states plus an unrecognised one
 * Part B - missing is not zero
 * Part C - the two analysis layers stay distinguishable
 * Part D - advisory meaning is preserved
 * Part E - nothing sensitive reaches the DOM
 * Part F - the TypeScript type matches what the server actually returns
 *
 * Writes nothing: no database connection is opened and the compiled bundle is
 * evaluated from memory, so no file is created anywhere.
 */
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';

const PROJECT = __dirname;
const SERVER = path.join(PROJECT, 'backend');
const SRC = path.join(PROJECT, 'frontend', 'src');

const { summariseAiEnvelope, analyzeCertificate } = await import(path.join(SERVER, 'services', 'certificateAnalysis.js'));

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

const dbPath = path.join(PROJECT, 'database.sqlite');
const dbBefore = fs.existsSync(dbPath) ? sha256File(dbPath) : null;

// --- compile the panel ----------------------------------------------------
// esbuild resolves "@/..." the way vite.config.ts does. Bundling the real
// component rather than a copy of it is the whole point: a test written
// against a transcription of the JSX would keep passing after the real file
// changed.
//
// The bundle is compiled in memory and evaluated through a Module whose
// resolution paths point at the project, so react/react-dom stay external
// (one copy, the project's) and NOTHING is written to disk anywhere.
import Module from 'module';

import esbuild from 'esbuild';
const built = esbuild.buildSync({
  entryPoints: [path.join(SRC, 'components', 'AiAdvisoryPanel.tsx')],
  bundle: true,
  write: false,
  format: 'cjs',
  platform: 'node',
  jsx: 'automatic',
  alias: { '@': SRC },
  external: ['react', 'react-dom', 'react/jsx-runtime'],
  logLevel: 'silent',
});

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

const panelFilename = path.join(SRC, 'components', 'AiAdvisoryPanel.bundle.cjs');
const panelModule = new Module(panelFilename, null);
panelModule.filename = panelFilename;
panelModule.paths = Module._nodeModulePaths(path.dirname(panelFilename));
panelModule._compile(built.outputFiles[0].text, panelFilename);
const { AiAdvisoryPanel } = panelModule.exports;

function render(ai) {
  return renderToStaticMarkup(React.createElement(AiAdvisoryPanel, { ai }));
}

// Visible text only, with entities decoded — the assertions should describe
// what a reviewer reads, not what the class attributes happen to say.
function text(html) {
  return html
    .replace(/<[^>]*>/g, ' ')
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&')
    .replace(/&mdash;/g, '—')
    .replace(/\s+/g, ' ')
    .trim();
}

// --- envelopes ------------------------------------------------------------
// Shaped exactly as ml/analyze.py emits them, then passed through the server's
// own summariser. Nothing below is hand-written frontend data.
const READY_ENVELOPE = {
  schema_version: '1.0',
  model_status: 'ready',
  advisory: true,
  authoritative: false,
  risk_level: 'HIGH',
  scores: { fraud_probability: 0.87, anomaly_score: -0.4231, confidence: null },
  indicators: [
    { code: 'CLASSIFIER_SCORE', severity: 'HIGH', message: 'Classifier probability.' },
    {
      code: 'evidence_summary',
      severity: 'LOW',
      message: 'Features the model actually measured on this document.',
      evidence: {
        features_measured: 31,
        features_total: 42,
        ocr_status: 'completed',
        flags: { name_mismatch: true, date_order_violation: false },
      },
    },
  ],
  model: {
    name: 'securecertify-classifier',
    version: '2b',
    artifact_sha256: '3b77d7fdd9bbce76cc69bfe36bf85448ec7753af477c42a5107c2e7f96903096',
    trained_at: '2026-01-01T00:00:00.000Z',
    pipeline_stages: ['classifier', 'anomaly'],
    feature_schema_version: '1',
    feature_schema_fingerprint: 'deadbeefdeadbeefdeadbeefdeadbeef',
    model_view: 'classifier',
  },
  error: null,
  duration_ms: 812,
};

const DEGRADED_ENVELOPE = {
  ...READY_ENVELOPE,
  model_status: 'degraded',
  risk_level: 'LOW',
  scores: { fraud_probability: 0.02, anomaly_score: null, confidence: null },
};

// What mlInference.cjs returns whenever the model did not run: null scores and
// UNKNOWN — never zero.
const UNAVAILABLE_ENVELOPE = {
  schema_version: '1.0',
  model_status: 'unavailable',
  advisory: true,
  authoritative: false,
  risk_level: 'UNKNOWN',
  scores: { fraud_probability: null, anomaly_score: null, confidence: null },
  indicators: [],
  model: null,
  error: {
    code: 'ML_DISABLED',
    message: 'Machine-learning analysis is disabled on this deployment.',
    recoverable: false,
  },
  duration_ms: 0,
};

const ERROR_ENVELOPE = {
  ...UNAVAILABLE_ENVELOPE,
  model_status: 'error',
  error: { code: 'ML_TIMEOUT', message: 'The analyser did not respond in time.', recoverable: true },
};

// A state this client has never heard of. It must degrade to "no signal", not
// to "clean".
const FUTURE_ENVELOPE = {
  ...UNAVAILABLE_ENVELOPE,
  model_status: 'quarantined',
  risk_level: 'INDETERMINATE',
};

const ready = summariseAiEnvelope(READY_ENVELOPE);
const degraded = summariseAiEnvelope(DEGRADED_ENVELOPE);
const unavailable = summariseAiEnvelope(UNAVAILABLE_ENVELOPE);
const errored = summariseAiEnvelope(ERROR_ENVELOPE);
const future = summariseAiEnvelope(FUTURE_ENVELOPE);
const noEnvelope = summariseAiEnvelope(null);

// ---- Part A: every model state renders, and renders distinguishably -------
section('A. model states');

const readyHtml = render(ready);
const degradedHtml = render(degraded);
const unavailableHtml = render(unavailable);
const errorHtml = render(errored);
const futureHtml = render(future);
const absentHtml = render(undefined);

check('ready renders "Model ready"', text(readyHtml).includes('Model ready'));
check('degraded renders "Model degraded"', text(degradedHtml).includes('Model degraded'));
check('unavailable renders "Model unavailable"', text(unavailableHtml).includes('Model unavailable'));
check('error renders "Model error"', text(errorHtml).includes('Model error'));
check('an unrecognised model status does not claim the model ran',
  !/Model ready|Model degraded/.test(text(futureHtml)), text(futureHtml).slice(0, 120));
check('an unrecognised model status still renders a status badge',
  text(futureHtml).includes('Model status unknown'));

check('UNKNOWN renders as "No signal", not as Low',
  text(unavailableHtml).includes('No signal') && !text(unavailableHtml).includes('Signal: Low'));
check('an unrecognised risk level renders as "No signal", not as Low',
  text(futureHtml).includes('No signal') && !text(futureHtml).includes('Signal: Low'));
check('HIGH renders as a signal, not a verdict', text(readyHtml).includes('Signal: High'));
check('LOW renders as a signal', text(degradedHtml).includes('Signal: Low'));

// A pre-Phase-3A cached analysis has no `ai` key at all.
check('a missing ai block renders an explicit absence',
  /No machine-learning advisory was recorded/.test(text(absentHtml)));
check('a missing ai block does not fabricate a risk band',
  !/Signal: (High|Medium|Low)/.test(text(absentHtml)));
check('a missing ai block says the rule-based result is unaffected',
  /rule-based result above is unaffected/.test(text(absentHtml)));
check('a null ai block is handled like an absent one',
  /No machine-learning advisory was recorded/.test(text(render(null))));

// ---- Part B: missing is not zero -----------------------------------------
section('B. missing is not zero');

check('summariseAiEnvelope still reports null, not 0, when nothing scored',
  unavailable.fraudProbability === null && unavailable.anomalyScore === null);

const NO_SCORE_CASES = [
  ['unavailable', unavailableHtml],
  ['error', errorHtml],
  ['unrecognised state', futureHtml],
  ['no envelope', absentHtml],
];
for (const [label, html] of NO_SCORE_CASES) {
  const t = text(html);
  check(label + ': a missing fraud probability never renders as 0%', !/\b0%/.test(t), t.slice(0, 160));
  check(label + ': a missing anomaly score never renders as 0.000', !/\b0\.000\b/.test(t), t.slice(0, 160));
}
check('unavailable states outright that the scores are not reported',
  (text(unavailableHtml).match(/not reported/g) || []).length >= 2);
check('a null anomaly score is "not reported" even when the classifier did score',
  text(degradedHtml).includes('not reported'));
check('a real probability is rendered as a percentage', text(readyHtml).includes('87%'));
check('a real anomaly score is rendered as a raw number, not a percentage',
  text(readyHtml).includes('-0.423'));
check('the anomaly score is labelled uncalibrated so it is not read as a probability',
  text(readyHtml).includes('Anomaly score (uncalibrated)'));
check('a genuinely low probability is still rendered, not suppressed as missing',
  text(degradedHtml).includes('2%'));

// A state that claims readiness but carries no number is still "no signal".
const halfReady = Object.assign({}, ready, { fraudProbability: null, anomalyScore: null });
check('ready-with-no-score still says no model scored the certificate',
  /No model scored this certificate/.test(text(render(halfReady))));

// ---- Part C: the two layers stay distinguishable -------------------------
section('C. rule-based and ML advisory stay separate');

const page = fs.readFileSync(path.join(SRC, 'pages', 'Certificates.tsx'), 'utf-8');
check('the rule-based risk row is labelled as rule-based',
  page.includes('Rule-based risk level'));
check('the rule-based findings list is labelled as rule-based',
  page.includes('Rule-based findings'));
check('the advisory panel is fed the ai block, not the rule-based one',
  page.includes('<AiAdvisoryPanel ai={analysisData.aiAnalysis?.ai} />'));
check('the advisory panel names itself as separate from the rule-based analysis',
  /ML advisory — separate from the rule-based analysis above/.test(text(readyHtml)));

// The merger is what guarantees the model does not vote. Re-asserted here so
// this suite fails if the UI is ever handed a blended number.
const OCR_DATA = {
  studentName: 'A B',
  certificateName: 'C',
  institution: 'I',
  issueDate: '2026-01-01',
  overallConfidence: 0.9,
  confidence: {},
};
const withModel = analyzeCertificate({
  ocrStatus: 'completed',
  ocrData: OCR_DATA,
  certificate: { file_type: 'image/png' },
  ownerFullName: 'A B',
  aiEnvelope: READY_ENVELOPE,
});
const withoutModel = analyzeCertificate({
  ocrStatus: 'completed',
  ocrData: OCR_DATA,
  certificate: { file_type: 'image/png' },
  ownerFullName: 'A B',
  aiEnvelope: null,
});
check('a HIGH model signal does not move the rule-based score',
  withModel.score === withoutModel.score, withModel.score + ' vs ' + withoutModel.score);
check('a HIGH model signal does not move the rule-based risk level',
  withModel.riskLevel === withoutModel.riskLevel);
check('the rule-based findings are identical with and without the model',
  JSON.stringify(withModel.findings) === JSON.stringify(withoutModel.findings));

// ---- Part D: advisory meaning is preserved -------------------------------
section('D. advisory meaning');

const ALL_STATES = [
  ['ready', readyHtml],
  ['degraded', degradedHtml],
  ['unavailable', unavailableHtml],
  ['error', errorHtml],
  ['unrecognised state', futureHtml],
];
for (const [label, html] of ALL_STATES) {
  const t = text(html);
  check(label + ": the server's advisory note is reproduced",
    t.includes('Advisory model output only'), t.slice(-160));
  check(label + ': the note still names the authoritative checks',
    /SHA-256 fingerprinting, the ledger record, revocation state and\s+access authorization remain the only authoritative checks/.test(t),
    t.slice(-200));
  // The vocabulary a verdict would use. None of it may appear.
  check(label + ': the panel never claims validity, authenticity or revocation',
    !/\b(verified|authentic|genuine|forged|fraudulent|revoked|tampered)\b/i.test(t),
    t.slice(0, 200));
  check(label + ': the panel never reports blockchain or anchor state',
    !/\b(anchor|anchored|blockchain|ledger record is)\b/i.test(t.replace(/the ledger record,/g, '')));
}

check('the error message the server reported is shown to the reviewer',
  text(errorHtml).includes('The analyser did not respond in time.'));
check('the disabled-model message is shown',
  text(unavailableHtml).includes('Machine-learning analysis is disabled on this deployment.'));
check('error codes are not surfaced as user-facing text',
  !text(errorHtml).includes('ML_TIMEOUT') && !text(unavailableHtml).includes('ML_DISABLED'));

// ---- Part E: nothing sensitive reaches the DOM ---------------------------
section('E. no sensitive detail is rendered');

const SENSITIVE = [
  ['artifact SHA-256', READY_ENVELOPE.model.artifact_sha256],
  ['feature schema fingerprint', READY_ENVELOPE.model.feature_schema_fingerprint],
];
for (const [label, value] of SENSITIVE) {
  check('the ' + label + ' is not rendered', !readyHtml.includes(value));
}
check('the summariser does carry the artifact digest, so the omission is the UI doing it',
  ready.model.artifactSha256 === READY_ENVELOPE.model.artifact_sha256);
check('no 64-hex string appears anywhere in the rendered panel',
  !/[0-9a-f]{64}/i.test(readyHtml));
check('no filesystem path appears in the rendered panel',
  !/[A-Za-z]:\\|\/uploads\/|\/home\/|node_modules/.test(readyHtml));
check('pipeline stages and the model view are not rendered',
  !text(readyHtml).includes('classifier, anomaly') && !text(readyHtml).includes('model view'));
check('the model name and version are shown for provenance',
  text(readyHtml).includes('securecertify-classifier') && text(readyHtml).includes('(2b)'));
check('the evidence digest a reviewer needs is shown',
  text(readyHtml).includes('Measured 31 of 42 document features'));
check('evidence flags are shown by name',
  text(readyHtml).includes('name mismatch: true')
  && text(readyHtml).includes('date order violation: false'));
check('no evidence section is rendered when the server sent none',
  !/document features/.test(text(unavailableHtml)));

// ---- Part F: the TS type matches what the server returns ------------------
section('F. type matches the server allow-list');

const types = fs.readFileSync(path.join(SRC, 'lib', 'certificateAccess.ts'), 'utf-8');
const iface = types.slice(types.indexOf('export interface AiAdvisory {'));
const body = iface.slice(0, iface.indexOf('\n}'));

// Every key the summariser can emit, on either of its branches, must be
// declared — otherwise the type is describing a response that does not exist.
const emitted = new Set(Object.keys(ready).concat(Object.keys(noEnvelope)));
for (const key of emitted) {
  check('AiAdvisory declares "' + key + '"',
    new RegExp('^\\s*' + key + '\\??:', 'm').test(body));
}
// `durationMs` is absent, not null, on the no-envelope branch — so it must be
// optional, or a caller reading it is being lied to about what it got.
check('durationMs is optional, because the no-envelope branch omits it',
  !('durationMs' in noEnvelope) && /durationMs\?:/.test(body));

const modelIface = types.slice(types.indexOf('export interface AiAdvisoryModel {'));
const modelBody = modelIface.slice(0, modelIface.indexOf('\n}'));
for (const key of Object.keys(ready.model)) {
  check('AiAdvisoryModel declares "' + key + '"',
    new RegExp('^\\s*' + key + '\\??:', 'm').test(modelBody));
}

check('AiAnalysis.ai is optional, because pre-Phase-3A analyses have no ai block',
  /\n\s*ai\?: AiAdvisory \| null;/.test(types));
check('the rule-based AiAnalysis fields are unchanged',
  /riskLevel: "LOW" \| "MEDIUM" \| "HIGH";/.test(types)
  && /\n\s*score: number;/.test(types)
  && /\n\s*findings: AiFinding\[\];/.test(types)
  && /\n\s*summary: string;/.test(types)
  && /\n\s*recommendation: string;/.test(types)
  && /\n\s*disclaimer: string;/.test(types));
// The advisory layer must not even be able to describe these.
const FORBIDDEN_FIELDS = ['verified', 'integrity', 'sha256', 'sha256Hash', 'revoked',
  'authorized', 'blockchain', 'qrToken', 'status'];
for (const forbidden of FORBIDDEN_FIELDS) {
  check('AiAdvisory does not declare "' + forbidden + '"',
    !new RegExp('^\\s*' + forbidden + '\\??:', 'mi').test(body));
}

// ---- the suite wrote nothing --------------------------------------------
section('the suite touched no persistent state');

check('database.sqlite is byte-for-byte unchanged',
  dbBefore === null ? true : sha256File(dbPath) === dbBefore);
check('the panel bundle exists only in memory, never on disk',
  !fs.existsSync(panelFilename));

console.log('\n----------------------------------------');
console.log('  ' + pass + ' passed, ' + fail + ' failed');
console.log('----------------------------------------\n');
process.exit(fail === 0 ? 0 : 1);
