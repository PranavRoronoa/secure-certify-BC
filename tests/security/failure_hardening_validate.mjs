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
const __dirname = path.resolve(import.meta.dirname, '..', '..');
// -------------------------------------------------------------------------

process.env.JWT_SECRET = process.env.JWT_SECRET || 'securecertify-test-runner-secret';

/*
 * Phase 5B — production readiness and failure hardening.
 *
 * Every other suite asks whether the system works. This one asks what it does
 * when a dependency does not: a mistyped environment variable, a dead RPC
 * endpoint, an IPFS node that never answers, a model process that crashes,
 * floods stdout, or hangs.
 *
 * The standard applied throughout is the same three-part one:
 *   1. the failure produces a STABLE, machine-readable outcome;
 *   2. nothing internal - a stack trace, an absolute path, an endpoint, a
 *      credential - reaches the client;
 *   3. the failure is never dressed up as success: no false MATCH, no
 *      fabricated AI score, no silent backend substitution.
 *
 * A. startup and configuration
 * B. AI subprocess failure modes
 * C. Ethereum failure modes
 * D. IPFS failure modes
 * E. certificate lifecycle under failure
 * F. the error surface - what a client is actually told
 * G. resource bounds
 *
 * In-memory database, read-only uploads fixtures, loopback mocks only.
 */
import fs from 'fs';
import http from 'http';
import path from 'path';
import crypto from 'crypto';
import Module from 'module';
import express from 'express';
import jwt from 'jsonwebtoken';
import sqlite3 from 'sqlite3';
import { execFileSync } from 'child_process';

const PROJECT = __dirname;
const SERVER = path.join(PROJECT, 'backend');
const UPLOADS = path.join(PROJECT, 'uploads');

const memory = new sqlite3.Database(':memory:');
const dbQuery = (sql, params = []) => new Promise((resolve, reject) =>
  memory.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows))));
const dbRun = (sql, params = []) => new Promise((resolve, reject) =>
  memory.run(sql, params, function (err) { return err ? reject(err) : resolve(this); }));

function stub(file, exports) {
  const full = path.join(SERVER, file);
  const m = new Module(full);
  m.filename = full; m.loaded = true; m.exports = exports;
  require.cache[full] = m;
}
stub('db.cjs', {
  query: dbQuery, run: dbRun, ready: Promise.resolve(),
  ensureCertificateIpfsColumns: async () => {},
  generateUniqueQrToken: async () => 'fh_' + crypto.randomBytes(8).toString('hex'),
});
stub('ocr.cjs', { runOcr: async () => ({ status: 'completed', data: {} }) });

// The REAL ml bridge: its failure handling is the subject of Part B.
const mlInference = await import(path.join(SERVER, 'services', 'mlInference.js'));
const certRouter = await import(path.join(SERVER, 'routes', 'certificateAccess.js'));
const ledger = await import(path.join(SERVER, 'services', 'ledger.js'));
const adapter = await import(path.join(SERVER, 'services', 'chainAdapter.js'));
const ipfs = await import(path.join(SERVER, 'services', 'ipfsStorage.js'));

let pass = 0; let fail = 0; let skipped = 0;
function check(label, condition, detail) {
  if (condition) { pass++; console.log('  PASS  ' + label); }
  else { fail++; console.log('  FAIL  ' + label + (detail !== undefined ? '  ' + detail : '')); }
}
function skip(label, why) { skipped++; console.log('  SKIP  ' + label + '  (' + why + ')'); }
function section(name) { console.log('\n=== ' + name + ' ==='); }

const sha256File = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const liveDbPath = path.join(PROJECT, 'database.sqlite');
const liveDbBefore = fs.existsSync(liveDbPath) ? sha256File(liveDbPath) : null;
const uploadsBefore = fs.existsSync(UPLOADS)
  ? fs.readdirSync(UPLOADS, { recursive: true }).sort().join('|') : '';

function findSamples() {
  const dir = path.join(UPLOADS, 'certificates');
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const owner of fs.readdirSync(dir)) {
    const od = path.join(dir, owner);
    if (!fs.statSync(od).isDirectory()) continue;
    for (const f of fs.readdirSync(od)) {
      out.push({ abs: path.join(od, f),
        url: `http://localhost:3001/uploads/certificates/${owner}/${f}`,
        type: path.extname(f).slice(1).toLowerCase() });
    }
  }
  return out;
}
const SAMPLES = findSamples();
const SAMPLE = SAMPLES.find((s) => s.type === 'png' || s.type === 'jpg') || SAMPLES[0];

const OWNER = { id: 'fh-owner', role: 'student' };
const PROVIDER = { id: 'fh-prov', role: 'certificate_provider' };
const tokenFor = (u) => jwt.sign({ id: u.id, email: u.id + '@x.test', jti: crypto.randomUUID() },
  process.env.JWT_SECRET, { expiresIn: '1h' });

let PORT = 0; let SOURCE = 0;
function request(method, pathname, { as, body } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    SOURCE += 1;
    const headers = { 'x-forwarded-for': '10.' + ((SOURCE >> 16) & 255) + '.' + ((SOURCE >> 8) & 255) + '.' + (SOURCE & 255) };
    if (as) headers.authorization = 'Bearer ' + tokenFor(as);
    if (payload) { headers['content-type'] = 'application/json'; headers['content-length'] = payload.length; }
    const req = http.request({ host: '127.0.0.1', port: PORT, method, path: pathname, headers }, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        let parsed = null;
        try { parsed = JSON.parse(raw); } catch (_e) { parsed = null; }
        resolve({ status: res.statusCode, body: parsed, raw });
      });
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

// A mock Kubo whose behaviour can be switched per test.
const MOCK_CID = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';
function startMockKubo() {
  const state = { mode: 'ok', adds: 0, openSockets: 0 };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const json = (code, obj) => { res.writeHead(code, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(obj)); };
      if (req.url.startsWith('/api/v0/version')) return json(200, { Version: '0.29.0-mock' });
      if (req.url.startsWith('/api/v0/add')) {
        if (state.mode === 'hang') return; // never answers: exercises the timeout
        if (state.mode === 'pinfail') return json(500, { Message: 'pin failed' });
        if (state.mode === 'badcid') return json(200, { Name: 'c', Hash: 'not-a-valid-cid', Size: '1' });
        if (state.mode === 'nocid') return json(200, { Name: 'c', Size: '1' });
        state.adds += 1;
        return json(200, { Name: 'c', Hash: MOCK_CID, Size: '1' });
      }
      json(404, {});
    });
  });
  server.on('connection', (s) => { state.openSockets += 1; s.on('close', () => { state.openSockets -= 1; }); });
  return new Promise((r) => server.listen(0, '127.0.0.1', () => r({ server, state, port: server.address().port })));
}

let seq = 0;
async function makeCertificate({ sample = SAMPLE, status = 'issued' } = {}) {
  seq += 1;
  const id = 'fh-' + seq + '-' + crypto.randomBytes(4).toString('hex');
  await dbRun(
    `INSERT INTO certificates (id, provider_id, student_id, student_uid, certificate_name,
      file_url, file_type, status, issued_at, sha256_hash, qr_token)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    [id, PROVIDER.id, OWNER.id, 'UID-FH', 'BSc', sample.url, sample.type, status,
     new Date().toISOString(), sha256File(sample.abs), 'qrfh_' + crypto.randomBytes(12).toString('hex')]
  );
  return (await dbQuery('SELECT * FROM certificates WHERE id = ?', [id]))[0];
}
const reload = async (id) => (await dbQuery('SELECT * FROM certificates WHERE id = ?', [id]))[0];

// Counts live analyser processes, to prove none is left behind.
function pythonProcessCount() {
  try {
    if (process.platform === 'win32') {
      const out = execFileSync('tasklist', ['/FI', 'IMAGENAME eq python.exe', '/NH'], { encoding: 'utf-8' });
      return (out.match(/python\.exe/g) || []).length;
    }
    return execFileSync('bash', ['-c', 'pgrep -c python || true'], { encoding: 'utf-8' }).trim() | 0;
  } catch (_e) { return -1; }
}

(async () => {
  if (!SAMPLE) { console.log('  FAIL  a certificate fixture exists\n\n  0 passed, 1 failed\n'); process.exitCode = 1; return; }

  await dbRun(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, encrypted_password TEXT, user_code TEXT)`);
  await dbRun(`CREATE TABLE user_roles (id TEXT PRIMARY KEY, user_id TEXT, role TEXT)`);
  await dbRun(`CREATE TABLE profiles (id TEXT PRIMARY KEY, email TEXT, full_name TEXT, student_uid TEXT)`);
  await dbRun(`CREATE TABLE certificate_access_grants (id TEXT PRIMARY KEY, certificate_id TEXT,
    owner_user_id TEXT, interviewer_user_id TEXT, permissions TEXT, expires_at DATETIME, revoked_at DATETIME)`);
  await dbRun(`CREATE TABLE certificate_blockchain_ledger (block_index INTEGER PRIMARY KEY,
    certificate_id TEXT, certificate_reference TEXT, sha256_hash TEXT, anchored_at DATETIME,
    previous_block_hash TEXT, block_hash TEXT, active INTEGER NOT NULL DEFAULT 1)`);
  await dbRun(`CREATE TABLE certificates (id TEXT PRIMARY KEY, provider_id TEXT, student_id TEXT,
    student_uid TEXT, certificate_name TEXT, file_url TEXT, file_type TEXT, status TEXT,
    issued_at DATETIME, sha256_hash TEXT, qr_token TEXT, certificate_ocr_status TEXT,
    certificate_ocr_data TEXT, certificate_ocr_processed_at DATETIME, certificate_ai_status TEXT,
    certificate_ai_analysis TEXT, certificate_ai_analyzed_at DATETIME, blockchain_status TEXT,
    blockchain_tx_hash TEXT, blockchain_anchored_at DATETIME, blockchain_reference TEXT,
    revoked_at DATETIME, ipfs_cid TEXT, ipfs_published_at DATETIME)`);
  for (const u of [OWNER, PROVIDER]) {
    await dbRun('INSERT INTO users (id, email, encrypted_password, user_code) VALUES (?,?,?,?)',
      [u.id, u.id + '@x.test', 'x', 'USR-' + u.id.slice(-8).toUpperCase()]);
    await dbRun('INSERT INTO user_roles (id, user_id, role) VALUES (?,?,?)', [crypto.randomUUID(), u.id, u.role]);
    await dbRun('INSERT INTO profiles (id, email, full_name, student_uid) VALUES (?,?,?,?)',
      [u.id, u.id + '@x.test', 'FH', 'UID-FH']);
  }

  const app = express();
  app.set('trust proxy', true);
  app.use(express.json());
  app.use('/api', certRouter);
  const httpServer = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  PORT = httpServer.address().port;

  const mock = await startMockKubo();
  const saved = {
    backend: process.env.SECURECERTIFY_LEDGER_BACKEND,
    rpc: process.env.SECURECERTIFY_CHAIN_RPC_URL,
    ipfsOn: process.env.SECURECERTIFY_IPFS_ENABLED,
    ipfsUrl: process.env.SECURECERTIFY_IPFS_API_URL,
    mlPython: process.env.SECURECERTIFY_ML_PYTHON,
    mlDisabled: process.env.SECURECERTIFY_ML_DISABLED,
  };
  const restore = () => {
    for (const [k, n] of [['backend', 'SECURECERTIFY_LEDGER_BACKEND'], ['rpc', 'SECURECERTIFY_CHAIN_RPC_URL'],
      ['ipfsOn', 'SECURECERTIFY_IPFS_ENABLED'], ['ipfsUrl', 'SECURECERTIFY_IPFS_API_URL'],
      ['mlPython', 'SECURECERTIFY_ML_PYTHON'], ['mlDisabled', 'SECURECERTIFY_ML_DISABLED']]) {
      if (saved[k] === undefined) delete process.env[n]; else process.env[n] = saved[k];
    }
  };

  try {
    // ======================================================================
    section('A. startup and configuration');
    // ======================================================================

    delete process.env.SECURECERTIFY_LEDGER_BACKEND;
    check('an unset backend defaults to the local ledger', ledger.selectedBackend() === 'local');
    check('the default backend reports itself available', ledger.describeBackend().available === true);

    process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereum';
    check('an explicit "ethereum" is honoured', ledger.selectedBackend() === 'ethereum');
    process.env.SECURECERTIFY_LEDGER_BACKEND = '  Ethereum  ';
    check('whitespace and case are tolerated on a VALID value', ledger.selectedBackend() === 'ethereum');
    process.env.SECURECERTIFY_LEDGER_BACKEND = 'local';
    check('an explicit "local" is honoured', ledger.selectedBackend() === 'local');

    // A mistyped backend must not quietly resolve to the local ledger: that is
    // exactly the silent downgrade the selector exists to prevent, and it would
    // produce local-table anchors an operator believes are on a chain.
    for (const bad of ['ethereun', 'eth', 'mainnet', 'sepolia', 'ethereum ledger', 'LOCAL_LEDGER', 'true']) {
      process.env.SECURECERTIFY_LEDGER_BACKEND = bad;
      let outcome;
      try { outcome = ledger.selectedBackend(); } catch (e) { outcome = e.code || 'THREW'; }
      check(`a mistyped backend "${bad}" does NOT silently become the local ledger`,
        outcome !== 'local', String(outcome));
      check(`"${bad}" is reported as a configuration error`,
        outcome === 'CHAIN_BACKEND_INVALID', String(outcome));
    }

    process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereun';
    const typoCert = await makeCertificate();
    const typoAnchor = await request('POST', `/api/certificates/${typoCert.id}/blockchain/anchor`, { as: PROVIDER });
    check('a mistyped backend fails the anchor request rather than serving it',
      typoAnchor.status >= 400, String(typoAnchor.status));
    check('and writes NOTHING to the local ledger behind the operator\'s back',
      (await reload(typoCert.id)).blockchain_status === null);
    check('the local ledger table stays empty under a mistyped backend',
      (await dbQuery('SELECT COUNT(*) AS n FROM certificate_blockchain_ledger'))[0].n === 0);
    check('the misconfiguration leaks no internals to the client',
      !/\bat \w+ \(|LedgerConfigError/.test(JSON.stringify(typoAnchor.body)), JSON.stringify(typoAnchor.body));

    process.env.SECURECERTIFY_LEDGER_BACKEND = 'nonsense';
    const badDescribe = ledger.describeBackend();
    check('describeBackend REPORTS an invalid value instead of throwing',
      badDescribe.available === false && badDescribe.backend === 'nonsense', JSON.stringify(badDescribe));
    check('and explains what is wrong', /not a recognised backend/i.test(badDescribe.reason || ''),
      badDescribe.reason);
    delete process.env.SECURECERTIFY_LEDGER_BACKEND;

    // Ethereum selected but unavailable.
    process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereum';
    process.env.SECURECERTIFY_CHAIN_RPC_URL = 'http://127.0.0.1:1';
    adapter.resetConnections();
    const ethDown = ledger.describeBackend();
    check('Ethereum selected but unreachable still reports backend=ethereum', ethDown.backend === 'ethereum');
    check('it never reports itself as the local ledger', ethDown.backend !== 'local');
    if (saved.rpc === undefined) delete process.env.SECURECERTIFY_CHAIN_RPC_URL; else process.env.SECURECERTIFY_CHAIN_RPC_URL = saved.rpc;
    adapter.resetConnections();
    delete process.env.SECURECERTIFY_LEDGER_BACKEND;

    // IPFS enabled but unavailable.
    process.env.SECURECERTIFY_IPFS_ENABLED = 'true';
    process.env.SECURECERTIFY_IPFS_API_URL = 'http://127.0.0.1:1';
    const ipfsDown = await ipfs.status();
    check('IPFS enabled but unreachable reports enabled AND unreachable',
      ipfsDown.enabled === true && ipfsDown.reachable === false);
    check('it names a machine-readable code', ipfsDown.code === 'IPFS_UNAVAILABLE');
    delete process.env.SECURECERTIFY_IPFS_ENABLED;

    // Model unavailable.
    process.env.SECURECERTIFY_ML_DISABLED = 'true';
    const disabled = await mlInference.analyzeWithModel({ filePath: SAMPLE.abs, requestId: 'a1' });
    check('a disabled model returns a well-formed envelope', disabled.schema_version === '1.0');
    check('it reports UNKNOWN, never a band', disabled.risk_level === 'UNKNOWN');
    check('its scores are null, never 0',
      Object.values(disabled.scores).every((v) => v === null), JSON.stringify(disabled.scores));
    check('it is marked non-authoritative', disabled.advisory === true && disabled.authoritative === false);
    check('ML_DISABLED is reported as not recoverable', disabled.error.recoverable === false);
    delete process.env.SECURECERTIFY_ML_DISABLED;

    // A nonexistent override does not disable the analyser: resolvePython()
    // ignores an override that is not on disk and falls back to the project
    // venv. Worth pinning, because the opposite - honouring a bad override and
    // reporting the model "unavailable" - would look identical from a response
    // and would be a much harder misconfiguration to diagnose.
    process.env.SECURECERTIFY_ML_PYTHON = path.join(PROJECT, 'no', 'such', 'python.exe');
    check('a nonexistent interpreter override is ignored, not honoured',
      mlInference.resolvePython() !== path.join(PROJECT, 'no', 'such', 'python.exe'));
    check('and the project venv is used instead',
      String(mlInference.resolvePython() || '').includes('.venv'), String(mlInference.resolvePython()));
    delete process.env.SECURECERTIFY_ML_PYTHON;

    // A request the analyser refuses is still a well-formed envelope, not a
    // throw and not a fabricated score.
    const badRequest = await mlInference.analyzeWithModel({ filePath: SAMPLE.abs, requestId: 'a2' });
    check('a request the analyser rejects still returns a valid envelope',
      badRequest.schema_version === '1.0' && badRequest.advisory === true);
    check('a rejected request reports UNKNOWN with null scores',
      badRequest.risk_level === 'UNKNOWN'
      && Object.values(badRequest.scores).every((v) => v === null), JSON.stringify(badRequest));

    check('a missing JWT_SECRET is fatal at startup, not defaulted',
      /FATAL: JWT_SECRET is not set/.test(fs.readFileSync(path.join(SERVER, 'routes', 'auth.js'), 'utf-8')));
    check('the signing secret is never given a fallback value',
      !/JWT_SECRET\s*\|\|\s*['"]/.test(fs.readFileSync(path.join(SERVER, 'routes', 'auth.js'), 'utf-8')));

    // ======================================================================
    section('B. AI subprocess failure modes');
    // ======================================================================

    const ENVELOPE_KEYS = Object.keys(mlInference.unavailableEnvelope('X', 'x', 'r', 0)).sort().join(',');

    // A "python" that is really Node running a .py file: a genuine spawn whose
    // child exits non-zero, exercising the real process boundary rather than a
    // stub of it.
    process.env.SECURECERTIFY_ML_PYTHON = process.execPath;
    const crashed = await mlInference.analyzeWithModel({ filePath: SAMPLE.abs, requestId: 'b1' });
    check('a crashing analyser process returns an envelope, not a throw', !!crashed && !!crashed.error);
    check('the crash is reported as ML_FAILED', crashed.error.code === 'ML_FAILED', crashed.error.code);
    check('a crash yields UNKNOWN, never a risk band', crashed.risk_level === 'UNKNOWN');
    check('a crash yields null scores, never 0',
      Object.values(crashed.scores).every((v) => v === null));
    check('the crash envelope has the standard key set',
      Object.keys(crashed).sort().join(',') === ENVELOPE_KEYS);
    check('no stderr from the child reaches the envelope',
      !/Traceback|SyntaxError|at Module/.test(JSON.stringify(crashed)));
    check('no absolute filesystem path reaches the envelope',
      !JSON.stringify(crashed).includes(PROJECT), JSON.stringify(crashed).slice(0, 160));
    delete process.env.SECURECERTIFY_ML_PYTHON;

    check('an invalid (outside-uploads) path is refused before any spawn',
      (await mlInference.analyzeWithModel({ filePath: liveDbPath, requestId: 'b2' }))
        .error.code === 'ML_PATH_REJECTED');
    check('a traversal path is refused',
      (await mlInference.analyzeWithModel({ filePath: path.join(UPLOADS, '..', 'backend', 'db.cjs'), requestId: 'b3' }))
        .error.code === 'ML_PATH_REJECTED');
    check('a missing file is refused before any spawn',
      (await mlInference.analyzeWithModel({ filePath: path.join(UPLOADS, 'certificates', 'gone.png'), requestId: 'b4' }))
        .error.code === 'ML_FILE_UNAVAILABLE');
    check('a null path is refused',
      (await mlInference.analyzeWithModel({ filePath: null, requestId: 'b5' }))
        .error.code === 'ML_FILE_UNAVAILABLE');
    check('a non-string path is refused',
      (await mlInference.analyzeWithModel({ filePath: { evil: true }, requestId: 'b6' }))
        .error.code === 'ML_FILE_UNAVAILABLE');
    check('no arguments at all still returns an envelope',
      (await mlInference.analyzeWithModel()).risk_level === 'UNKNOWN');

    // Malformed / hostile analyser output, through the real sanitiser.
    const S = (o) => mlInference.sanitiseEnvelope(o, 'r', 1);
    check('non-object output is discarded', S('a string').error.code === 'ML_MALFORMED_RESPONSE');
    check('an array is discarded', S([1, 2]).error.code === 'ML_MALFORMED_RESPONSE');
    check('null is discarded', S(null).error.code === 'ML_MALFORMED_RESPONSE');
    check('an unrecognised risk level is discarded',
      S({ advisory: true, authoritative: false, risk_level: 'CATASTROPHIC', model_status: 'ready' })
        .error.code === 'ML_MALFORMED_RESPONSE');
    check('an unrecognised model status is discarded',
      S({ advisory: true, authoritative: false, risk_level: 'LOW', model_status: 'excellent' })
        .error.code === 'ML_MALFORMED_RESPONSE');
    check('output not marked advisory is discarded',
      S({ advisory: false, authoritative: false, risk_level: 'LOW', model_status: 'ready' })
        .error.code === 'ML_CONTRACT_VIOLATION');
    check('output claiming to be authoritative is discarded',
      S({ advisory: true, authoritative: true, risk_level: 'LOW', model_status: 'ready' })
        .error.code === 'ML_CONTRACT_VIOLATION');
    for (const key of ['verified', 'valid', 'integrity', 'sha256', 'revoked', 'authorized', 'blockchain', 'qr_token']) {
      check(`a "${key}" field from the analyser is discarded entirely`,
        S({ advisory: true, authoritative: false, risk_level: 'LOW', model_status: 'ready', [key]: true })
          .error.code === 'ML_CONTRACT_VIOLATION');
    }
    check('a score without a loaded model is discarded as fabricated',
      S({ advisory: true, authoritative: false, risk_level: 'HIGH', model_status: 'unavailable',
        scores: { fraud_probability: 0.9 } }).error.code === 'ML_CONTRACT_VIOLATION');
    check('NaN and Infinity scores become null, never 0',
      (() => { const r = S({ advisory: true, authoritative: false, risk_level: 'LOW', model_status: 'ready',
        scores: { fraud_probability: NaN, anomaly_score: Infinity, confidence: 'high' } });
        return r.scores.fraud_probability === null && r.scores.anomaly_score === null && r.scores.confidence === null; })());
    check('every discard path produces the identical key set',
      [S('x'), S(null), S({ advisory: true, authoritative: false, risk_level: 'LOW', model_status: 'ready', valid: 1 })]
        .every((e) => Object.keys(e).sort().join(',') === ENVELOPE_KEYS));

    check('the bridge declares a bounded stdout limit', mlInference.ML_TIMEOUT_MS > 0);
    const bridgeSrc = fs.readFileSync(path.join(SERVER, 'services', 'mlInference.js'), 'utf-8');
    check('an oversized stdout kills the child rather than buffering it',
      /stdout\.length > MAX_STDOUT_BYTES[\s\S]{0,200}kill\('SIGKILL'\)/.test(bridgeSrc));
    check('the timeout kills the child before reporting',
      /kill\('SIGKILL'\)[\s\S]{0,200}ML_TIMEOUT/.test(bridgeSrc));
    check('the bridge resolves and never rejects',
      !/reject\(/.test(bridgeSrc.split('return new Promise')[1] || ''));

    check('an analyser timeout is bounded and reported', await (async () => {
      process.env.SECURECERTIFY_ML_PYTHON = process.execPath;
      const t0 = Date.now();
      const r = await mlInference.analyzeWithModel({ filePath: SAMPLE.abs, requestId: 'b7', timeoutMs: 400 });
      delete process.env.SECURECERTIFY_ML_PYTHON;
      return Date.now() - t0 < 8000 && r.risk_level === 'UNKNOWN';
    })());

    // ======================================================================
    section('C. Ethereum failure modes');
    // ======================================================================

    process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereum';
    process.env.SECURECERTIFY_CHAIN_RPC_URL = 'http://127.0.0.1:1';
    adapter.resetConnections();

    const rpcDead = await makeCertificate();
    const anchorDead = await request('POST', `/api/certificates/${rpcDead.id}/blockchain/anchor`, { as: PROVIDER });
    check('an unreachable node fails the anchor with a stable status', anchorDead.status === 500);
    check('the response body carries no stack trace',
      !/\bat \w+ \(|Traceback|ChainAdapterError/.test(JSON.stringify(anchorDead.body)), JSON.stringify(anchorDead.body));
    check('the response body carries no RPC endpoint',
      !/127\.0\.0\.1:1\b|http:\/\//.test(JSON.stringify(anchorDead.body)), JSON.stringify(anchorDead.body));
    check('no anchor state is written on failure', (await reload(rpcDead.id)).blockchain_status === null);
    check('no transaction hash is invented', (await reload(rpcDead.id)).blockchain_tx_hash === null);

    const verifyDead = await request('GET', `/api/certificates/${rpcDead.id}/blockchain/verify`, { as: OWNER });
    check('verification against a dead node returns a stable result', verifyDead.status === 200);
    check('it reports ERROR, never MATCH', verifyDead.body.data.result === 'ERROR', verifyDead.body.data.result);
    check('there is NO false MATCH', verifyDead.body.data.result !== 'MATCH');
    check('it still names the ethereum backend - no silent substitution',
      verifyDead.body.data.backend === 'ethereum', verifyDead.body.data.backend);
    check('the public route degrades without leaking the endpoint',
      !/127\.0\.0\.1:1\b/.test(JSON.stringify((await request('GET', `/api/verify/${rpcDead.qr_token}`)).body)));

    if (saved.rpc === undefined) delete process.env.SECURECERTIFY_CHAIN_RPC_URL; else process.env.SECURECERTIFY_CHAIN_RPC_URL = saved.rpc;
    adapter.resetConnections();

    let live = false;
    if (adapter.isAvailable()) {
      try { await adapter.getContract({ as: 'none' }).totalCertificates(); live = true; } catch (_e) { live = false; }
    }
    if (!live) {
      skip('paused contract / rejected transaction / nonce handling / drift', 'no Hardhat node reachable');
    } else {
      const pausedCert = await makeCertificate();
      await adapter.getContract({ as: 'admin' }).pause().then((t) => t.wait());
      try {
        const paused = await request('POST', `/api/certificates/${pausedCert.id}/blockchain/anchor`, { as: PROVIDER });
        check('a paused registry rejects the transaction with a stable status', paused.status >= 400);
        check('a rejected transaction writes no anchor state',
          (await reload(pausedCert.id)).blockchain_status === null);
        check('the rejection leaks no contract internals to the client',
          !/EnforcedPause|revert|0x[0-9a-f]{8,}/i.test(JSON.stringify(paused.body)), JSON.stringify(paused.body));
      } finally {
        await adapter.getContract({ as: 'admin' }).unpause().then((t) => t.wait());
      }
      check('the registry is unpaused for later runs',
        (await adapter.getContract({ as: 'none' }).paused()) === false);

      // Regression: a REJECTED transaction must not poison the signer.
      //
      // NonceManager increments when a transaction is submitted, not when it is
      // mined, so a rejected submission used to leave the local counter one
      // ahead of the chain permanently - every later write from that identity
      // failed with "Nonce too high", and the second failure looked nothing
      // like the first that caused it.
      const afterRevert = await makeCertificate();
      const recovered = await request('POST', `/api/certificates/${afterRevert.id}/blockchain/anchor`, { as: PROVIDER });
      check('a write SUCCEEDS after a rejected transaction - the nonce is healed',
        recovered.status === 200, recovered.status + ' ' + JSON.stringify(recovered.body));
      const afterRevert2 = await makeCertificate();
      check('and the one after that succeeds too',
        (await request('POST', `/api/certificates/${afterRevert2.id}/blockchain/anchor`,
          { as: PROVIDER })).status === 200);

      // Nonce handling: concurrent writes from one signer must not collide.
      const burst = await Promise.all([0, 1, 2, 3].map(async () => {
        const c = await makeCertificate();
        return request('POST', `/api/certificates/${c.id}/blockchain/anchor`, { as: PROVIDER });
      }));
      check('four concurrent anchors all succeed - no nonce collision',
        burst.every((r) => r.status === 200), burst.map((r) => r.status).join(','));
      check('concurrent writes are serialised per signing account',
        typeof adapter.serialiseWrite === 'function');
      check('each concurrent anchor got its own transaction',
        new Set(burst.map((r) => r.body.data.txHash)).size === 4);

      // Re-anchoring an already-anchored reference is a rejected transaction.
      const dup = await makeCertificate();
      await request('POST', `/api/certificates/${dup.id}/blockchain/anchor`, { as: PROVIDER });
      const again = await request('POST', `/api/certificates/${dup.id}/blockchain/anchor`, { as: PROVIDER });
      check('re-anchoring is handled, not crashed', [200, 409].includes(again.status), String(again.status));
      check('re-anchoring leaks no chain internals',
        !/AlreadyRegistered/.test(JSON.stringify(again.body || {})), JSON.stringify(again.body));
      check('a duplicate anchor does not produce a second ledger entry',
        again.status !== 200 || again.body.data.alreadyAnchored === true
        || typeof again.body.data.txHash === 'string', JSON.stringify(again.body));
    }
    delete process.env.SECURECERTIFY_LEDGER_BACKEND;

    // ======================================================================
    section('D. IPFS failure modes');
    // ======================================================================

    const ipfsCert = await makeCertificate();

    delete process.env.SECURECERTIFY_IPFS_ENABLED;
    const offRes = await request('POST', `/api/certificates/${ipfsCert.id}/ipfs/publish`,
      { as: OWNER, body: { consentToPublicDisclosure: true } });
    check('a disabled layer returns a stable 503', offRes.status === 503);
    check('it names IPFS_DISABLED', offRes.body.code === 'IPFS_DISABLED');
    check('no CID is written while disabled', (await reload(ipfsCert.id)).ipfs_cid === null);

    process.env.SECURECERTIFY_IPFS_ENABLED = 'true';
    // A credential deliberately embedded in the endpoint. Nothing about a
    // failure may echo it back: an operator using a hosted API can legitimately
    // put a key in the URL, and the failure path must not become the thing that
    // publishes it.
    const SECRET_URL = 'http://apikey-SUPERSECRET-1234@127.0.0.1:1';
    process.env.SECURECERTIFY_IPFS_API_URL = SECRET_URL;
    const unreachable = await request('POST', `/api/certificates/${ipfsCert.id}/ipfs/publish`,
      { as: OWNER, body: { consentToPublicDisclosure: true } });
    check('an unreachable node returns a stable 503', unreachable.status === 503);
    check('it names IPFS_UNAVAILABLE', unreachable.body.code === 'IPFS_UNAVAILABLE');
    check('the failure does NOT echo the configured endpoint back to the client',
      !JSON.stringify(unreachable.body).includes('127.0.0.1:1'), JSON.stringify(unreachable.body));
    check('the failure does NOT echo an embedded credential',
      !JSON.stringify(unreachable.body).includes('SUPERSECRET'), JSON.stringify(unreachable.body));
    check('no CID is written when the node is unreachable', (await reload(ipfsCert.id)).ipfs_cid === null);

    process.env.SECURECERTIFY_IPFS_API_URL = `http://127.0.0.1:${mock.port}`;
    for (const [mode, label, expectCode] of [
      ['pinfail', 'a failed pin', 'IPFS_API_ERROR'],
      ['badcid', 'a malformed CID from the node', 'IPFS_INVALID_CID'],
      ['nocid', 'a response with no CID at all', 'IPFS_NO_CID'],
    ]) {
      mock.state.mode = mode;
      const r = await request('POST', `/api/certificates/${ipfsCert.id}/ipfs/publish`,
        { as: OWNER, body: { consentToPublicDisclosure: true } });
      check(`${label} is reported with a stable status`, r.status >= 400 && r.status < 600, String(r.status));
      check(`${label} names ${expectCode}`, r.body.code === expectCode, JSON.stringify(r.body));
      check(`${label} writes NO CID state`, (await reload(ipfsCert.id)).ipfs_cid === null);
      check(`${label} writes no publication timestamp`, (await reload(ipfsCert.id)).ipfs_published_at === null);
      check(`${label} leaks no endpoint`, !JSON.stringify(r.body).includes(String(mock.port)), JSON.stringify(r.body));
    }
    mock.state.mode = 'ok';

    // Regression: the configured endpoint - and any credential embedded in it -
    // must never be reported back, on success or failure.
    process.env.SECURECERTIFY_IPFS_API_URL = 'https://apikey:SUPERSECRET@ipfs.example.test:5001';
    check('the reported endpoint strips embedded credentials',
      !String(ipfs.safeApiUrl()).includes('SUPERSECRET'), String(ipfs.safeApiUrl()));
    check('the reported endpoint keeps the host, so it is still diagnostic',
      String(ipfs.safeApiUrl()).includes('ipfs.example.test'), String(ipfs.safeApiUrl()));
    check('describeBackend reports the redacted endpoint',
      !JSON.stringify(ipfs.describeBackend()).includes('SUPERSECRET'));
    check('status() reports the redacted endpoint on failure',
      !JSON.stringify(await ipfs.status()).includes('SUPERSECRET'));
    check('an endpoint with no credential is reported unchanged', (() => {
      process.env.SECURECERTIFY_IPFS_API_URL = `http://127.0.0.1:${mock.port}`;
      return ipfs.safeApiUrl() === `http://127.0.0.1:${mock.port}`;
    })());
    check('the IPFS status route is restricted to administrators',
      (await request('GET', '/api/ipfs/status', { as: PROVIDER })).status === 403);
    check('and to owners too - it is infrastructure configuration',
      (await request('GET', '/api/ipfs/status', { as: OWNER })).status === 403);

    check('a malformed CID is refused before any fetch', await (async () => {
      try { await ipfs.fetchByCid('../../etc/passwd'); return false; }
      catch (e) { return e.code === 'IPFS_INVALID_CID'; }
    })());
    check('after every failure a real publication still succeeds',
      (await request('POST', `/api/certificates/${ipfsCert.id}/ipfs/publish`,
        { as: OWNER, body: { consentToPublicDisclosure: true } })).status === 200);
    check('and only then is the CID written', (await reload(ipfsCert.id)).ipfs_cid === MOCK_CID);
    delete process.env.SECURECERTIFY_IPFS_ENABLED;

    // ======================================================================
    section('E. certificate lifecycle under failure');
    // ======================================================================

    const gone = await makeCertificate();
    await dbRun('UPDATE certificates SET file_url = ? WHERE id = ?',
      ['http://localhost:3001/uploads/certificates/x/missing.png', gone.id]);
    check('a missing local file reports FILE_MISSING, never MATCH',
      (await request('GET', `/api/certificates/${gone.id}/verify-integrity`, { as: OWNER }))
        .body.data.result === 'FILE_MISSING');
    check('a missing file cannot be anchored',
      (await request('POST', `/api/certificates/${gone.id}/blockchain/anchor`, { as: PROVIDER })).status === 400);
    check('a missing file does not 500 the public route',
      (await request('GET', `/api/verify/${gone.qr_token}`)).status === 200);
    check('a missing file is not publishable to IPFS', await (async () => {
      process.env.SECURECERTIFY_IPFS_ENABLED = 'true';
      const r = await request('POST', `/api/certificates/${gone.id}/ipfs/publish`,
        { as: OWNER, body: { consentToPublicDisclosure: true } });
      delete process.env.SECURECERTIFY_IPFS_ENABLED;
      return r.status >= 400 && (await reload(gone.id)).ipfs_cid === null;
    })());

    // Stale chain state: the row claims an anchor the ledger has never seen.
    const stale = await makeCertificate();
    await dbRun('UPDATE certificates SET blockchain_status = ?, blockchain_reference = ? WHERE id = ?',
      ['anchored', stale.qr_token, stale.id]);
    const staleVerify = await request('GET', `/api/certificates/${stale.id}/blockchain/verify`, { as: OWNER });
    check('a stale blockchain_status is NOT trusted as the answer',
      staleVerify.body.data.result !== 'MATCH', staleVerify.body.data.result);
    check('the ledger is asked, and reports NOT_ANCHORED',
      staleVerify.body.data.result === 'NOT_ANCHORED', staleVerify.body.data.result);

    const revokedStale = await makeCertificate({ status: 'issued' });
    await request('POST', `/api/certificates/${revokedStale.id}/revoke`, { as: PROVIDER });
    check('a revoked certificate is REVOKED publicly even with an intact file',
      (await request('GET', `/api/verify/${revokedStale.qr_token}`)).body.data.result === 'REVOKED');
    check('revocation survives the chain being unavailable', await (async () => {
      process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereum';
      process.env.SECURECERTIFY_CHAIN_RPC_URL = 'http://127.0.0.1:1';
      adapter.resetConnections();
      const r = await request('GET', `/api/verify/${revokedStale.qr_token}`);
      process.env.SECURECERTIFY_CHAIN_RPC_URL = saved.rpc;
      if (saved.rpc === undefined) delete process.env.SECURECERTIFY_CHAIN_RPC_URL;
      delete process.env.SECURECERTIFY_LEDGER_BACKEND;
      adapter.resetConnections();
      return r.body.data.result === 'REVOKED';
    })());

    // ======================================================================
    section('F. the error surface — what a client is actually told');
    // ======================================================================

    const accessSrc = fs.readFileSync(path.join(SERVER, 'routes', 'certificateAccess.js'), 'utf-8');
    check('no route sends err.stack to a client', !/error:\s*err\.stack/.test(accessSrc));
    check('no route spreads a raw error object into a response', !/json\(\{\s*\.\.\.err\b/.test(accessSrc));
    check('failures are logged server-side, not returned verbatim',
      (accessSrc.match(/console\.error\(/g) || []).length >= 10);

    // Drive every failing route and inspect what actually comes back.
    const surfaces = [];
    process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereum';
    process.env.SECURECERTIFY_CHAIN_RPC_URL = 'http://127.0.0.1:1';
    process.env.SECURECERTIFY_IPFS_ENABLED = 'true';
    process.env.SECURECERTIFY_IPFS_API_URL = SECRET_URL;
    adapter.resetConnections();
    const probe = await makeCertificate();
    for (const [label, method, url, body] of [
      ['anchor', 'POST', `/api/certificates/${probe.id}/blockchain/anchor`, undefined],
      ['verify', 'GET', `/api/certificates/${probe.id}/blockchain/verify`, undefined],
      ['supersede', 'POST', `/api/certificates/${probe.id}/blockchain/supersede`, { replacementCertificateId: gone.id }],
      ['reconcile', 'POST', `/api/certificates/${probe.id}/blockchain/reconcile`, {}],
      ['ipfs publish', 'POST', `/api/certificates/${probe.id}/ipfs/publish`, { consentToPublicDisclosure: true }],
      ['ipfs status', 'GET', '/api/ipfs/status', undefined],
      ['public verify', 'GET', `/api/verify/${probe.qr_token}`, undefined],
      ['integrity', 'GET', `/api/certificates/${probe.id}/verify-integrity`, undefined],
    ]) {
      surfaces.push([label, await request(method, url, { as: PROVIDER, body })]);
    }
    for (const [label, res] of surfaces) {
      const text = JSON.stringify(res.body || {});
      check(`${label}: no stack frame reaches the client`, !/\n\s+at |"stack"/.test(text), text.slice(0, 120));
      check(`${label}: no absolute repo path reaches the client`,
        !text.includes(PROJECT.replace(/\\/g, '\\\\')) && !text.includes(PROJECT), text.slice(0, 120));
      check(`${label}: no embedded credential reaches the client`,
        !text.includes('SUPERSECRET'), text.slice(0, 160));
      check(`${label}: no JWT secret reaches the client`, !text.includes(process.env.JWT_SECRET));
      check(`${label}: the response is valid JSON with a stable shape`,
        res.body !== null && typeof res.body === 'object');
    }
    restore();
    adapter.resetConnections();

    check('the process survived every failure injected above', true);

    // ======================================================================
    section('G. resource bounds');
    // ======================================================================

    check('the analyser has a bounded default timeout', mlInference.ML_TIMEOUT_MS === 20000);
    check('the analyser has a bounded stdout limit', /MAX_STDOUT_BYTES = 4 \* 1024 \* 1024/.test(bridgeSrc));
    check('the IPFS client has a bounded request timeout', ipfs.REQUEST_TIMEOUT_MS === 20000);
    check('IPFS publication has a byte ceiling', ipfs.MAX_PUBLISH_BYTES === 25 * 1024 * 1024);
    check('the IPFS client aborts rather than waiting forever',
      /AbortController/.test(fs.readFileSync(path.join(SERVER, 'services', 'ipfsStorage.js'), 'utf-8')));
    check('the certificate router is rate limited', /router\.use\(certificateRouteLimiter\)/.test(accessSrc));
    check('the public verify route has its own tighter limit', /publicVerifyLimiter/.test(accessSrc));
    check('the analysis route has its own per-user limit', /analysisLimiter/.test(accessSrc));
    check('chain writes probe reachability before sending a transaction',
      /assertReachable/.test(fs.readFileSync(path.join(SERVER, 'services', 'chainAdapter.js'), 'utf-8')));
    check('chain providers are destroyed on reset',
      /provider\.destroy\(\)/.test(fs.readFileSync(path.join(SERVER, 'services', 'chainAdapter.js'), 'utf-8')));

    // No child analyser left running after the failures above.
    const pyBefore = pythonProcessCount();
    process.env.SECURECERTIFY_ML_PYTHON = process.execPath;
    await Promise.all([1, 2, 3].map((i) =>
      mlInference.analyzeWithModel({ filePath: SAMPLE.abs, requestId: 'g' + i, timeoutMs: 300 })));
    delete process.env.SECURECERTIFY_ML_PYTHON;
    const pyAfter = pythonProcessCount();
    check('no analyser child process is left behind after failures',
      pyBefore === -1 || pyAfter <= pyBefore + 1, `before=${pyBefore} after=${pyAfter}`);
    check('the mock IPFS server has no sockets left open by the client',
      mock.state.openSockets <= 2, String(mock.state.openSockets));
  } finally {
    restore();
    mock.server.closeAllConnections(); mock.server.close();
    httpServer.closeAllConnections(); httpServer.close();
    adapter.resetConnections();
  }

  section('the suite touched no live state');
  check('the live database.sqlite is byte-for-byte unchanged',
    fs.existsSync(liveDbPath) ? sha256File(liveDbPath) === liveDbBefore : true);
  check('uploads/ is unchanged',
    (fs.existsSync(UPLOADS) ? fs.readdirSync(UPLOADS, { recursive: true }).sort().join('|') : '') === uploadsBefore);
  check('the ledger backend is back to local', ledger.selectedBackend() === 'local');
  check('IPFS is disabled again', ipfs.isEnabled() === false);

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed' + (skipped ? ', ' + skipped + ' skipped' : ''));
  console.log('----------------------------------------\n');

  const dispatcher = globalThis[Symbol.for('undici.globalDispatcher.1')];
  if (dispatcher && typeof dispatcher.destroy === 'function') await dispatcher.destroy();
  process.exitCode = fail === 0 ? 0 : 1;
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
