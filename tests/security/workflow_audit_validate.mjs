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
 * Phase 5A — complete certificate workflow audit.
 *
 * The B1-B15 suites each guard one finding, and the 3A/4C-4F suites each guard
 * one subsystem. What none of them answer is the audit question: after AI,
 * Ethereum and IPFS were added, does EVERY route still admit exactly the actors
 * the original access model admits, and no others?
 *
 * Part A is therefore a MATRIX, not a list: every certificate route crossed
 * with every kind of actor, with the expected verdict declared up front. A new
 * route that forgets an authorization check, or copies the wrong rule, fails
 * here without anyone having to think to write a test for it.
 *
 * A. authorization matrix - 10 routes x 10 actors
 * B. provider workflow    - upload, issuance, server-side SHA-256, QR
 * C. student workflow     - ownership, sharing, grant permissions
 * D. interviewer workflow - what a grant does and does not confer
 * E. public workflow      - QR verification, revoked, superseded, privacy
 * F. integrity            - unchanged, modified, missing, mismatched, chain drift
 * G. AI                   - advisory only, UNKNOWN preserved, never authoritative
 * H. blockchain + IPFS    - backend selection and cross-subsystem invariants
 *
 * Runs against an in-memory database and read-only uploads fixtures. The live
 * database.sqlite is never opened and uploads/ is never written.
 */
import fs from 'fs';
import http from 'http';
import path from 'path';
import crypto from 'crypto';
import Module from 'module';
import express from 'express';
import jwt from 'jsonwebtoken';
import sqlite3 from 'sqlite3';

const PROJECT = __dirname;
const SERVER = path.join(PROJECT, 'backend');
const UPLOADS = path.join(PROJECT, 'uploads');

// ---- in-memory database ---------------------------------------------------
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

let QR_SEQ = 0;
stub('db.cjs', {
  query: dbQuery,
  run: dbRun,
  ready: Promise.resolve(),
  ensureCertificateIpfsColumns: async () => {},
  // The real implementation draws from the CSPRNG (B12) and retries on
  // collision. Determinism matters more here than entropy, and B12 already
  // guards the generator itself.
  generateUniqueQrToken: async () => { QR_SEQ += 1; return 'audit_qr_' + QR_SEQ + '_' + crypto.randomBytes(6).toString('hex'); },
});

// The AI envelope is driven directly in Part G; OCR is not under audit here.
let AI_ENVELOPE = null;
let OCR_RESULT = { status: 'completed', data: { text: 'BSc Computer Science' } };
stub('ocr.cjs', { runOcr: async () => OCR_RESULT });
stub('mlInference.cjs', { analyzeWithModel: async () => AI_ENVELOPE });

const certRouter = await import(path.join(SERVER, 'routes', 'certificateAccess.js'));
const dataRouter = await import(path.join(SERVER, 'routes', 'data.js'));
const ledger = await import(path.join(SERVER, 'services', 'ledger.js'));
const adapter = await import(path.join(SERVER, 'services', 'chainAdapter.js'));
const ipfs = await import(path.join(SERVER, 'services', 'ipfsStorage.js'));
const { analyzeCertificate } = await import(path.join(SERVER, 'services', 'certificateAnalysis.js'));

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

// ---- read-only uploads fixtures ------------------------------------------
function findSamples() {
  const dir = path.join(UPLOADS, 'certificates');
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const owner of fs.readdirSync(dir)) {
    const ownerDir = path.join(dir, owner);
    if (!fs.statSync(ownerDir).isDirectory()) continue;
    for (const f of fs.readdirSync(ownerDir)) {
      out.push({ abs: path.join(ownerDir, f),
        url: `http://localhost:3001/uploads/certificates/${owner}/${f}`,
        type: path.extname(f).slice(1).toLowerCase() });
    }
  }
  return out;
}
const SAMPLES = findSamples();
const SAMPLE = SAMPLES.find((s) => s.type === 'png' || s.type === 'jpg') || SAMPLES[0];
// A file with DIFFERENT CONTENT, used as the "someone swapped the document"
// case. Several uploads fixtures are byte-identical copies, so selecting by
// path would silently produce a file that still hashes to the same value and
// the mismatch assertions would pass for the wrong reason.
const OTHER = SAMPLE
  ? SAMPLES.find((s) => sha256File(s.abs) !== sha256File(SAMPLE.abs))
  : null;

// ---- actors ---------------------------------------------------------------
const ACTORS = {
  admin:     { id: 'a-admin', role: 'student_admin' },
  owner:     { id: 'a-owner', role: 'student' },
  provider:  { id: 'a-prov', role: 'certificate_provider' },
  ivView:    { id: 'a-iv-view', role: 'interviewer' },
  ivVerify:  { id: 'a-iv-verify', role: 'interviewer' },
  ivFull:    { id: 'a-iv-full', role: 'interviewer' },
  ivRevoked: { id: 'a-iv-revoked', role: 'interviewer' },
  ivExpired: { id: 'a-iv-expired', role: 'interviewer' },
  ivNoGrant: { id: 'a-iv-none', role: 'interviewer' },
  stranger:  { id: 'a-stranger', role: 'student' },
  anon:      null,
};
const tokenFor = (u) => jwt.sign({ id: u.id, email: u.id + '@example.test', jti: crypto.randomUUID() },
  process.env.JWT_SECRET, { expiresIn: '1h' });

let PORT = 0;
// Every request comes from its own synthetic source address.
//
// server/certificateAccess.cjs mounts a router-level limiter of 120 requests
// per minute per IP (B9). This audit makes several hundred - ten actors across
// ten routes, then eight more sections - and from a single address it trips
// that limiter and starts returning 429, which this suite would read as
// "denied", silently turning authorization assertions into rate-limit
// assertions. Ten different people probing ten routes genuinely do arrive from
// ten different addresses, so this is the realistic shape as well as the
// workable one. The limiter itself is B9's subject and is asserted to still be
// mounted in Part D.
let SOURCE = 0;
function request(method, pathname, { as, body, ip } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    SOURCE += 1;
    const headers = { 'x-forwarded-for': ip || ('10.' + ((SOURCE >> 16) & 255) + '.' + ((SOURCE >> 8) & 255) + '.' + (SOURCE & 255)) };
    if (as) headers.authorization = 'Bearer ' + tokenFor(as);
    if (payload) { headers['content-type'] = 'application/json'; headers['content-length'] = payload.length; }
    const req = http.request({ host: '127.0.0.1', port: PORT, method, path: pathname, headers }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks);
        let parsed = null;
        try { parsed = JSON.parse(raw.toString()); } catch (_e) { parsed = null; }
        resolve({ status: res.statusCode, body: parsed, raw, headers: res.headers });
      });
    });
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

// ---- mock Kubo ------------------------------------------------------------
const MOCK_CID = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';
function startMockKubo() {
  const state = { adds: 0 };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      if (req.url.startsWith('/api/v0/version')) return res.end(JSON.stringify({ Version: '0.29.0-mock' }));
      if (req.url.startsWith('/api/v0/add')) {
        state.adds += 1;
        return res.end(JSON.stringify({ Name: 'certificate', Hash: MOCK_CID, Size: '1' }));
      }
      res.end('{}');
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve({ server, state, port: server.address().port }));
  });
}

// ---- fixtures -------------------------------------------------------------
let seq = 0;
async function makeCertificate({ status = 'issued', sample = SAMPLE, hash = undefined } = {}) {
  seq += 1;
  const id = 'c5a-' + seq + '-' + crypto.randomBytes(4).toString('hex');
  const token = 'qr5a_' + crypto.randomBytes(12).toString('hex');
  await dbRun(
    `INSERT INTO certificates (id, provider_id, student_id, student_uid, certificate_name,
       file_url, file_type, status, issued_at, sha256_hash, qr_token)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    [id, ACTORS.provider.id, ACTORS.owner.id, 'UID-5A', 'BSc Computer Science',
     sample.url, sample.type, status, new Date().toISOString(),
     hash === undefined ? sha256File(sample.abs) : hash, token]
  );
  return (await dbQuery('SELECT * FROM certificates WHERE id = ?', [id]))[0];
}
async function grant(certId, interviewerId, permissions, { revoked = false, expired = false } = {}) {
  await dbRun(
    `INSERT INTO certificate_access_grants
       (id, certificate_id, owner_user_id, interviewer_user_id, permissions, expires_at, revoked_at)
     VALUES (?,?,?,?,?,?,?)`,
    [crypto.randomUUID(), certId, ACTORS.owner.id, interviewerId, JSON.stringify(permissions),
     expired ? '2000-01-01T00:00:00.000Z' : null,
     revoked ? new Date().toISOString() : null]
  );
}
const reload = async (id) => (await dbQuery('SELECT * FROM certificates WHERE id = ?', [id]))[0];

(async () => {
  if (!SAMPLE || !OTHER) {
    console.log('  FAIL  two distinct certificate files exist in uploads/');
    console.log('\n  0 passed, 1 failed\n');
    process.exitCode = 1;
    return;
  }

  await dbRun(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, encrypted_password TEXT, user_code TEXT)`);
  await dbRun(`CREATE TABLE user_roles (id TEXT PRIMARY KEY, user_id TEXT, role TEXT)`);
  await dbRun(`CREATE TABLE profiles (id TEXT PRIMARY KEY, email TEXT, full_name TEXT, student_uid TEXT)`);
  await dbRun(`CREATE TABLE access_requests (
    id TEXT PRIMARY KEY, interviewer_id TEXT NOT NULL, student_id TEXT NOT NULL,
    student_uid TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'pending',
    requested_at DATETIME DEFAULT CURRENT_TIMESTAMP, responded_at DATETIME,
    approved_certificate_ids TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
  await dbRun(`CREATE TABLE certificate_access_grants (
    id TEXT PRIMARY KEY, certificate_id TEXT NOT NULL, owner_user_id TEXT NOT NULL,
    interviewer_user_id TEXT NOT NULL, permissions TEXT NOT NULL DEFAULT '["view","verify","download"]',
    access_request_id TEXT, granted_at DATETIME DEFAULT CURRENT_TIMESTAMP, expires_at DATETIME,
    revoked_at DATETIME, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
  await dbRun(`CREATE TABLE certificate_blockchain_ledger (
    block_index INTEGER PRIMARY KEY, certificate_id TEXT NOT NULL,
    certificate_reference TEXT NOT NULL, sha256_hash TEXT NOT NULL,
    anchored_at DATETIME NOT NULL, previous_block_hash TEXT, block_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1)`);
  await dbRun(`CREATE TABLE certificates (
    id TEXT PRIMARY KEY, provider_id TEXT NOT NULL, student_id TEXT, student_uid TEXT,
    certificate_name TEXT, file_url TEXT, file_type TEXT, status TEXT, issued_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    sha256_hash TEXT, qr_token TEXT, certificate_ocr_status TEXT, certificate_ocr_data TEXT,
    certificate_ocr_processed_at DATETIME, certificate_ai_status TEXT, certificate_ai_analysis TEXT,
    certificate_ai_analyzed_at DATETIME, blockchain_status TEXT, blockchain_tx_hash TEXT,
    blockchain_anchored_at DATETIME, blockchain_reference TEXT, revoked_at DATETIME,
    ipfs_cid TEXT, ipfs_published_at DATETIME)`);

  // user_code is server-generated and pattern-checked as USR-XXXXXXXX; a code
  // outside that shape is refused before any lookup happens.
  let codeSeq = 0;
  for (const [name, a] of Object.entries(ACTORS)) {
    if (!a) continue;
    codeSeq += 1;
    a.userCode = 'USR-' + String(codeSeq).padStart(2, '0') + 'AUDIT0'.slice(0, 6);
    await dbRun('INSERT INTO users (id, email, encrypted_password, user_code) VALUES (?,?,?,?)',
      [a.id, a.id + '@example.test', 'x', a.userCode]);
    await dbRun('INSERT INTO user_roles (id, user_id, role) VALUES (?,?,?)',
      [crypto.randomUUID(), a.id, a.role]);
    await dbRun('INSERT INTO profiles (id, email, full_name, student_uid) VALUES (?,?,?,?)',
      [a.id, a.id + '@example.test', 'Test ' + name, name === 'owner' ? 'UID-5A' : null]);
  }

  const app = express();
  // Harness-only: makes x-forwarded-for the source of req.ip so each simulated
  // actor gets its own limiter bucket. server/index.cjs does NOT set this, and
  // this suite does not modify it.
  app.set('trust proxy', true);
  app.use(express.json());
  app.use('/api', dataRouter);
  app.use('/api', certRouter);
  const httpServer = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  PORT = httpServer.address().port;

  const mock = await startMockKubo();
  const saved = {
    backend: process.env.SECURECERTIFY_LEDGER_BACKEND,
    rpc: process.env.SECURECERTIFY_CHAIN_RPC_URL,
    ipfsOn: process.env.SECURECERTIFY_IPFS_ENABLED,
    ipfsUrl: process.env.SECURECERTIFY_IPFS_API_URL,
  };

  try {
    // ======================================================================
    section('A. authorization matrix — every route x every actor');
    // ======================================================================

    const subject = await makeCertificate();
    const replacement = await makeCertificate();
    await grant(subject.id, ACTORS.ivView.id, ['view']);
    await grant(subject.id, ACTORS.ivVerify.id, ['view', 'verify']);
    await grant(subject.id, ACTORS.ivFull.id, ['view', 'verify', 'download']);
    await grant(subject.id, ACTORS.ivRevoked.id, ['view', 'verify', 'download'], { revoked: true });
    await grant(subject.id, ACTORS.ivExpired.id, ['view', 'verify', 'download'], { expired: true });
    await grant(replacement.id, ACTORS.ivFull.id, ['view', 'verify', 'download']);

    // Who each route is SUPPOSED to admit. Declared here rather than derived
    // from the code, so the code is measured against the access model instead
    // of against itself.
    const READ_VERIFY = ['admin', 'owner', 'provider', 'ivVerify', 'ivFull'];
    const NARROW_WRITE = ['admin', 'owner', 'provider'];
    const VIEW_INLINE = ['admin', 'owner', 'provider', 'ivView', 'ivVerify', 'ivFull'];
    const DOWNLOAD = ['admin', 'owner', 'provider', 'ivFull'];

    const ROUTES = [
      { name: 'GET  download?disposition=inline', method: 'GET',
        url: (c) => `/api/certificates/${c.id}/download?disposition=inline`, allow: VIEW_INLINE },
      { name: 'GET  download (attachment)', method: 'GET',
        url: (c) => `/api/certificates/${c.id}/download`, allow: DOWNLOAD },
      { name: 'GET  verify-integrity', method: 'GET',
        url: (c) => `/api/certificates/${c.id}/verify-integrity`, allow: READ_VERIFY },
      { name: 'GET  analysis  (AI, Phase 3A)', method: 'GET',
        url: (c) => `/api/certificates/${c.id}/analysis`, allow: READ_VERIFY },
      { name: 'GET  blockchain/verify  (4C)', method: 'GET',
        url: (c) => `/api/certificates/${c.id}/blockchain/verify`, allow: READ_VERIFY },
      { name: 'POST blockchain/anchor  (4C)', method: 'POST',
        url: (c) => `/api/certificates/${c.id}/blockchain/anchor`, allow: NARROW_WRITE },
      { name: 'POST blockchain/supersede  (4D)', method: 'POST',
        url: (c) => `/api/certificates/${c.id}/blockchain/supersede`, allow: NARROW_WRITE,
        body: () => ({ replacementCertificateId: replacement.id }) },
      { name: 'POST blockchain/reconcile  (4D)', method: 'POST',
        url: (c) => `/api/certificates/${c.id}/blockchain/reconcile`, allow: NARROW_WRITE, body: () => ({}) },
      { name: 'POST ipfs/publish  (4E)', method: 'POST',
        url: (c) => `/api/certificates/${c.id}/ipfs/publish`, allow: NARROW_WRITE,
        body: () => ({ consentToPublicDisclosure: true }) },
      { name: 'POST revoke', method: 'POST',
        url: (c) => `/api/certificates/${c.id}/revoke`, allow: NARROW_WRITE },
    ];

    // IPFS stays OFF for the matrix so publish cannot actually publish while
    // probing it with ten different actors: authorization must be decided
    // before availability, and this proves it is.
    delete process.env.SECURECERTIFY_IPFS_ENABLED;
    delete process.env.SECURECERTIFY_LEDGER_BACKEND;

    for (const route of ROUTES) {
      const denied = [];
      const admitted = [];
      for (const [name, actor] of Object.entries(ACTORS)) {
        const res = await request(route.method, route.url(subject),
          { as: actor || undefined, body: route.body ? route.body() : undefined });
        // 401/403 are refusals. Anything else means the request got past
        // authorization, whatever it then did with it.
        (res.status === 401 || res.status === 403 ? denied : admitted).push(name);
      }
      const expected = route.allow.slice().sort().join(',');
      const actual = admitted.slice().sort().join(',');
      check(`${route.name}  admits exactly ${route.allow.join('/')}`, expected === actual,
        'got: ' + (actual || '(nobody)'));
      check(`${route.name}  refuses unauthenticated callers`, denied.includes('anon'));
      check(`${route.name}  refuses an interviewer with no grant`, denied.includes('ivNoGrant'));
      check(`${route.name}  refuses a REVOKED grant`, denied.includes('ivRevoked'));
      check(`${route.name}  refuses an EXPIRED grant`, denied.includes('ivExpired'));
      check(`${route.name}  refuses an unrelated user`, denied.includes('stranger'));
      if (route.allow === NARROW_WRITE) {
        check(`${route.name}  admits NO interviewer, whatever the grant says`,
          !admitted.some((a) => a.startsWith('iv')), admitted.join(','));
      }
    }

    // ======================================================================
    section('B. provider workflow — upload, issuance, SHA-256, QR');
    // ======================================================================

    const storageSrc = fs.readFileSync(path.join(SERVER, 'storage.cjs'), 'utf-8');
    check('only providers and admins may upload',
      /\['certificate_provider', 'student_admin'\]\.includes\(req\.authUser\.role\)/.test(storageSrc));
    check('the uploader identity comes from the JWT, not the request body',
      /\$\{req\.authUser\.id\}/.test(storageSrc) && !/req\.body\.(provider|user)/.test(storageSrc));
    check('uploads are magic-byte checked, not trusted by extension',
      /magicBytesMatch/.test(storageSrc));
    check('a rejected upload is removed from disk', /safeUnlink\(req\.file\.path\)/.test(storageSrc));
    check('the storage bucket is pinned to an allow-list', /ALLOWED_BUCKET/.test(storageSrc));

    // A provider who tries to dictate the fingerprint or the QR token is not
    // quietly overridden - the whole insert is REFUSED, which is the stronger
    // behaviour and worth pinning as such.
    const baseIssue = {
      provider_id: ACTORS.provider.id, student_id: ACTORS.owner.id, student_uid: 'UID-5A',
      certificate_name: 'MSc Audit', file_url: SAMPLE.url, file_type: SAMPLE.type,
      status: 'issued', issued_at: new Date().toISOString(),
    };
    for (const [field, value] of [['sha256_hash', 'f'.repeat(64)],
      ['qr_token', 'attacker-chosen-token'], ['blockchain_status', 'anchored'],
      ['ipfs_cid', MOCK_CID], ['revoked_at', '2020-01-01']]) {
      const res = await request('POST', '/api/query', { as: ACTORS.provider, body: {
        table: 'certificates', method: 'insert', data: Object.assign({}, baseIssue, { [field]: value }) } });
      check('a client-supplied ' + field + ' is REFUSED at issuance, not merely ignored',
        res.status === 400 && /Invalid field/.test((res.body && res.body.error) || ''),
        res.status + ' ' + JSON.stringify(res.body));
    }

    // Issuance through the real data route: the provider inserts a certificate
    // and the server fills in the fingerprint and QR token itself.
    const issued = await request('POST', '/api/query', { as: ACTORS.provider, body: {
      table: 'certificates', method: 'insert', data: baseIssue } });
    check('a provider can issue a certificate', issued.status === 200, JSON.stringify(issued.body));
    const issuedRow = issued.body?.data?.[0];
    check('issuance returns the created row', !!issuedRow);
    if (issuedRow) {
      const stored = await reload(issuedRow.id);
      check('the SHA-256 is computed server-side from the file on disk',
        stored.sha256_hash === sha256File(SAMPLE.abs), stored.sha256_hash);
      check('the fingerprint is a real digest, not a client-chosen value',
        stored.sha256_hash !== 'f'.repeat(64) && /^[0-9a-f]{64}$/.test(stored.sha256_hash));
      check('the QR token is generated server-side',
        typeof stored.qr_token === 'string' && stored.qr_token.startsWith('audit_qr_'));
      check('the QR token is unguessable and not client-chosen',
        stored.qr_token !== 'attacker-chosen-token' && stored.qr_token.length >= 12);
      check('the QR token is not derived from the certificate id',
        !stored.qr_token.includes(stored.id));
      check('issuance does not anchor or publish anything by itself',
        stored.blockchain_status === null && stored.ipfs_cid === null);
    }

    check('a student cannot issue a certificate to themselves',
      [401, 403].includes((await request('POST', '/api/query', { as: ACTORS.owner, body: {
        table: 'certificates', method: 'insert',
        data: { provider_id: ACTORS.provider.id, student_id: ACTORS.owner.id, student_uid: 'UID-5A',
          certificate_name: 'Forged', file_url: SAMPLE.url, file_type: SAMPLE.type, status: 'issued' },
      } })).status));
    check('an interviewer cannot issue a certificate',
      [401, 403].includes((await request('POST', '/api/query', { as: ACTORS.ivFull, body: {
        table: 'certificates', method: 'insert',
        data: { provider_id: ACTORS.provider.id, student_id: ACTORS.owner.id, student_uid: 'UID-5A',
          certificate_name: 'Forged', file_url: SAMPLE.url, file_type: SAMPLE.type, status: 'issued' },
      } })).status));

    // ======================================================================
    section('C. student workflow — ownership, sharing, grant shape');
    // ======================================================================

    const owned = await request('POST', '/api/query', { as: ACTORS.owner, body: {
      table: 'certificates', method: 'select',
      filters: [{ type: 'eq', column: 'student_id', value: ACTORS.owner.id }] } });
    check('a student can list their own certificates', owned.status === 200);
    check('every returned certificate belongs to them',
      (owned.body.data || []).every((c) => c.student_id === ACTORS.owner.id));
    check('the owner does receive their own qr_token (they print the QR)',
      (owned.body.data || []).every((c) => 'qr_token' in c));

    const others = await request('POST', '/api/query', { as: ACTORS.stranger, body: {
      table: 'certificates', method: 'select',
      filters: [{ type: 'eq', column: 'student_id', value: ACTORS.owner.id }] } });
    check('an unrelated student sees none of them',
      others.status !== 200 || (others.body.data || []).length === 0,
      JSON.stringify((others.body?.data || []).length));

    const shared = await request('POST', '/api/certificates/share',
      { as: ACTORS.owner, body: { certificateIds: [subject.id], interviewerUserCode: ACTORS.ivNoGrant.userCode, permissions: ['view'] } });
    check('an owner can share their own certificate', [200, 201].includes(shared.status),
      JSON.stringify(shared.body));
    check('a stranger cannot share someone else\'s certificate',
      [400, 403, 404].includes((await request('POST', '/api/certificates/share',
        { as: ACTORS.stranger, body: { certificateIds: [subject.id], interviewerUserCode: ACTORS.ivNoGrant.userCode, permissions: ['view'] } })).status));
    check('an interviewer cannot re-share a certificate they were granted',
      [400, 403, 404].includes((await request('POST', '/api/certificates/share',
        { as: ACTORS.ivFull, body: { certificateIds: [subject.id], interviewerUserCode: ACTORS.ivView.userCode, permissions: ['view'] } })).status));

    check('a malformed User ID is refused before any lookup',
      (await request('POST', '/api/certificates/share', { as: ACTORS.owner, body: {
        certificateIds: [subject.id], interviewerUserCode: "' OR 1=1 --", permissions: ['view'] } })).status === 400);
    check('sharing with a non-interviewer account is refused',
      (await request('POST', '/api/certificates/share', { as: ACTORS.owner, body: {
        certificateIds: [subject.id], interviewerUserCode: ACTORS.stranger.userCode,
        permissions: ['view'] } })).status === 400);

    const myShares = await request('GET', '/api/certificates/my-shares', { as: ACTORS.owner });
    check('an owner can list who they shared with', myShares.status === 200);
    const myAccess = await request('GET', '/api/certificates/my-access', { as: ACTORS.ivFull });
    check('an interviewer can list what they were granted', myAccess.status === 200);
    check('the granted list does not carry the qr_token',
      !JSON.stringify(myAccess.body).includes(subject.qr_token));

    // ======================================================================
    section('D. interviewer workflow — what a grant does and does not confer');
    // ======================================================================

    const ivSelect = await request('POST', '/api/query', { as: ACTORS.ivFull, body: {
      table: 'certificates', method: 'select',
      filters: [{ type: 'eq', column: 'id', value: subject.id }] } });
    check('a granted interviewer can read the certificate row', ivSelect.status === 200);
    const ivRow = (ivSelect.body.data || [])[0];
    check('B1 holds: the interviewer row withholds qr_token', ivRow && !('qr_token' in ivRow),
      ivRow && Object.keys(ivRow).join(','));
    check('B1 holds: the interviewer row withholds sha256_hash', ivRow && !('sha256_hash' in ivRow));
    check('the interviewer row withholds file_url', ivRow && !('file_url' in ivRow));
    check('the interviewer row withholds the IPFS CID', ivRow && !('ipfs_cid' in ivRow),
      ivRow && Object.keys(ivRow).join(','));

    check('a view-only grant cannot download (B2 unchanged)',
      (await request('GET', `/api/certificates/${subject.id}/download`, { as: ACTORS.ivView })).status === 403);
    check('a view-only grant CAN still view inline (B2 unchanged)',
      (await request('GET', `/api/certificates/${subject.id}/download?disposition=inline`,
        { as: ACTORS.ivView })).status === 200);
    check('a view-only grant cannot verify integrity',
      (await request('GET', `/api/certificates/${subject.id}/verify-integrity`, { as: ACTORS.ivView })).status === 403);
    check('a verify grant CAN verify integrity',
      (await request('GET', `/api/certificates/${subject.id}/verify-integrity`, { as: ACTORS.ivVerify })).status === 200);

    const escalate = await request('POST', '/api/query', { as: ACTORS.ivFull, body: {
      table: 'certificate_access_grants', method: 'update',
      data: { permissions: '["view","verify","download"]' },
      filters: [{ type: 'eq', column: 'interviewer_user_id', value: ACTORS.ivView.id }] } });
    check('an interviewer cannot escalate by editing the grant', escalate.status !== 200,
      escalate.status + ' ' + JSON.stringify(escalate.body));
    check('the grants table is not reachable through /api/query at all',
      escalate.status === 400 || escalate.status === 403, String(escalate.status));
    check('the view-only grant was NOT modified',
      JSON.parse((await dbQuery(
        'SELECT permissions FROM certificate_access_grants WHERE interviewer_user_id = ? AND certificate_id = ?',
        [ACTORS.ivView.id, subject.id]))[0].permissions).join(',') === 'view');
    check('an interviewer cannot edit the certificate',
      [401, 403].includes((await request('POST', '/api/query', { as: ACTORS.ivFull, body: {
        table: 'certificates', method: 'update', data: { status: 'issued' },
        filters: [{ type: 'eq', column: 'id', value: subject.id }] } })).status));
    const peek = await request('POST', '/api/query', { as: ACTORS.ivView, body: {
      table: 'certificate_access_grants', method: 'select',
      filters: [{ type: 'eq', column: 'interviewer_user_id', value: ACTORS.ivFull.id }] } });
    check('an interviewer cannot read another interviewer grant',
      peek.status !== 200 || ((peek.body && peek.body.data) || []).length === 0,
      peek.status + ' ' + JSON.stringify(peek.body).slice(0, 100));

    check('B9 holds: the certificate router still carries a rate limiter',
      /router\.use\(certificateRouteLimiter\)/.test(
        fs.readFileSync(path.join(SERVER, 'routes', 'certificateAccess.js'), 'utf-8')));

    // Grant revocation must take effect immediately, on every route.
    const tempCert = await makeCertificate();
    await grant(tempCert.id, ACTORS.ivNoGrant.id, ['view', 'verify', 'download']);
    check('a fresh grant admits the interviewer',
      (await request('GET', `/api/certificates/${tempCert.id}/verify-integrity`, { as: ACTORS.ivNoGrant })).status === 200);
    await dbRun('UPDATE certificate_access_grants SET revoked_at = ? WHERE certificate_id = ? AND interviewer_user_id = ?',
      [new Date().toISOString(), tempCert.id, ACTORS.ivNoGrant.id]);
    for (const [label, url] of [
      ['verify-integrity', `/api/certificates/${tempCert.id}/verify-integrity`],
      ['analysis', `/api/certificates/${tempCert.id}/analysis`],
      ['blockchain/verify', `/api/certificates/${tempCert.id}/blockchain/verify`],
      ['inline view', `/api/certificates/${tempCert.id}/download?disposition=inline`],
    ]) {
      const rr = await request('GET', url, { as: ACTORS.ivNoGrant });
      check(`revoking the grant immediately blocks ${label}`,
        rr.status === 403, 'status=' + rr.status + ' body=' + JSON.stringify(rr.body).slice(0,120));
    }

    // ======================================================================
    section('E. public workflow — QR verification and privacy');
    // ======================================================================

    const active = await makeCertificate();
    const pubActive = await request('GET', `/api/verify/${active.qr_token}`);
    check('a valid certificate verifies publicly as VALID', pubActive.body.data.result === 'VALID');
    check('public verification requires no authentication', pubActive.status === 200);

    const PUBLIC_ALLOWLIST = ['blockchain', 'certificateName', 'certificateStatus',
      'fileType', 'integrity', 'issuedAt', 'reference', 'result', 'studentUid'];
    check('the public payload is exactly the known allow-list',
      Object.keys(pubActive.body.data).sort().join(',') === PUBLIC_ALLOWLIST.join(','),
      Object.keys(pubActive.body.data).sort().join(','));
    check('B15 holds: the SHA-256 is not in the public response',
      !JSON.stringify(pubActive.body).includes(active.sha256_hash));
    check('no storedHash/computedHash key survives anywhere',
      !/storedHash|computedHash/.test(JSON.stringify(pubActive.body)));
    check('the internal certificate id is not exposed',
      !JSON.stringify(pubActive.body).includes(active.id));
    check('the file URL is not exposed', !JSON.stringify(pubActive.body).includes('uploads/'));

    check('an unknown token is NOT_FOUND, not an error that leaks',
      (await request('GET', '/api/verify/' + crypto.randomBytes(16).toString('hex'))).body.data.result === 'NOT_FOUND');
    check('an over-long token is rejected as INVALID',
      (await request('GET', '/api/verify/' + 'a'.repeat(250))).body.data.result === 'INVALID');

    const revokedCert = await makeCertificate();
    await request('POST', `/api/certificates/${revokedCert.id}/revoke`, { as: ACTORS.provider });
    const pubRevoked = await request('GET', `/api/verify/${revokedCert.qr_token}`);
    check('a revoked certificate verifies publicly as REVOKED', pubRevoked.body.data.result === 'REVOKED');
    check('its file still hashes correctly', pubRevoked.body.data.integrity.result === 'MATCH');
    check('an intact fingerprint does NOT make a revoked certificate valid',
      pubRevoked.body.data.integrity.result === 'MATCH' && pubRevoked.body.data.result === 'REVOKED');
    check('the revoked public payload keeps the same allow-list',
      Object.keys(pubRevoked.body.data).sort().join(',') === PUBLIC_ALLOWLIST.join(','));

    // ======================================================================
    section('F. integrity — unchanged, modified, missing, mismatched');
    // ======================================================================

    check('an unchanged certificate reports MATCH',
      (await request('GET', `/api/certificates/${active.id}/verify-integrity`,
        { as: ACTORS.owner })).body.data.result === 'MATCH');

    // "Modified": the row points at a DIFFERENT real file than the one that was
    // fingerprinted - the same observable state as an edited document, without
    // writing to uploads/.
    const modified = await makeCertificate();
    await dbRun('UPDATE certificates SET file_url = ? WHERE id = ?', [OTHER.url, modified.id]);
    const modResult = await request('GET', `/api/certificates/${modified.id}/verify-integrity`, { as: ACTORS.owner });
    check('a modified certificate reports MISMATCH', modResult.body.data.result === 'MISMATCH',
      modResult.body.data.result);
    check('MISMATCH reports both hashes to an authorised caller',
      typeof modResult.body.data.storedHash === 'string' && typeof modResult.body.data.computedHash === 'string');
    check('a modified certificate is NOT reported VALID publicly',
      (await request('GET', `/api/verify/${modified.qr_token}`)).body.data.integrity.result === 'MISMATCH');
    check('and the public response still withholds both hashes',
      !JSON.stringify((await request('GET', `/api/verify/${modified.qr_token}`)).body)
        .match(/storedHash|computedHash/));

    const missing = await makeCertificate();
    await dbRun('UPDATE certificates SET file_url = ? WHERE id = ?',
      ['http://localhost:3001/uploads/certificates/nobody/gone.png', missing.id]);
    check('a missing file reports FILE_MISSING, never MATCH',
      (await request('GET', `/api/certificates/${missing.id}/verify-integrity`,
        { as: ACTORS.owner })).body.data.result === 'FILE_MISSING');
    check('a missing file is not silently treated as valid publicly',
      (await request('GET', `/api/verify/${missing.qr_token}`)).body.data.integrity.result === 'FILE_MISSING');

    const noFingerprint = await makeCertificate({ hash: null });
    check('a certificate with no fingerprint reports NO_FINGERPRINT',
      (await request('GET', `/api/certificates/${noFingerprint.id}/verify-integrity`,
        { as: ACTORS.owner })).body.data.result === 'NO_FINGERPRINT');
    check('a missing fingerprint is never reported as MATCH',
      (await request('GET', `/api/verify/${noFingerprint.qr_token}`)).body.data.integrity.result !== 'MATCH');

    check('a mismatched certificate cannot be anchored',
      (await request('POST', `/api/certificates/${modified.id}/blockchain/anchor`,
        { as: ACTORS.provider })).status === 400);
    check('a certificate with a missing file cannot be anchored',
      (await request('POST', `/api/certificates/${missing.id}/blockchain/anchor`,
        { as: ACTORS.provider })).status === 400);

    // ======================================================================
    section('G. AI — advisory only, never authoritative');
    // ======================================================================

    const aiCert = await makeCertificate();

    AI_ENVELOPE = { available: true, riskLevel: 'HIGH', score: 0.99,
      modelVersion: 'test', stage: 'classifier', evidence: [] };
    const aiHigh = await request('GET', `/api/certificates/${aiCert.id}/analysis`, { as: ACTORS.owner });
    check('the analysis route returns an AI block', aiHigh.status === 200 && !!aiHigh.body.data.aiAnalysis);
    check('a HIGH AI verdict does NOT revoke the certificate',
      (await reload(aiCert.id)).status === 'issued');
    check('a HIGH AI verdict does NOT change integrity',
      (await request('GET', `/api/certificates/${aiCert.id}/verify-integrity`,
        { as: ACTORS.owner })).body.data.result === 'MATCH');
    check('a HIGH AI verdict does NOT change public verification',
      (await request('GET', `/api/verify/${aiCert.qr_token}`)).body.data.result === 'VALID');
    const aiPublic = await request('GET', `/api/verify/${aiCert.qr_token}`);
    check('a HIGH AI verdict does NOT appear in the public payload',
      Object.keys(aiPublic.body.data).every((k) => !/^(ai|risk|model)/i.test(k)),
      Object.keys(aiPublic.body.data).join(','));
    check('no AI score or risk level leaks into the public response body',
      !/riskLevel|aiAnalysis|modelVersion/.test(JSON.stringify(aiPublic.body)));
    check('the AI block is marked non-authoritative',
      /advisory|not authoritative|non-authoritative/i.test(JSON.stringify(aiHigh.body.data.aiAnalysis)),
      JSON.stringify(aiHigh.body.data.aiAnalysis).slice(0, 200));

    // UNKNOWN must stay distinct from LOW, and an error must never become 0.
    const unknownCert = await makeCertificate();
    AI_ENVELOPE = null;
    const aiNone = await request('GET', `/api/certificates/${unknownCert.id}/analysis`, { as: ACTORS.owner });
    const aiNoneBlock = aiNone.body.data.aiAnalysis?.ai;
    check('with no model envelope the AI block still exists', !!aiNoneBlock);
    check('an absent model does not report LOW risk',
      !aiNoneBlock || aiNoneBlock.riskLevel !== 'LOW', JSON.stringify(aiNoneBlock));
    check('an absent model does not report a 0 score',
      !aiNoneBlock || aiNoneBlock.score !== 0, JSON.stringify(aiNoneBlock));
    check('an absent model says it is not authoritative',
      !!aiNoneBlock && /not authoritative|advisory/i.test(JSON.stringify(aiNoneBlock)));

    const errCert = await makeCertificate();
    AI_ENVELOPE = { available: false, reason: 'model unavailable', error: 'ENOENT' };
    const aiErr = await request('GET', `/api/certificates/${errCert.id}/analysis`, { as: ACTORS.owner });
    check('a model error still returns 200 with the rule-based analysis', aiErr.status === 200);
    check('a model error does not become a 0 score',
      !/"score":\s*0[,}]/.test(JSON.stringify(aiErr.body.data.aiAnalysis?.ai || {})));
    check('a model error does not become LOW risk',
      (aiErr.body.data.aiAnalysis?.ai?.riskLevel || 'UNKNOWN') !== 'LOW');
    check('the certificate is unaffected by a model error',
      (await reload(errCert.id)).status === 'issued');
    AI_ENVELOPE = null;

    check('the rule-based verdict is computed without the model',
      typeof analyzeCertificate({ ocrStatus: 'completed', ocrData: {},
        certificate: aiCert, ownerFullName: null, aiEnvelope: null }) === 'object');

    // ======================================================================
    section('H. blockchain + IPFS — backends, selection, cross-subsystem');
    // ======================================================================

    delete process.env.SECURECERTIFY_LEDGER_BACKEND;
    check('the ledger backend defaults to local', ledger.selectedBackend() === 'local');
    const localCert = await makeCertificate();
    const localAnchor = await request('POST', `/api/certificates/${localCert.id}/blockchain/anchor`,
      { as: ACTORS.provider });
    check('the local ledger still anchors', localAnchor.status === 200, JSON.stringify(localAnchor.body));
    check('local verification still answers',
      (await request('GET', `/api/certificates/${localCert.id}/blockchain/verify`,
        { as: ACTORS.owner })).body.data.result === 'MATCH');
    const localRevoke = await request('POST', `/api/certificates/${localCert.id}/revoke`, { as: ACTORS.provider });
    check('local revocation attempts no chain write', localRevoke.body.blockchain.attempted === false);
    check('and names the local backend', localRevoke.body.blockchain.backend === 'local');

    check('IPFS is disabled by default', ipfs.isEnabled() === false);
    check('publication is refused while disabled, even by the owner with consent',
      (await request('POST', `/api/certificates/${localCert.id}/ipfs/publish`,
        { as: ACTORS.owner, body: { consentToPublicDisclosure: true } })).status === 503);
    check('nothing was uploaded while disabled', mock.state.adds === 0);

    process.env.SECURECERTIFY_IPFS_ENABLED = 'true';
    process.env.SECURECERTIFY_IPFS_API_URL = `http://127.0.0.1:${mock.port}`;
    check('publication is still refused without consent',
      (await request('POST', `/api/certificates/${localCert.id}/ipfs/publish`,
        { as: ACTORS.owner, body: {} })).status === 400);
    check('still nothing uploaded', mock.state.adds === 0);

    const ipfsCert = await makeCertificate();
    const publishRes = await request('POST', `/api/certificates/${ipfsCert.id}/ipfs/publish`,
      { as: ACTORS.owner, body: { consentToPublicDisclosure: true } });
    check('an owner with explicit consent publishes successfully', publishRes.status === 200,
      JSON.stringify(publishRes.body));
    check('exactly one object was uploaded', mock.state.adds === 1);
    check('the CID is recorded', (await reload(ipfsCert.id)).ipfs_cid === MOCK_CID);

    // The cross-subsystem invariant this phase exists to check.
    await request('POST', `/api/certificates/${ipfsCert.id}/revoke`, { as: ACTORS.provider });
    const pubPublished = await request('GET', `/api/verify/${ipfsCert.qr_token}`);
    check('a published certificate that is revoked still reports REVOKED',
      pubPublished.body.data.result === 'REVOKED', pubPublished.body.data.result);
    check('the persisted CID does not leak into public verification',
      !JSON.stringify(pubPublished.body).includes(MOCK_CID));
    check('the CID is retained on the row - the disclosure is a historical fact',
      (await reload(ipfsCert.id)).ipfs_cid === MOCK_CID);
    check('a revoked, published certificate still cannot be downloaded by a view grant',
      (await request('GET', `/api/certificates/${ipfsCert.id}/download`, { as: ACTORS.ivView })).status === 403);
    delete process.env.SECURECERTIFY_IPFS_ENABLED;

    // ---- Ethereum backend ----
    process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereum';
    let live = false;
    if (adapter.isAvailable()) {
      try { await adapter.getContract({ as: 'none' }).totalCertificates(); live = true; } catch (_e) { live = false; }
    }
    if (!live) {
      skip('Ethereum registration / verification / revocation / supersession / reconciliation',
        'no Hardhat node reachable');
    } else {
      const ethCert = await makeCertificate();
      const ethAnchor = await request('POST', `/api/certificates/${ethCert.id}/blockchain/anchor`,
        { as: ACTORS.provider });
      check('Ethereum registration succeeds', ethAnchor.status === 200, JSON.stringify(ethAnchor.body));
      check('it reports the ethereum backend, not the local ledger',
        (await request('GET', `/api/certificates/${ethCert.id}/blockchain/verify`,
          { as: ACTORS.owner })).body.data.backend === 'ethereum');
      check('Ethereum verification reports MATCH',
        (await request('GET', `/api/certificates/${ethCert.id}/blockchain/verify`,
          { as: ACTORS.owner })).body.data.result === 'MATCH');

      const ethRevoke = await request('POST', `/api/certificates/${ethCert.id}/revoke`, { as: ACTORS.provider });
      check('revocation mirrors to Ethereum', ethRevoke.body.blockchain.synced === true,
        JSON.stringify(ethRevoke.body.blockchain));
      check('Ethereum verification then reports REVOKED',
        (await request('GET', `/api/certificates/${ethCert.id}/blockchain/verify`,
          { as: ACTORS.owner })).body.data.result === 'REVOKED');
      check('reconciliation reports CONSISTENT',
        (await request('POST', `/api/certificates/${ethCert.id}/blockchain/reconcile`,
          { as: ACTORS.provider, body: {} })).body.data.reconciliation.state === 'CONSISTENT');

      const supOld = await makeCertificate();
      const supNew = await makeCertificate();
      await request('POST', `/api/certificates/${supOld.id}/blockchain/anchor`, { as: ACTORS.provider });
      const supRes = await request('POST', `/api/certificates/${supOld.id}/blockchain/supersede`,
        { as: ACTORS.provider, body: { replacementCertificateId: supNew.id } });
      check('supersession succeeds on Ethereum', supRes.status === 200, JSON.stringify(supRes.body));
      check('the superseded certificate verifies as SUPERSEDED',
        (await request('GET', `/api/certificates/${supOld.id}/blockchain/verify`,
          { as: ACTORS.owner })).body.data.result === 'SUPERSEDED');
      check('public verification of a superseded certificate says so',
        (await request('GET', `/api/verify/${supOld.qr_token}`)).body.data.blockchain.result === 'SUPERSEDED');
      check('the replacement verifies independently as MATCH',
        (await request('GET', `/api/certificates/${supNew.id}/blockchain/verify`,
          { as: ACTORS.owner })).body.data.result === 'MATCH');

      // no silent fallback
      const downCert = await makeCertificate();
      process.env.SECURECERTIFY_CHAIN_RPC_URL = 'http://127.0.0.1:1';
      adapter.resetConnections();
      const downAnchor = await request('POST', `/api/certificates/${downCert.id}/blockchain/anchor`,
        { as: ACTORS.provider });
      check('an unreachable node fails the anchor explicitly', downAnchor.status >= 500);
      check('it does NOT silently fall back to the local ledger',
        (await reload(downCert.id)).blockchain_status === null);
      check('the selected backend is still ethereum', ledger.selectedBackend() === 'ethereum');
      const downVerify = await request('GET', `/api/certificates/${downCert.id}/blockchain/verify`,
        { as: ACTORS.owner });
      check('verification against a dead node reports ERROR, never MATCH',
        downVerify.body.data.result !== 'MATCH', downVerify.body.data.result);
      check('and still names the ethereum backend', downVerify.body.data.backend === 'ethereum');
      if (saved.rpc === undefined) delete process.env.SECURECERTIFY_CHAIN_RPC_URL;
      else process.env.SECURECERTIFY_CHAIN_RPC_URL = saved.rpc;
      adapter.resetConnections();
    }
  } finally {
    mock.server.closeAllConnections(); mock.server.close();
    httpServer.closeAllConnections(); httpServer.close();
    for (const [k, name] of [['backend', 'SECURECERTIFY_LEDGER_BACKEND'],
      ['rpc', 'SECURECERTIFY_CHAIN_RPC_URL'], ['ipfsOn', 'SECURECERTIFY_IPFS_ENABLED'],
      ['ipfsUrl', 'SECURECERTIFY_IPFS_API_URL']]) {
      if (saved[k] === undefined) delete process.env[name];
      else process.env[name] = saved[k];
    }
    adapter.resetConnections();
  }

  section('the audit touched no live state');
  check('the live database.sqlite is byte-for-byte unchanged',
    fs.existsSync(liveDbPath) ? sha256File(liveDbPath) === liveDbBefore : true);
  check('uploads/ is unchanged - every fixture was read-only',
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
