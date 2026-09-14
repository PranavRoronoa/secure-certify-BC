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

// auth.cjs refuses to load without this and is required lazily inside
// requireAuth, so it must be set before the first authenticated request.
process.env.JWT_SECRET = process.env.JWT_SECRET || 'securecertify-test-runner-secret';

/*
 * Phase 4F — end-to-end lifecycle validation.
 *
 * Unlike the per-module suites, this one drives the REAL Express routes over
 * REAL HTTP with REAL JWTs, against a LIVE Hardhat chain and a mock Kubo API on
 * loopback. Authorization, SHA-256 computation, chain writes and IPFS
 * publication all run for real; only the database is substituted.
 *
 *   database  - in-memory SQLite stubbed into require.cache before anything
 *               under test loads. database.sqlite is never opened.
 *   uploads   - an EXISTING file is referenced read-only. Nothing is written,
 *               moved or deleted there.
 *   chain     - the live Hardhat node, fresh random qr_tokens per run so
 *               replays never collide with earlier state.
 *   ipfs      - a mock Kubo API bound to 127.0.0.1 on an ephemeral port. No
 *               public gateway or pinning service is contacted.
 *
 * A. preconditions and backend selection
 * B. issue -> SHA-256 -> anchor -> verify            (steps 1-4)
 * C. IPFS consent -> publish -> CID persistence      (steps 5-7)
 * D. public QR verification does not leak the CID    (step 8)
 * E. revoke through the application path             (steps 9-10)
 * F. correction by supersession                      (step 11)
 * G. failure paths                                   (step 12)
 *
 * Chain-dependent assertions SKIP loudly when no Hardhat node is reachable, so
 * npm test stays green on a machine without one.
 */
import fs from 'fs';
import os from 'os';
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

// ---- in-memory database, injected before anything under test loads --------
const memory = new sqlite3.Database(':memory:');
const dbQuery = (sql, params = []) => new Promise((resolve, reject) =>
  memory.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows))));
const dbRun = (sql, params = []) => new Promise((resolve, reject) =>
  memory.run(sql, params, function (err) { return err ? reject(err) : resolve(this); }));

function stub(file, exports) {
  const full = path.join(SERVER, file);
  const m = new Module(full);
  m.filename = full;
  m.loaded = true;
  m.exports = exports;
  require.cache[full] = m;
}

stub('db.cjs', {
  query: dbQuery,
  run: dbRun,
  ready: Promise.resolve(),
  // The real one runs a lazy ALTER TABLE. The in-memory schema below already
  // declares both columns, so this is the same post-condition without the DDL.
  ensureCertificateIpfsColumns: async () => {},
  generateUniqueQrToken: async () => 'stub-' + crypto.randomBytes(8).toString('hex'),
});
// Phase 4F does not touch AI or OCR, and loading them drags in the ML stack.
stub('ocr.cjs', { runOcr: async () => ({ status: 'completed', data: {} }) });
stub('certificateAnalysis.cjs', { analyzeCertificate: () => ({}) });
stub('mlInference.cjs', { analyzeWithModel: async () => null });

const router = await import(path.join(SERVER, 'routes', 'certificateAccess.js'));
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

// ---- the certificate file ------------------------------------------------
// An EXISTING upload, referenced read-only. Using a real file means the
// SHA-256 in this test is computed by the real streaming hasher over real
// bytes, and nothing is added to or removed from uploads/.
function findSample() {
  const dir = path.join(UPLOADS, 'certificates');
  if (!fs.existsSync(dir)) return null;
  for (const owner of fs.readdirSync(dir)) {
    const ownerDir = path.join(dir, owner);
    if (!fs.statSync(ownerDir).isDirectory()) continue;
    for (const f of fs.readdirSync(ownerDir)) {
      if (f.toLowerCase().endsWith('.png') || f.toLowerCase().endsWith('.jpg')) {
        return { abs: path.join(ownerDir, f), url: `http://localhost:3001/uploads/certificates/${owner}/${f}` };
      }
    }
  }
  return null;
}
const SAMPLE = findSample();

// ---- actors ---------------------------------------------------------------
const PROVIDER = { id: 'u-prov-4f', email: 'provider4f@example.test', role: 'certificate_provider' };
const STUDENT = { id: 'u-stud-4f', email: 'student4f@example.test', role: 'student' };
const OUTSIDER = { id: 'u-out-4f', email: 'outsider4f@example.test', role: 'student' };
const tokenFor = (u) => jwt.sign({ id: u.id, email: u.email, jti: crypto.randomUUID() },
  process.env.JWT_SECRET, { expiresIn: '1h' });

// ---- HTTP client ----------------------------------------------------------
let PORT = 0;
function request(method, pathname, { as, body } = {}) {
  return new Promise((resolve, reject) => {
    const payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
    const headers = {};
    if (as) headers.authorization = 'Bearer ' + tokenFor(as);
    if (payload) { headers['content-type'] = 'application/json'; headers['content-length'] = payload.length; }
    const req = http.request({ host: '127.0.0.1', port: PORT, method, path: pathname, headers }, (res) => {
      let raw = '';
      res.on('data', (c) => (raw += c));
      res.on('end', () => {
        let parsed = null;
        try { parsed = JSON.parse(raw); } catch (_e) { parsed = { raw }; }
        resolve({ status: res.statusCode, body: parsed });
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
  const state = { adds: 0, failNextAdd: false, objects: new Map(), unpinned: new Set() };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const json = (code, obj) => {
        res.writeHead(code, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(obj));
      };
      if (req.url.startsWith('/api/v0/version')) return json(200, { Version: '0.29.0-mock' });
      if (req.url.startsWith('/api/v0/add')) {
        if (state.failNextAdd) { state.failNextAdd = false; return json(500, { Message: 'mock pin failure' }); }
        state.adds += 1;
        state.objects.set(MOCK_CID, body);
        return json(200, { Name: 'certificate', Hash: MOCK_CID, Size: String(body.length) });
      }
      if (req.url.startsWith('/api/v0/cat')) {
        // Deliberately still served after unpin: an unpinned object remains
        // retrievable from anywhere else that holds it, which is the whole
        // point of the caveat this suite checks.
        if (!state.objects.has(MOCK_CID)) return json(500, { Message: 'not found' });
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        return res.end(state.objects.get(MOCK_CID));
      }
      if (req.url.startsWith('/api/v0/pin/rm')) {
        state.unpinned.add(MOCK_CID);
        return json(200, { Pins: [MOCK_CID] });
      }
      json(404, {});
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve({ server, state, port: server.address().port }));
  });
}

// ---- fixtures -------------------------------------------------------------
let seq = 0;
async function issueCertificate({ owner = STUDENT, provider = PROVIDER, hash = null } = {}) {
  seq += 1;
  const id = 'c4f-' + seq + '-' + crypto.randomBytes(4).toString('hex');
  // Fresh per run: the Hardhat node keeps state between runs, and certRef is
  // keccak256(qr_token), so a fixed token would collide with an earlier replay.
  const token = 'qr4f_' + crypto.randomBytes(12).toString('hex');
  await dbRun(
    `INSERT INTO certificates (id, provider_id, student_id, student_uid, certificate_name,
       file_url, file_type, status, issued_at, sha256_hash, qr_token)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    [id, provider.id, owner.id, 'UID-4F', 'BSc Computer Science', SAMPLE.url, 'png',
     'issued', new Date().toISOString(), hash === null ? sha256File(SAMPLE.abs) : hash, token]
  );
  return (await dbQuery('SELECT * FROM certificates WHERE id = ?', [id]))[0];
}
const reload = async (id) => (await dbQuery('SELECT * FROM certificates WHERE id = ?', [id]))[0];

(async () => {
  if (!SAMPLE) {
    console.log('  FAIL  a sample certificate file exists in uploads/');
    console.log('\n  0 passed, 1 failed\n');
    process.exitCode = 1;
    return;
  }

  await dbRun(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, encrypted_password TEXT, user_code TEXT)`);
  await dbRun(`CREATE TABLE user_roles (id TEXT PRIMARY KEY, user_id TEXT, role TEXT)`);
  await dbRun(`CREATE TABLE certificate_access_grants (
    id TEXT PRIMARY KEY, certificate_id TEXT, owner_id TEXT, grantee_id TEXT,
    permissions TEXT, status TEXT, expires_at DATETIME)`);
  await dbRun(`CREATE TABLE certificates (
    id TEXT PRIMARY KEY, provider_id TEXT NOT NULL, student_id TEXT, student_uid TEXT,
    certificate_name TEXT, file_url TEXT, file_type TEXT, status TEXT, issued_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    sha256_hash TEXT, qr_token TEXT, certificate_ocr_status TEXT, certificate_ocr_data TEXT,
    certificate_ocr_processed_at DATETIME, certificate_ai_status TEXT, certificate_ai_analysis TEXT,
    certificate_ai_analyzed_at DATETIME, blockchain_status TEXT, blockchain_tx_hash TEXT,
    blockchain_anchored_at DATETIME, blockchain_reference TEXT, revoked_at DATETIME,
    ipfs_cid TEXT, ipfs_published_at DATETIME)`);

  for (const u of [PROVIDER, STUDENT, OUTSIDER]) {
    await dbRun('INSERT INTO users (id, email, encrypted_password, user_code) VALUES (?,?,?,?)',
      [u.id, u.email, 'x', u.id.toUpperCase()]);
    await dbRun('INSERT INTO user_roles (id, user_id, role) VALUES (?,?,?)',
      [crypto.randomUUID(), u.id, u.role]);
  }

  const app = express();
  app.use(express.json());
  app.use('/api', router);
  const httpServer = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  PORT = httpServer.address().port;

  const mock = await startMockKubo();
  const savedEnv = {
    backend: process.env.SECURECERTIFY_LEDGER_BACKEND,
    rpc: process.env.SECURECERTIFY_CHAIN_RPC_URL,
    ipfsEnabled: process.env.SECURECERTIFY_IPFS_ENABLED,
    ipfsUrl: process.env.SECURECERTIFY_IPFS_API_URL,
  };

  try {
    // ---- A: preconditions -------------------------------------------------
    section('A. preconditions and explicit backend selection');

    delete process.env.SECURECERTIFY_LEDGER_BACKEND;
    check('the ledger backend defaults to the local ledger', ledger.selectedBackend() === 'local');
    check('IPFS is off until an operator enables it', ipfs.isEnabled() === false);

    process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereum';
    process.env.SECURECERTIFY_IPFS_ENABLED = 'true';
    process.env.SECURECERTIFY_IPFS_API_URL = `http://127.0.0.1:${mock.port}`;
    check('selecting ethereum is explicit and takes effect', ledger.selectedBackend() === 'ethereum');
    check('the mock IPFS API is reachable on loopback', (await ipfs.status()).reachable === true);
    check('the mock IPFS API is loopback only, never a public service',
      /^http:\/\/127\.0\.0\.1:/.test(ipfs.apiUrl()));

    let live = false;
    if (adapter.isAvailable()) {
      try { await adapter.getContract({ as: 'none' }).totalCertificates(); live = true; }
      catch (_e) { live = false; }
    }
    if (live) check('a local Hardhat node is reachable', true);
    else skip('a local Hardhat node is reachable', 'no node on ' + adapter.rpcUrl());

    if (!live) {
      for (const label of ['B. issue -> hash -> anchor -> verify', 'C. IPFS publication',
        'D. public QR verification', 'E. revocation', 'F. supersession', 'G. failure paths']) {
        skip(label, 'no Hardhat node reachable');
      }
    } else {
      // ---- B: steps 1-4 ---------------------------------------------------
      section('B. issue -> server-side SHA-256 -> anchor on Ethereum -> verify');

      const cert = await issueCertificate();
      const TRUE_HASH = sha256File(SAMPLE.abs);
      check('1. a certificate is issued and is active', cert.status === 'issued');
      check('2. the recorded SHA-256 is the server-side digest of the file on disk',
        cert.sha256_hash === TRUE_HASH);
      check('2. the fingerprint is not derived from the filename or URL',
        cert.sha256_hash !== crypto.createHash('sha256').update(SAMPLE.url).digest('hex'));

      const integrityBefore = await request('GET', `/api/certificates/${cert.id}/verify-integrity`, { as: STUDENT });
      check('2. authenticated integrity verification reports MATCH',
        integrityBefore.body.data.result === 'MATCH', JSON.stringify(integrityBefore.body));

      const anchor = await request('POST', `/api/certificates/${cert.id}/blockchain/anchor`, { as: PROVIDER });
      check('3. the issuing provider can anchor', anchor.status === 200, JSON.stringify(anchor.body));
      check('3. anchoring returns a real Ethereum transaction hash',
        typeof anchor.body.data?.txHash === 'string' && /^0x[0-9a-f]{64}$/i.test(anchor.body.data.txHash),
        anchor.body.data?.txHash);
      check('3. the database records the anchor', (await reload(cert.id)).blockchain_status === 'anchored');
      check('3. the on-chain reference is the opaque qr_token, never the internal id',
        (await reload(cert.id)).blockchain_reference === cert.qr_token);

      const onChain = await adapter.getContract({ as: 'none' }).getCertificate(adapter.referenceFor(cert.qr_token));
      check('3. the chain stores the SHA-256 and nothing else identifying',
        onChain.sha256Hash.toLowerCase() === '0x' + TRUE_HASH.toLowerCase());
      check('3. the raw qr_token never reaches the chain',
        adapter.referenceFor(cert.qr_token) !== cert.qr_token
        && !JSON.stringify(onChain.toString()).includes(cert.qr_token));
      check('3. no CID is anchored, because nothing has been published yet',
        onChain.cid === '');

      const verify = await request('GET', `/api/certificates/${cert.id}/blockchain/verify`, { as: STUDENT });
      check('4. blockchain verification reports MATCH', verify.body.data?.result === 'MATCH',
        JSON.stringify(verify.body));
      check('4. it reports file integrity alongside the chain verdict',
        verify.body.data?.fileIntegrity === 'MATCH');
      check('4. an unauthorized third party cannot anchor',
        (await request('POST', `/api/certificates/${cert.id}/blockchain/anchor`, { as: OUTSIDER })).status === 403);

      // ---- C: steps 5-7 ---------------------------------------------------
      section('C. explicit consent -> IPFS publication -> CID persistence');

      const noConsent = await request('POST', `/api/certificates/${cert.id}/ipfs/publish`, { as: STUDENT, body: {} });
      check('5. publication without consent is refused', noConsent.status === 400);
      check('5. the refusal names the code', noConsent.body.code === 'IPFS_CONSENT_REQUIRED');
      check('5. the refusal spells out the consequences',
        Array.isArray(noConsent.body.consequences) && noConsent.body.consequences.length >= 3);
      check('5. no CID was recorded by the refused attempt', (await reload(cert.id)).ipfs_cid === null);
      check('5. the mock IPFS API was never contacted', mock.state.adds === 0);

      check('5. an unauthorized third party cannot publish',
        (await request('POST', `/api/certificates/${cert.id}/ipfs/publish`,
          { as: OUTSIDER, body: { consentToPublicDisclosure: true } })).status === 403);
      check('5. and their refused attempt also contacted nothing', mock.state.adds === 0);

      const published = await request('POST', `/api/certificates/${cert.id}/ipfs/publish`,
        { as: STUDENT, body: { consentToPublicDisclosure: true } });
      check('6. the owner publishing with explicit consent succeeds', published.status === 200,
        JSON.stringify(published.body));
      check('6. a CID is returned', published.body.data?.cid === MOCK_CID);
      check('6. the returned CID is structurally valid', ipfs.validateCid(published.body.data.cid).valid === true);
      check('6. the response warns that publication cannot be recalled',
        /cannot be recalled/i.test(published.body.data.warning || ''));
      check('6. exactly one object was uploaded', mock.state.adds === 1);

      const afterPublish = await reload(cert.id);
      check('7. the CID is stored on the certificate', afterPublish.ipfs_cid === MOCK_CID);
      check('7. the publication timestamp is stored', typeof afterPublish.ipfs_published_at === 'string');
      check('7. the certificate bytes were transmitted intact inside the upload',
        mock.state.objects.get(MOCK_CID).includes(fs.readFileSync(SAMPLE.abs)));

      // Step 7's real question: is the CID written only AFTER a successful pin?
      const failCert = await issueCertificate();
      mock.state.failNextAdd = true;
      const failed = await request('POST', `/api/certificates/${failCert.id}/ipfs/publish`,
        { as: STUDENT, body: { consentToPublicDisclosure: true } });
      check('7. a pin failure is reported, not swallowed', failed.status >= 400, String(failed.status));
      check('7. the failure carries a code', typeof failed.body.code === 'string', JSON.stringify(failed.body));
      check('7. NO CID is recorded when publication fails',
        (await reload(failCert.id)).ipfs_cid === null);
      check('7. and no publication timestamp is recorded',
        (await reload(failCert.id)).ipfs_published_at === null);

      // ---- D: step 8 ------------------------------------------------------
      section('D. public QR verification does not expose the CID');

      const pub = await request('GET', `/api/verify/${cert.qr_token}`);
      check('8. public verification succeeds for a published, anchored certificate', pub.status === 200);
      check('8. it reports VALID', pub.body.data.result === 'VALID', JSON.stringify(pub.body.data));
      const publicKeys = Object.keys(pub.body.data);
      check('8. the payload exposes no IPFS field',
        !publicKeys.some((k) => /ipfs|cid/i.test(k)), publicKeys.join(','));
      check('8. the CID value appears nowhere in the response',
        !JSON.stringify(pub.body).includes(MOCK_CID));
      check('8. the SHA-256 is still withheld, as before',
        !JSON.stringify(pub.body).includes(TRUE_HASH));
      check('8. the payload is still the same allow-list of safe fields',
        publicKeys.sort().join(',') === ['blockchain', 'certificateName', 'certificateStatus',
          'fileType', 'integrity', 'issuedAt', 'reference', 'result', 'studentUid'].join(','),
        publicKeys.sort().join(','));
      check('8. the owner can still see the CID on the authenticated path',
        (await reload(cert.id)).ipfs_cid === MOCK_CID);

      // ---- E: steps 9-10 --------------------------------------------------
      section('E. revocation through the application path');

      const revoke = await request('POST', `/api/certificates/${cert.id}/revoke`, { as: PROVIDER });
      check('9. the issuing provider can revoke', revoke.status === 200, JSON.stringify(revoke.body));
      check('9. an outsider cannot revoke',
        (await request('POST', `/api/certificates/${(await issueCertificate()).id}/revoke`,
          { as: OUTSIDER })).status === 403);

      const revoked = await reload(cert.id);
      check('10. SQLite records the certificate as revoked', revoked.status === 'revoked');
      check('10. a revocation timestamp is recorded', typeof revoked.revoked_at === 'string');

      // The revoke route must mirror to the chain, not only update SQLite.
      // Phase 4D wired that hook into the generic data route alone, and this is
      // the route the application actually revokes through.
      check('10. the revoke response reports what happened on the chain',
        revoke.body.blockchain !== undefined && revoke.body.blockchain !== null,
        JSON.stringify(revoke.body));
      check('10. the mirror was attempted, not skipped', revoke.body.blockchain.attempted === true);
      check('10. it names the backend that answered', revoke.body.blockchain.backend === 'ethereum');
      check('10. the mirror reports success with a transaction hash',
        revoke.body.blockchain.synced === true
        && /^0x[0-9a-f]{64}$/i.test(revoke.body.blockchain.txHash || ''),
        JSON.stringify(revoke.body.blockchain));

      // The chain half of step 10. If the application's own revoke route does
      // not mirror, this is where it shows.
      const chainAfterRevoke = await adapter.verifyCertificateOnChain({
        certificateReference: cert.qr_token, currentSha256Hash: TRUE_HASH });
      check('10. Ethereum reports the certificate REVOKED',
        chainAfterRevoke.result === 'REVOKED', chainAfterRevoke.result);
      check('10. the database records the chain mirror',
        ['revoked', 'revoke_pending'].includes((await reload(cert.id)).blockchain_status),
        (await reload(cert.id)).blockchain_status);

      const pubAfter = await request('GET', `/api/verify/${cert.qr_token}`);
      check('10. public verification reports REVOKED', pubAfter.body.data.result === 'REVOKED',
        pubAfter.body.data.result);
      check('10. the file still hashes to its recorded fingerprint',
        pubAfter.body.data.integrity.result === 'MATCH');
      check('10. a MATCHING SHA-256 does NOT override revocation',
        pubAfter.body.data.integrity.result === 'MATCH' && pubAfter.body.data.result === 'REVOKED');
      check('10. the blockchain block also reports REVOKED, not MATCH',
        pubAfter.body.data.blockchain.result === 'REVOKED', pubAfter.body.data.blockchain.result);

      const authedAfter = await request('GET', `/api/certificates/${cert.id}/blockchain/verify`, { as: STUDENT });
      check('10. authenticated verification reports REVOKED too',
        authedAfter.body.data.result === 'REVOKED', authedAfter.body.data.result);
      check('10. and flags the certificate as revoked in the application',
        authedAfter.body.data.certificateRevoked === true);

      // The IPFS half of step 10.
      const stillThere = await ipfs.fetchByCid(MOCK_CID);
      check('10. the already-published IPFS object is STILL retrievable after revocation',
        stillThere.sha256 === crypto.createHash('sha256')
          .update(mock.state.objects.get(MOCK_CID)).digest('hex'));
      check('10. revocation did not unpin or claim to delete anything',
        mock.state.unpinned.size === 0);
      const caveat = await ipfs.unpin(MOCK_CID);
      check('10. unpinning is described honestly, not as deletion',
        /does not delete/i.test(caveat.caveat) && /private again/i.test(caveat.caveat));
      check('10. and the object remains fetchable after unpinning',
        (await ipfs.fetchByCid(MOCK_CID)).bytes > 0);
      check('10. the stored CID is not erased by revocation - the disclosure is a fact',
        (await reload(cert.id)).ipfs_cid === MOCK_CID);

      // ---- F: step 11 -----------------------------------------------------
      section('F. correction by supersession');

      const oldCert = await issueCertificate();
      const newCert = await issueCertificate();
      await request('POST', `/api/certificates/${oldCert.id}/blockchain/anchor`, { as: PROVIDER });

      const sup = await request('POST', `/api/certificates/${oldCert.id}/blockchain/supersede`,
        { as: PROVIDER, body: { replacementCertificateId: newCert.id } });
      check('11. supersession succeeds', sup.status === 200, JSON.stringify(sup.body));
      check('11. it returns a transaction hash', /^0x[0-9a-f]{64}$/i.test(sup.body.data?.txHash || ''));
      check('11. an outsider cannot supersede',
        (await request('POST', `/api/certificates/${oldCert.id}/blockchain/supersede`,
          { as: OUTSIDER, body: { replacementCertificateId: newCert.id } })).status === 403);

      check('11. the superseded certificate is marked superseded',
        (await reload(oldCert.id)).blockchain_status === 'superseded',
        (await reload(oldCert.id)).blockchain_status);
      check('11. the replacement is anchored in its own right',
        (await reload(newCert.id)).blockchain_status === 'anchored');

      const oldChain = await adapter.verifyCertificateOnChain({
        certificateReference: oldCert.qr_token, currentSha256Hash: TRUE_HASH });
      check('11. HISTORICAL state: the old certificate verifies as SUPERSEDED',
        oldChain.result === 'SUPERSEDED', oldChain.result);
      check('11. HISTORICAL state: its original fingerprint is still queryable',
        oldChain.anchor.anchoredHash.toLowerCase() === '0x' + TRUE_HASH.toLowerCase());
      check('11. HISTORICAL state: the old record names its replacement',
        oldChain.anchor.supersededBy === adapter.referenceFor(newCert.qr_token));

      const newChain = await adapter.verifyCertificateOnChain({
        certificateReference: newCert.qr_token, currentSha256Hash: TRUE_HASH });
      check('11. CURRENT state: the replacement verifies as MATCH', newChain.result === 'MATCH', newChain.result);
      check('11. CURRENT state: the replacement links back to the original',
        newChain.anchor.supersedes === adapter.referenceFor(oldCert.qr_token));

      const oldPublic = await request('GET', `/api/verify/${oldCert.qr_token}`);
      check('11. public verification of the old certificate reports the supersession',
        oldPublic.body.data.blockchain.result === 'SUPERSEDED', oldPublic.body.data.blockchain.result);
      check('11. supersession did not alter either application status',
        (await reload(oldCert.id)).status === 'issued' && (await reload(newCert.id)).status === 'issued');

      // ---- G: step 12 -----------------------------------------------------
      section('G. failure paths');

      // -- blockchain unavailable --
      const downCert = await issueCertificate();
      process.env.SECURECERTIFY_CHAIN_RPC_URL = 'http://127.0.0.1:1';
      adapter.resetConnections();
      const downAnchor = await request('POST', `/api/certificates/${downCert.id}/blockchain/anchor`, { as: PROVIDER });
      check('12. anchoring fails explicitly when the node is unreachable',
        downAnchor.status >= 500, String(downAnchor.status));
      check('12. the failed anchor records NO blockchain state',
        (await reload(downCert.id)).blockchain_status === null);
      check('12. it never silently falls back to the local ledger',
        ledger.selectedBackend() === 'ethereum' && (await reload(downCert.id)).blockchain_tx_hash === null);
      check('12. the process survived an unreachable node', true);

      process.env.SECURECERTIFY_CHAIN_RPC_URL = savedEnv.rpc;
      if (savedEnv.rpc === undefined) delete process.env.SECURECERTIFY_CHAIN_RPC_URL;
      adapter.resetConnections();

      // -- revocation while the chain is down: DB first, drift recorded --
      const driftCert = await issueCertificate();
      await request('POST', `/api/certificates/${driftCert.id}/blockchain/anchor`, { as: PROVIDER });
      check('12. the drift fixture is genuinely anchored before the node goes down',
        (await reload(driftCert.id)).blockchain_status === 'anchored');

      process.env.SECURECERTIFY_CHAIN_RPC_URL = 'http://127.0.0.1:1';
      adapter.resetConnections();

      const { syncRevocationToChain } = await import(path.join(SERVER, 'services', 'certificateChainSync.js'));
      await dbRun('UPDATE certificates SET status = ? WHERE id = ?', ['revoked', driftCert.id]);
      const driftReport = await syncRevocationToChain(await reload(driftCert.id));
      check('12. the mirror fails while the node is down', driftReport.synced === false);
      check('12. the database revocation is NOT rolled back',
        (await reload(driftCert.id)).status === 'revoked');
      check('12. drift is recorded as revoke_pending, not hidden',
        (await reload(driftCert.id)).blockchain_status === 'revoke_pending',
        (await reload(driftCert.id)).blockchain_status);

      process.env.SECURECERTIFY_CHAIN_RPC_URL = savedEnv.rpc;
      if (savedEnv.rpc === undefined) delete process.env.SECURECERTIFY_CHAIN_RPC_URL;
      adapter.resetConnections();

      // -- reconciliation and retry through the route --
      const recon = await request('POST', `/api/certificates/${driftCert.id}/blockchain/reconcile`,
        { as: PROVIDER, body: {} });
      check('12. reconciliation detects REVOKED_OFFCHAIN_ONLY',
        recon.body.data?.reconciliation?.state === 'REVOKED_OFFCHAIN_ONLY',
        JSON.stringify(recon.body.data?.reconciliation));
      check('12. it flags the drift as inconsistent',
        recon.body.data.reconciliation.consistent === false);
      check('12. reconciliation alone does not silently heal it',
        recon.body.data.retry === null);

      const retried = await request('POST', `/api/certificates/${driftCert.id}/blockchain/reconcile`,
        { as: PROVIDER, body: { retry: true } });
      check('12. an explicit retry succeeds once the node is back',
        retried.body.data?.retry?.synced === true, JSON.stringify(retried.body.data?.retry));
      check('12. blockchain_status becomes revoked after the retry',
        (await reload(driftCert.id)).blockchain_status === 'revoked');
      const healed = await request('POST', `/api/certificates/${driftCert.id}/blockchain/reconcile`,
        { as: PROVIDER, body: {} });
      check('12. reconciliation is CONSISTENT after the retry',
        healed.body.data.reconciliation.state === 'CONSISTENT',
        healed.body.data.reconciliation.state);

      // -- chain transaction failure (the node is up; the tx reverts) --
      const pausedCert = await issueCertificate();
      await adapter.getContract({ as: 'admin' }).pause().then((t) => t.wait());
      try {
        const pausedAnchor = await request('POST', `/api/certificates/${pausedCert.id}/blockchain/anchor`, { as: PROVIDER });
        check('12. a reverting transaction fails the request explicitly',
          pausedAnchor.status >= 400, String(pausedAnchor.status));
        check('12. a reverted transaction records no anchor',
          (await reload(pausedCert.id)).blockchain_status === null);
      } finally {
        // Self-healing: a paused registry left behind would break every later run.
        await adapter.getContract({ as: 'admin' }).unpause().then((t) => t.wait());
      }
      check('12. the registry is unpaused again for subsequent runs',
        (await adapter.getContract({ as: 'none' }).paused()) === false);

      // -- IPFS unavailable --
      const ipfsDownCert = await issueCertificate();
      process.env.SECURECERTIFY_IPFS_API_URL = 'http://127.0.0.1:1';
      const ipfsDown = await request('POST', `/api/certificates/${ipfsDownCert.id}/ipfs/publish`,
        { as: STUDENT, body: { consentToPublicDisclosure: true } });
      check('12. an unreachable IPFS node returns 503, not a fabricated CID',
        ipfsDown.status === 503, String(ipfsDown.status));
      check('12. the unavailability is named', ipfsDown.body.code === 'IPFS_UNAVAILABLE', ipfsDown.body.code);
      check('12. no CID is recorded', (await reload(ipfsDownCert.id)).ipfs_cid === null);
      process.env.SECURECERTIFY_IPFS_API_URL = `http://127.0.0.1:${mock.port}`;

      // -- IPFS disabled entirely --
      delete process.env.SECURECERTIFY_IPFS_ENABLED;
      const ipfsOff = await request('POST', `/api/certificates/${ipfsDownCert.id}/ipfs/publish`,
        { as: STUDENT, body: { consentToPublicDisclosure: true } });
      check('12. a disabled IPFS layer returns 503 and says so',
        ipfsOff.status === 503 && ipfsOff.body.code === 'IPFS_DISABLED');
      check('12. the whole certificate lifecycle still works with IPFS off',
        (await request('GET', `/api/verify/${cert.qr_token}`)).body.data.result === 'REVOKED');
      process.env.SECURECERTIFY_IPFS_ENABLED = 'true';

      // -- the chain being down must not break the rest of the application --
      process.env.SECURECERTIFY_CHAIN_RPC_URL = 'http://127.0.0.1:1';
      adapter.resetConnections();
      const degraded = await request('GET', `/api/verify/${cert.qr_token}`);
      check('12. public verification still answers when the chain is down',
        degraded.status === 200, String(degraded.status));
      check('12. it still reports the application revocation',
        degraded.body.data.result === 'REVOKED', degraded.body.data.result);
      check('12. and reports the chain as unknown rather than MATCH',
        degraded.body.data.blockchain.result !== 'MATCH', degraded.body.data.blockchain.result);
      const degradedIntegrity = await request('GET', `/api/certificates/${cert.id}/verify-integrity`, { as: STUDENT });
      check('12. SHA-256 integrity is unaffected by the chain being down',
        degradedIntegrity.body.data.result === 'MATCH');
      process.env.SECURECERTIFY_CHAIN_RPC_URL = savedEnv.rpc;
      if (savedEnv.rpc === undefined) delete process.env.SECURECERTIFY_CHAIN_RPC_URL;
      adapter.resetConnections();

      // -- the local ledger's semantics are unchanged by the new hook --
      section('H. the default local backend is unaffected');

      delete process.env.SECURECERTIFY_LEDGER_BACKEND;
      const localCert = await issueCertificate();
      const localRevoke = await request('POST', `/api/certificates/${localCert.id}/revoke`, { as: PROVIDER });
      check('the local backend still revokes normally', localRevoke.status === 200
        && localRevoke.body.data.status === 'revoked');
      check('it attempts no chain write', localRevoke.body.blockchain.attempted === false);
      check('it names the local backend', localRevoke.body.blockchain.backend === 'local');
      check('it explains why nothing was mirrored',
        typeof localRevoke.body.blockchain.reason === 'string');
      check('it does not invent a blockchain_status',
        (await reload(localCert.id)).blockchain_status === null);
      check('revocation is still idempotent',
        (await request('POST', `/api/certificates/${localCert.id}/revoke`,
          { as: PROVIDER })).body.data.alreadyRevoked === true);
      process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereum';
    }
  } finally {
    mock.server.closeAllConnections();
    mock.server.close();
    httpServer.closeAllConnections();
    httpServer.close();
    for (const [key, name] of [['backend', 'SECURECERTIFY_LEDGER_BACKEND'],
      ['rpc', 'SECURECERTIFY_CHAIN_RPC_URL'], ['ipfsEnabled', 'SECURECERTIFY_IPFS_ENABLED'],
      ['ipfsUrl', 'SECURECERTIFY_IPFS_API_URL']]) {
      if (savedEnv[key] === undefined) delete process.env[name];
      else process.env[name] = savedEnv[key];
    }
    adapter.resetConnections();
  }

  // ---- nothing live was touched -------------------------------------------
  section('the suite touched no live state');

  check('the ledger backend is back to local', ledger.selectedBackend() === 'local');
  check('IPFS is disabled again', ipfs.isEnabled() === false);
  check('the live database.sqlite is byte-for-byte unchanged',
    fs.existsSync(liveDbPath) ? sha256File(liveDbPath) === liveDbBefore : true);
  check('uploads/ is unchanged - the fixture was referenced read-only',
    (fs.existsSync(UPLOADS) ? fs.readdirSync(UPLOADS, { recursive: true }).sort().join('|') : '') === uploadsBefore);

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed' + (skipped ? ', ' + skipped + ' skipped' : ''));
  console.log('----------------------------------------\n');

  const dispatcher = globalThis[Symbol.for('undici.globalDispatcher.1')];
  if (dispatcher && typeof dispatcher.destroy === 'function') await dispatcher.destroy();
  process.exitCode = fail === 0 ? 0 : 1;
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
