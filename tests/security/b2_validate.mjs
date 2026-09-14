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
// --- relocation shim (Phase 0A) -----------------------------------------
// This suite was authored to run from the project root: it resolves
// server/ and database.sqlite relative to __dirname. Repointing __dirname
// at the project root preserves that assumption exactly, without editing a
// single assertion. In CommonJS __dirname is a module-wrapper parameter, so
// this is an ordinary local assignment, not a global mutation.
const __dirname = path.resolve(import.meta.dirname, '..', '..');
// ------------------------------------------------------------------------

/*
 * B2 validation harness — exercises the REAL route handlers.
 *
 * server/db.cjs is stubbed in require.cache before anything loads, so the real
 * SQLite database is never opened and no migration runs. grants.cjs is then
 * loaded for real (on top of the stubbed db), so hasPermission/isActive are the
 * genuine implementations rather than test doubles.
 *
 * Handlers are pulled off the express Router's layer stack and invoked
 * directly with a mock req/res, bypassing only requireAuth (req.authUser is
 * set explicitly to represent the already-authenticated caller).
 */
import path from 'path';
import fs from 'fs';
import os from 'os';
import Module from 'module';

const SERVER = path.resolve(__dirname, 'backend');

function stub(file, exports) {
  const full = path.join(SERVER, file);
  const m = new Module(full);
  m.filename = full;
  m.loaded = true;
  m.exports = exports;
  require.cache[full] = m;
}

// --- fixture state -------------------------------------------------------
let CERT = null;
let GRANTS = [];

stub('db.cjs', {
  query: async (sql) => {
    if (/FROM certificate_access_grants/i.test(sql)) return GRANTS;
    if (/FROM certificates/i.test(sql)) return CERT ? [CERT] : [];
    return [];
  },
  run: async () => ({ changes: 0 }),
  generateUniqueQrToken: async () => 'STUB',
});

// A real file on disk so the download path reaches the send stage.
const tmpFile = path.join(os.tmpdir(), 'b2_fixture_cert.pdf');
fs.writeFileSync(tmpFile, '%PDF-1.4 fixture');

stub('fileAccess.cjs', {
  resolveSafeFilePath: () => tmpFile,
  computeFileHash: async () => 'a'.repeat(64),
  computeIntegrityResult: async () => ({
    result: 'MATCH',
    storedHash: 'a'.repeat(64),
    computedHash: 'a'.repeat(64),
  }),
  UPLOADS_ROOT: '/uploads',
  PUBLIC_UPLOADS_PREFIX: 'http://localhost:3001/uploads/',
});
stub('ocr.cjs', { runOcr: async () => ({ status: 'skipped', data: null }) });
stub('certificateAnalysis.cjs', { analyzeCertificate: () => ({}) });
stub('blockchain.cjs', {
  anchorCertificate: async () => ({ txHash: 'tx', anchoredAt: 'now', created: true }),
  verifyCertificateOnChain: async () => ({ result: 'MATCH', anchor: { txHash: 'tx', anchoredAt: 'now' } }),
  verifyLedgerIntegrity: async () => ({ valid: true }),
  getActiveAnchor: async () => null,
});

const router = await import(path.join(SERVER, 'routes', 'certificateAccess.js'));

// --- pull the real handlers off the router -------------------------------
function handlerFor(method, routePath) {
  for (const layer of router.stack) {
    if (layer.route && layer.route.path === routePath && layer.route.methods[method]) {
      const stack = layer.route.stack;
      return stack[stack.length - 1].handle; // final handler, after requireAuth
    }
  }
  throw new Error('route not found: ' + method + ' ' + routePath);
}

const download = handlerFor('get', '/certificates/:id/download');
const publicVerify = handlerFor('get', '/verify/:token');

async function callDownload({ user, disposition, certId = 'c-1' }) {
  const req = {
    authUser: user,
    params: { id: certId },
    query: disposition ? { disposition } : {},
    headers: {},
  };
  const out = { status: 200, body: null, sent: null, headers: {} };
  const res = {
    status(c) { out.status = c; return this; },
    json(b) { out.body = b; return this; },
    setHeader(k, v) { out.headers[k] = v; },
    download(fp, name) { out.sent = { mode: 'attachment', fp, name }; },
    sendFile(fp) { out.sent = { mode: 'inline', fp }; },
  };
  await download(req, res);
  return out;
}

async function callVerify(token = 'tok-1') {
  const req = { params: { token }, query: {}, headers: {} };
  const out = { status: 200, body: null };
  const res = {
    status(c) { out.status = c; return this; },
    json(b) { out.body = b; return this; },
  };
  await publicVerify(req, res);
  return out;
}

// --- fixtures ------------------------------------------------------------
const OWNER = { id: 'student-1', role: 'student' };
const PROVIDER = { id: 'provider-1', role: 'certificate_provider' };
const ADMIN = { id: 'admin-1', role: 'student_admin' };
const INTERVIEWER = { id: 'iv-1', role: 'interviewer' };
const STRANGER = { id: 'iv-9', role: 'interviewer' };

function makeCert(status) {
  return {
    id: 'c-1',
    student_id: OWNER.id,
    provider_id: PROVIDER.id,
    status,
    certificate_name: 'BSc Computer Science',
    student_uid: '1234567890',
    file_url: 'http://localhost:3001/uploads/certificates/provider-1/x.pdf',
    file_type: 'pdf',
    issued_at: '2024-03-12T00:00:00.000Z',
    sha256_hash: 'a'.repeat(64),
    qr_token: 'tok-1',
  };
}

const grant = (perms) => [{
  id: 'g-1',
  certificate_id: 'c-1',
  owner_user_id: OWNER.id,
  interviewer_user_id: INTERVIEWER.id,
  permissions: JSON.stringify(perms),
  revoked_at: null,
  expires_at: null,
}];

// --- driver --------------------------------------------------------------
let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

(async () => {
  // ---- 1. active certificate + download grant -> allowed ----------------
  console.log('\n=== 1. active certificate + download grant -> ALLOWED ===');
  CERT = makeCert('issued');
  GRANTS = grant(['view', 'verify', 'download']);
  let r = await callDownload({ user: INTERVIEWER });
  check('attachment download served', r.status === 200 && r.sent && r.sent.mode === 'attachment',
    'status=' + r.status + ' body=' + JSON.stringify(r.body));
  r = await callDownload({ user: INTERVIEWER, disposition: 'inline' });
  check('inline view served', r.sent && r.sent.mode === 'inline');

  GRANTS = grant(['view', 'verify']);
  r = await callDownload({ user: INTERVIEWER });
  check('view-only grant still cannot download (unchanged)', r.status === 403 && !r.sent);
  r = await callDownload({ user: INTERVIEWER, disposition: 'inline' });
  check('view-only grant can still view inline (unchanged)', r.sent && r.sent.mode === 'inline');

  // ---- 2. revoked certificate + download grant -> denied ----------------
  console.log('\n=== 2. REVOKED certificate + existing download grant -> DENIED ===');
  CERT = makeCert('revoked');
  GRANTS = grant(['view', 'verify', 'download']);
  r = await callDownload({ user: INTERVIEWER });
  check('download refused with 403', r.status === 403, 'status=' + r.status);
  check('no file was sent', r.sent === null, JSON.stringify(r.sent));
  check('reason names revocation, not missing permission',
    !!r.body && /revoked/i.test(r.body.error), JSON.stringify(r.body));

  console.log('\n--- View and Verify preserved for a revoked certificate ---');
  r = await callDownload({ user: INTERVIEWER, disposition: 'inline' });
  check('inline VIEW still served for revoked cert', r.sent && r.sent.mode === 'inline',
    'status=' + r.status + ' body=' + JSON.stringify(r.body));
  GRANTS = grant(['view']);
  r = await callDownload({ user: INTERVIEWER, disposition: 'inline' });
  check('view-only grant can still view revoked cert inline', r.sent && r.sent.mode === 'inline');

  console.log('\n--- Owner / provider / admin keep ownership-based access ---');
  GRANTS = [];
  r = await callDownload({ user: OWNER });
  check('owner can still download revoked cert', r.sent && r.sent.mode === 'attachment');
  r = await callDownload({ user: PROVIDER });
  check('issuing provider can still download revoked cert', r.sent && r.sent.mode === 'attachment');
  r = await callDownload({ user: ADMIN });
  check('admin can still download revoked cert', r.sent && r.sent.mode === 'attachment');

  // ---- 3. revoked certificate -> verification still REVOKED -------------
  console.log('\n=== 3. REVOKED certificate -> public verification still reports REVOKED ===');
  CERT = makeCert('revoked');
  r = await callVerify('tok-1');
  check('public verify returns 200', r.status === 200, 'status=' + r.status);
  check('result === REVOKED', r.body && r.body.data && r.body.data.result === 'REVOKED',
    JSON.stringify(r.body));
  check('integrity still reported as MATCH (file untouched)',
    r.body.data.integrity && r.body.data.integrity.result === 'MATCH');
  check('certificate not deleted - name/uid still returned',
    r.body.data.certificateName === 'BSc Computer Science' && r.body.data.studentUid === '1234567890');
  check('file_url never exposed by public verify',
    !JSON.stringify(r.body).includes('uploads/'));

  CERT = makeCert('issued');
  r = await callVerify('tok-1');
  check('active certificate still verifies VALID', r.body.data.result === 'VALID');

  // ---- 4. unauthorized user -> still denied ------------------------------
  console.log('\n=== 4. unauthorized user -> STILL DENIED ===');
  CERT = makeCert('issued');
  GRANTS = []; // stranger holds no grant
  r = await callDownload({ user: STRANGER });
  check('no grant: download 403', r.status === 403 && !r.sent);
  r = await callDownload({ user: STRANGER, disposition: 'inline' });
  check('no grant: inline view 403', r.status === 403 && !r.sent);
  check('generic permission message, not the revocation one',
    !!r.body && !/revoked/i.test(r.body.error), JSON.stringify(r.body));

  CERT = makeCert('revoked');
  r = await callDownload({ user: STRANGER });
  check('no grant + revoked: still 403, no file', r.status === 403 && !r.sent);
  check('does not disclose revocation to an unauthorized caller',
    !!r.body && !/revoked/i.test(r.body.error), JSON.stringify(r.body));

  console.log('\n--- expired / revoked grants still refused (unchanged) ---');
  CERT = makeCert('issued');
  GRANTS = [{ ...grant(['download'])[0], revoked_at: '2024-01-01T00:00:00.000Z' }];
  r = await callDownload({ user: INTERVIEWER });
  check('revoked grant cannot download', r.status === 403 && !r.sent);
  GRANTS = [{ ...grant(['download'])[0], expires_at: '2000-01-01T00:00:00.000Z' }];
  r = await callDownload({ user: INTERVIEWER });
  check('expired grant cannot download', r.status === 403 && !r.sent);

  console.log('\n--- missing certificate ---');
  CERT = null;
  r = await callDownload({ user: INTERVIEWER });
  check('unknown certificate -> 404', r.status === 404);

  try { fs.unlinkSync(tmpFile); } catch (e) { /* ignore */ }

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})();
