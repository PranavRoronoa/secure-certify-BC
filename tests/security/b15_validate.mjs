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
 * B15 validation harness.
 *
 * Drives the REAL /verify/:token handler (and, for the scope check, the real
 * /certificates/:id/verify-integrity handler) with db.cjs and the heavy
 * modules stubbed, so the on-disk database is never opened.
 *
 * The central assertion is not "the field is absent" but "no SHA-256 belonging
 * to this certificate appears anywhere in the serialised response" - checked
 * against the raw JSON, so a hash reappearing under any other key or nesting
 * would still fail.
 */
import path from 'path';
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

// Distinctive, unmistakable fingerprints so a leak cannot be missed.
const STORED_HASH = 'a1b2c3d4'.repeat(8);   // 64 hex
const COMPUTED_HASH = 'f9e8d7c6'.repeat(8); // 64 hex, different
const ANCHORED_HASH = '0f1e2d3c'.repeat(8);

let CERT = null;
let INTEGRITY = null;
let CHAIN = null;
let CHAIN_INPUT = null;

stub('db.cjs', {
  query: async (sql) => {
    if (/FROM certificate_access_grants/i.test(sql)) return [];
    if (/FROM certificates/i.test(sql)) return CERT ? [CERT] : [];
    return [];
  },
  run: async () => ({ changes: 1 }),
  generateUniqueQrToken: async () => 'STUB',
});
stub('fileAccess.cjs', {
  resolveSafeFilePath: () => null,
  computeFileHash: async () => COMPUTED_HASH,
  computeIntegrityResult: async () => INTEGRITY,
});
stub('ocr.cjs', { runOcr: async () => ({ status: 'skipped', data: null }) });
stub('certificateAnalysis.cjs', { analyzeCertificate: () => ({}) });
stub('blockchain.cjs', {
  anchorCertificate: async () => ({ txHash: 'tx', anchoredAt: 'now', created: true }),
  verifyCertificateOnChain: async (args) => { CHAIN_INPUT = args; return CHAIN; },
  verifyLedgerIntegrity: async () => ({ valid: true }),
  getActiveAnchor: async () => null,
});
stub('grants.cjs', {
  userExists: async () => true,
  getUserRole: async () => 'student',
  hasPermission: () => true,
  canVerifyCertificate: async () => true,
  createOrRefreshGrant: async () => 'g',
  revokeGrant: async () => true,
  listGrantsForOwner: async () => [],
  resolveUserByCode: async () => null,
});

const router = await import(path.join(SERVER, 'routes', 'certificateAccess.js'));

function handlerFor(method, routePath) {
  for (const l of router.stack) {
    if (l.route && l.route.path === routePath && l.route.methods[method]) {
      return l.route.stack[l.route.stack.length - 1].handle;
    }
  }
  throw new Error('route not found: ' + routePath);
}
const publicVerify = handlerFor('get', '/verify/:token');
const authedVerify = handlerFor('get', '/certificates/:id/verify-integrity');

async function callPublic(token = 'tok-1') {
  const out = { status: 200, body: null };
  await publicVerify({ params: { token }, query: {}, headers: {}, ip: '9.9.9.9' },
    { status(c) { out.status = c; return this; }, json(b) { out.body = b; return this; } });
  out.raw = JSON.stringify(out.body);
  return out;
}
async function callAuthed(id = 'c-1') {
  const out = { status: 200, body: null };
  await authedVerify({ params: { id }, query: {}, headers: {}, authUser: { id: 'student-1', role: 'student' } },
    { status(c) { out.status = c; return this; }, json(b) { out.body = b; return this; } });
  return out;
}

function makeCert(status = 'issued') {
  return {
    id: 'c-1', student_id: 'student-1', provider_id: 'provider-1', status,
    certificate_name: 'BSc Computer Science', student_uid: '1234567890',
    file_url: 'http://localhost:3001/uploads/certificates/provider-1/secret.pdf',
    file_type: 'pdf', issued_at: '2024-03-12T00:00:00.000Z',
    sha256_hash: STORED_HASH, qr_token: 'tok-1',
  };
}

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

(async () => {
  CHAIN = { result: 'MATCH', anchor: { txHash: 'block-hash-abc', anchoredAt: '2024-04-01', anchoredHash: ANCHORED_HASH, certificateReference: 'tok-1' } };

  // ============ 1. the leak is closed ==================================
  console.log('\n=== B15a. Public verification no longer discloses the SHA-256 ===');
  CERT = makeCert('issued');
  INTEGRITY = { result: 'MATCH', storedHash: STORED_HASH, computedHash: COMPUTED_HASH };

  let r = await callPublic();
  check('response is 200', r.status === 200, 'status=' + r.status);
  check('no "storedHash" key anywhere in the response', !r.raw.includes('storedHash'), r.raw);
  check('no "computedHash" key anywhere in the response', !r.raw.includes('computedHash'), r.raw);
  check('the stored fingerprint VALUE never appears', !r.raw.includes(STORED_HASH), r.raw);
  check('the computed fingerprint VALUE never appears', !r.raw.includes(COMPUTED_HASH), r.raw);
  check('no 64-hex string of any kind is emitted',
    !/[0-9a-f]{64}/.test(r.raw), (r.raw.match(/[0-9a-f]{64}/) || [''])[0]);
  check('integrity is exactly { result }',
    JSON.stringify(Object.keys(r.body.data.integrity)) === JSON.stringify(['result']),
    JSON.stringify(r.body.data.integrity));

  // ============ 2. the verdict still works =============================
  console.log('\n=== B15b. The verdict a verifier needs is unchanged ===');
  check('overall result still VALID', r.body.data.result === 'VALID', r.raw);
  check('integrity verdict still reported', r.body.data.integrity.result === 'MATCH');
  check('ledger verdict still reported', r.body.data.blockchain.result === 'MATCH');
  check('certificate identity still returned',
    r.body.data.certificateName === 'BSc Computer Science' && r.body.data.studentUid === '1234567890');
  check('issued date and file type still returned',
    !!r.body.data.issuedAt && r.body.data.fileType === 'pdf');
  check('reference echoes the token, not the internal id',
    r.body.data.reference === 'tok-1' && !r.raw.includes('c-1'));

  console.log('\n--- every integrity state still round-trips ---');
  for (const state of ['MATCH', 'MISMATCH', 'NO_FINGERPRINT', 'FILE_MISSING']) {
    INTEGRITY = { result: state, storedHash: STORED_HASH, computedHash: COMPUTED_HASH };
    const x = await callPublic();
    check(`${state} reported, with no hash leaked`,
      x.body.data.integrity.result === state && !x.raw.includes(STORED_HASH) && !x.raw.includes(COMPUTED_HASH),
      x.raw);
  }

  console.log('\n--- MISMATCH no longer says what the file hashes to ---');
  INTEGRITY = { result: 'MISMATCH', storedHash: STORED_HASH, computedHash: COMPUTED_HASH };
  r = await callPublic();
  check('a tampered file reports MISMATCH', r.body.data.integrity.result === 'MISMATCH');
  check('  ...without revealing the altered file’s hash', !r.raw.includes(COMPUTED_HASH));
  check('  ...or the original', !r.raw.includes(STORED_HASH));

  // ============ 3. the ledger comparison still receives the hash ========
  console.log('\n=== B15c. The server still uses the hash internally ===');
  INTEGRITY = { result: 'MATCH', storedHash: STORED_HASH, computedHash: COMPUTED_HASH };
  CHAIN_INPUT = null;
  r = await callPublic();
  check('verifyCertificateOnChain still receives the computed hash',
    CHAIN_INPUT && CHAIN_INPUT.currentSha256Hash === COMPUTED_HASH, JSON.stringify(CHAIN_INPUT));
  check('  ...so an anchored certificate still verifies MATCH',
    r.body.data.blockchain.result === 'MATCH');
  check('the anchored hash is still withheld too (pre-existing)',
    !r.raw.includes(ANCHORED_HASH), r.raw);
  check('the ledger receipt (txHash/anchoredAt) is still returned',
    r.body.data.blockchain.txHash === 'block-hash-abc' && r.body.data.blockchain.anchoredAt === '2024-04-01');

  // ============ 4. other public behaviour unchanged =====================
  console.log('\n=== B15d. Other public verification behaviour unchanged ===');
  CERT = makeCert('revoked');
  r = await callPublic();
  check('a revoked certificate still reports REVOKED', r.body.data.result === 'REVOKED', r.raw);
  check('  ...and still leaks no hash', !r.raw.includes(STORED_HASH) && !r.raw.includes(COMPUTED_HASH));
  check('  ...while integrity can still read MATCH (file untouched)',
    r.body.data.integrity.result === 'MATCH');

  CERT = null;
  r = await callPublic('unknown-token');
  check('an unknown token still reports NOT_FOUND', r.status === 404 && r.body.data.result === 'NOT_FOUND');
  r = await callPublic('');
  check('an empty token still reports INVALID', r.status === 400 && r.body.data.result === 'INVALID');
  r = await callPublic('x'.repeat(500));
  check('an over-long token still reports INVALID', r.status === 400 && r.body.data.result === 'INVALID');

  CERT = makeCert('issued');
  r = await callPublic();
  check('file_url is still never exposed', !r.raw.includes('uploads/') && !r.raw.includes('secret.pdf'), r.raw);
  check('internal account ids still never exposed',
    !r.raw.includes('student-1') && !r.raw.includes('provider-1'), r.raw);

  // ============ 5. scope: the authenticated route is unchanged ==========
  console.log('\n=== B15e. Scope — the AUTHENTICATED route still returns the hashes ===');
  INTEGRITY = { result: 'MATCH', storedHash: STORED_HASH, computedHash: COMPUTED_HASH };
  const a = await callAuthed('c-1');
  check('verify-integrity still returns 200 to an authorised caller', a.status === 200);
  check('  ...and still includes storedHash', a.body.data.storedHash === STORED_HASH,
    JSON.stringify(a.body));
  check('  ...and still includes computedHash', a.body.data.computedHash === COMPUTED_HASH);
  check('  ...so authorised verifiers lost nothing', a.body.data.result === 'MATCH');

  // ============ 6. the client type matches the API ======================
  console.log('\n=== B15f. The client type no longer promises fields the API withholds ===');
  const fs = await import('fs');
  const clientSrc = fs.readFileSync(path.join(__dirname, 'frontend', 'src', 'lib', 'certificateAccess.ts'), 'utf-8');
  const block = (clientSrc.match(/export interface QrVerificationIntegrity \{[\s\S]*?\}/) || [''])[0];
  check('QrVerificationIntegrity declares only `result`',
    /result:/.test(block) && !/storedHash/.test(block) && !/computedHash/.test(block),
    block.replace(/\s+/g, ' '));
  check('no UI file reads either hash',
    !/storedHash|computedHash/.test(
      ['pages/VerifyCertificate.tsx', 'pages/Certificates.tsx']
        .map((f) => fs.readFileSync(path.join(__dirname, 'frontend', 'src', f), 'utf-8')).join('\n')));

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
