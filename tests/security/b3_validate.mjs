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
 * B3 validation harness.
 *
 * server/db.cjs is stubbed in require.cache before anything loads, so the real
 * SQLite database is never opened. The stub records every INSERT/UPDATE so the
 * tests can assert on the exact permissions written to
 * certificate_access_grants. grants.cjs and certificateAccess.cjs are the real
 * modules.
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

// --- fixture state -------------------------------------------------------
let REQUESTS = {};        // id -> access_requests row
let CERTS = [];           // certificates rows
let USERS = new Set();    // existing user ids
let EXISTING_GRANTS = []; // rows returned for grant lookups
let PROFILES = {};        // id -> profile row
let USER_CODES = {};      // code -> user row
let WRITES = [];          // every run() call

stub('db.cjs', {
  query: async (sql, params = []) => {
    if (/FROM access_requests/i.test(sql)) {
      const r = REQUESTS[params[0]];
      return r ? [r] : [];
    }
    if (/FROM certificate_access_grants/i.test(sql)) return EXISTING_GRANTS;
    if (/WHERE user_code/i.test(sql)) {
      const u = USER_CODES[params[0]];
      return u ? [u] : [];
    }
    if (/FROM users/i.test(sql)) return USERS.has(params[0]) ? [{ id: params[0] }] : [];
    if (/FROM user_roles/i.test(sql)) return [{ role: (PROFILES[params[0]] || {}).role || null }];
    if (/FROM profiles/i.test(sql)) {
      const p = PROFILES[params[0]];
      return p ? [p] : [];
    }
    if (/SELECT id FROM certificates WHERE id IN/i.test(sql)) {
      const ownerId = params[params.length - 1];
      const ids = params.slice(0, -1);
      return CERTS.filter((c) => ids.includes(c.id) && c.student_id === ownerId).map((c) => ({ id: c.id }));
    }
    if (/FROM certificates/i.test(sql)) return CERTS;
    return [];
  },
  run: async (sql, params = []) => {
    WRITES.push({ sql, params });
    return { changes: 1 };
  },
  generateUniqueQrToken: async () => 'STUB',
});
stub('fileAccess.cjs', {
  resolveSafeFilePath: () => null,
  computeFileHash: async () => 'a'.repeat(64),
  computeIntegrityResult: async () => ({ result: 'MATCH', storedHash: null, computedHash: null }),
});
stub('ocr.cjs', { runOcr: async () => ({ status: 'skipped', data: null }) });
stub('certificateAnalysis.cjs', { analyzeCertificate: () => ({}) });
stub('blockchain.cjs', {
  anchorCertificate: async () => ({}),
  verifyCertificateOnChain: async () => ({ result: 'NOT_ANCHORED', anchor: null }),
  verifyLedgerIntegrity: async () => ({ valid: true }),
  getActiveAnchor: async () => null,
});

const grants = await import(path.join(SERVER, 'services', 'grants.js'));
const router = await import(path.join(SERVER, 'routes', 'certificateAccess.js'));

function handlerFor(method, routePath) {
  for (const layer of router.stack) {
    if (layer.route && layer.route.path === routePath && layer.route.methods[method]) {
      const st = layer.route.stack;
      return st[st.length - 1].handle;
    }
  }
  throw new Error('route not found: ' + routePath);
}
const shareHandler = handlerFor('post', '/certificates/share');

// Pull the permissions out of a recorded INSERT into certificate_access_grants.
function insertedPermissions() {
  return WRITES
    .filter((w) => /INSERT INTO certificate_access_grants/i.test(w.sql))
    .map((w) => JSON.parse(w.params[4]));
}
function revokeWrites() {
  return WRITES.filter((w) => /UPDATE certificate_access_grants[\s\S]*revoked_at = CURRENT_TIMESTAMP/i.test(w.sql));
}
function reset() {
  WRITES = [];
  EXISTING_GRANTS = [];
}

async function callShare(user, body) {
  const req = { authUser: user, body, params: {}, query: {}, headers: {} };
  const out = { status: 200, body: null };
  const res = {
    status(c) { out.status = c; return this; },
    json(b) { out.body = b; return this; },
  };
  await shareHandler(req, res);
  return out;
}

// --- driver --------------------------------------------------------------
let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

const STUDENT = 'student-1';
const INTERVIEWER = 'iv-1';

(async () => {
  USERS = new Set([STUDENT, INTERVIEWER, 'other-student']);
  CERTS = [
    { id: 'c-1', student_id: STUDENT },
    { id: 'c-2', student_id: STUDENT },
    { id: 'c-foreign', student_id: 'other-student' },
  ];
  PROFILES[STUDENT] = { id: STUDENT, student_uid: '1234567890', role: 'student' };
  PROFILES[INTERVIEWER] = { id: INTERVIEWER, role: 'interviewer' };
  USER_CODES['USR-ABCD2345'] = { id: INTERVIEWER, user_code: 'USR-ABCD2345' };

  // ---- 1 & 2: approval grants view+verify, never download ---------------
  console.log('\n=== 1 & 2. Approved access request -> View + Verify, NOT Download ===');
  reset();
  REQUESTS['r-1'] = {
    id: 'r-1', student_id: STUDENT, interviewer_id: INTERVIEWER,
    status: 'approved', approved_certificate_ids: JSON.stringify(['c-1', 'c-2']),
  };
  await grants.syncCertificateAccessGrants('r-1');
  let perms = insertedPermissions();
  check('two grants created (one per approved certificate)', perms.length === 2,
    JSON.stringify(perms));
  check('every grant includes "view"', perms.every((p) => p.includes('view')), JSON.stringify(perms));
  check('every grant includes "verify"', perms.every((p) => p.includes('verify')), JSON.stringify(perms));
  check('NO grant includes "download"', perms.every((p) => !p.includes('download')),
    JSON.stringify(perms));
  check('grants are exactly ["view","verify"]',
    perms.every((p) => JSON.stringify(p) === JSON.stringify(['view', 'verify'])), JSON.stringify(perms));
  check('exported constant matches',
    JSON.stringify(grants.REQUEST_APPROVAL_PERMISSIONS) === JSON.stringify(['view', 'verify']));

  // ---- 3: direct-share permissions unchanged ----------------------------
  console.log('\n=== 3. Direct sharing permissions + expiry UNCHANGED ===');
  reset();
  let r = await callShare(
    { id: STUDENT, role: 'student' },
    { certificateIds: ['c-1'], interviewerUserCode: 'USR-ABCD2345', permissions: ['view', 'verify', 'download'] }
  );
  check('share succeeds', r.status === 200, JSON.stringify(r.body));
  check('student-chosen download IS honoured',
    JSON.stringify(insertedPermissions()) === JSON.stringify([['view', 'verify', 'download']]),
    JSON.stringify(insertedPermissions()));

  reset();
  await callShare(
    { id: STUDENT, role: 'student' },
    { certificateIds: ['c-1'], interviewerUserCode: 'USR-ABCD2345', permissions: ['view'] }
  );
  check('narrower student choice honoured exactly',
    JSON.stringify(insertedPermissions()) === JSON.stringify([['view']]),
    JSON.stringify(insertedPermissions()));

  reset();
  await callShare(
    { id: STUDENT, role: 'student' },
    { certificateIds: ['c-1'], interviewerUserCode: 'USR-ABCD2345' }
  );
  check('share fallback still the full DEFAULT set (untouched)',
    JSON.stringify(insertedPermissions()) === JSON.stringify([['view', 'verify', 'download']]),
    JSON.stringify(insertedPermissions()));
  check('DEFAULT_PERMISSIONS still view+verify+download',
    JSON.stringify(grants.DEFAULT_PERMISSIONS) === JSON.stringify(['view', 'verify', 'download']));

  reset();
  const future = new Date(Date.now() + 86400000).toISOString();
  r = await callShare(
    { id: STUDENT, role: 'student' },
    { certificateIds: ['c-1'], interviewerUserCode: 'USR-ABCD2345', permissions: ['view'], expiresAt: future }
  );
  const ins = WRITES.filter((w) => /INSERT INTO certificate_access_grants/i.test(w.sql));
  // granted_at is a CURRENT_TIMESTAMP literal, not a parameter, so expires_at
  // is the 7th and last bound value (index 6).
  check('expiry still stored on direct share', ins.length === 1 && ins[0].params[6] === future,
    JSON.stringify(ins[0] && ins[0].params));
  reset();
  r = await callShare(
    { id: STUDENT, role: 'student' },
    { certificateIds: ['c-1'], interviewerUserCode: 'USR-ABCD2345', expiresAt: '2000-01-01' }
  );
  check('past expiry still rejected 400', r.status === 400, JSON.stringify(r.body));

  // ---- 4: authorization / ownership checks still enforced ---------------
  console.log('\n=== 4. Authorization / ownership checks STILL ENFORCED ===');
  reset();
  REQUESTS['r-foreign'] = {
    id: 'r-foreign', student_id: STUDENT, interviewer_id: INTERVIEWER,
    status: 'approved', approved_certificate_ids: JSON.stringify(['c-foreign']),
  };
  await grants.syncCertificateAccessGrants('r-foreign');
  check('approval cannot grant a certificate the student does not own',
    insertedPermissions().length === 0, JSON.stringify(insertedPermissions()));

  reset();
  REQUESTS['r-denied'] = {
    id: 'r-denied', student_id: STUDENT, interviewer_id: INTERVIEWER,
    status: 'denied', approved_certificate_ids: JSON.stringify(['c-1']),
  };
  await grants.syncCertificateAccessGrants('r-denied');
  check('denied request creates no grant', insertedPermissions().length === 0);
  check('denied request revokes outstanding grants', revokeWrites().length === 1);

  reset();
  REQUESTS['r-pending'] = {
    id: 'r-pending', student_id: STUDENT, interviewer_id: INTERVIEWER,
    status: 'pending', approved_certificate_ids: JSON.stringify(['c-1']),
  };
  await grants.syncCertificateAccessGrants('r-pending');
  check('pending request grants nothing', WRITES.length === 0);

  reset();
  REQUESTS['r-ghost'] = {
    id: 'r-ghost', student_id: 'nobody', interviewer_id: INTERVIEWER,
    status: 'approved', approved_certificate_ids: JSON.stringify(['c-1']),
  };
  await grants.syncCertificateAccessGrants('r-ghost');
  check('non-existent owner grants nothing', WRITES.length === 0);

  reset();
  r = await callShare({ id: INTERVIEWER, role: 'interviewer' },
    { certificateIds: ['c-1'], interviewerUserCode: 'USR-ABCD2345' });
  check('non-student cannot direct-share (403)', r.status === 403);
  reset();
  r = await callShare({ id: STUDENT, role: 'student' },
    { certificateIds: ['c-foreign'], interviewerUserCode: 'USR-ABCD2345' });
  check('student cannot share a certificate they do not own (403)', r.status === 403);
  check('  ...and no grant was written', insertedPermissions().length === 0);
  reset();
  PROFILES['not-iv'] = { id: 'not-iv', role: 'student' };
  USER_CODES['USR-NOTIV234'] = { id: 'not-iv', user_code: 'USR-NOTIV234' };
  USERS.add('not-iv');
  r = await callShare({ id: STUDENT, role: 'student' },
    { certificateIds: ['c-1'], interviewerUserCode: 'USR-NOTIV234' });
  check('cannot share with a non-interviewer account (400)', r.status === 400, JSON.stringify(r.body));

  reset();
  USER_CODES['USR-SELF2345'] = { id: STUDENT, user_code: 'USR-SELF2345' };
  r = await callShare({ id: STUDENT, role: 'student' },
    { certificateIds: ['c-1'], interviewerUserCode: 'USR-SELF2345' });
  check('cannot share with yourself (400)', r.status === 400);

  reset();
  r = await callShare({ id: STUDENT, role: 'student' },
    { certificateIds: ['c-1'], interviewerUserCode: 'not-a-code' });
  check('malformed User ID rejected (400)', r.status === 400);

  // ---- invalid permission values still filtered -------------------------
  console.log('\n--- permission validation unchanged ---');
  reset();
  await callShare({ id: STUDENT, role: 'student' },
    { certificateIds: ['c-1'], interviewerUserCode: 'USR-ABCD2345', permissions: ['view', 'admin', 'delete'] });
  check('invalid permission values filtered out',
    JSON.stringify(insertedPermissions()) === JSON.stringify([['view']]),
    JSON.stringify(insertedPermissions()));

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})();
