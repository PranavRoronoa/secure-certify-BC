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
 * B10 validation harness.
 *
 * server/db.cjs is stubbed in require.cache before anything loads, so the real
 * SQLite database is never opened. grants.cjs is then loaded for REAL on top of
 * the stub, so getUserRole/userExists are the genuine implementations rather
 * than test doubles. authorizeDataRequest is the real module.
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

// --- fixture world --------------------------------------------------------
let USERS = {};    // id -> role
let REQUESTS = []; // { interviewer_id, student_id, status, requested_at }

stub('db.cjs', {
  query: async (sql, params = []) => {
    if (/FROM access_requests/i.test(sql)) {
      const [interviewerId, studentId] = params;
      return REQUESTS
        .filter((r) => r.interviewer_id === interviewerId && r.student_id === studentId)
        .sort((a, b) => String(b.requested_at).localeCompare(String(a.requested_at)))
        .slice(0, 1)
        .map((r) => ({ status: r.status }));
    }
    if (/FROM user_roles/i.test(sql)) {
      const role = USERS[params[0]];
      return role ? [{ role }] : [];
    }
    if (/FROM users/i.test(sql)) {
      return Object.prototype.hasOwnProperty.call(USERS, params[0]) ? [{ id: params[0] }] : [];
    }
    if (/FROM certificate_access_grants/i.test(sql)) return [];
    return [];
  },
  run: async () => ({ changes: 1 }),
  generateUniqueQrToken: async () => 'STUB',
});
stub('fileAccess.cjs', {
  resolveSafeFilePath: () => null,
  computeFileHash: async () => 'a'.repeat(64),
});

const { authorizeDataRequest } = await import(path.join(SERVER, 'middleware', 'authorize.js'));

async function run(body, user) {
  const req = { body: JSON.parse(JSON.stringify(body)), authUser: user };
  let status = 200, payload = null, allowed = false;
  const res = {
    status(c) { status = c; return this; },
    json(p) { payload = p; return this; },
  };
  await authorizeDataRequest(req, res, () => { allowed = true; });
  return { req, status, payload, allowed };
}

const IV = { id: 'iv-1', role: 'interviewer' };
const IV2 = { id: 'iv-2', role: 'interviewer' };
const STUDENT = { id: 'student-1', role: 'student' };

function insert(target, user = IV) {
  return run(
    { table: 'access_requests', method: 'insert', columns: '*', filters: [],
      data: { student_id: target, student_uid: '123', status: 'pending' } },
    user
  );
}

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

(async () => {
  USERS = {
    'iv-1': 'interviewer',
    'iv-2': 'interviewer',
    'student-1': 'student',
    'student-2': 'student',
    'provider-1': 'certificate_provider',
    'admin-1': 'student_admin',
    'norole-1': null,
  };
  REQUESTS = [];

  // ================= 1. duplicate requests refused =====================
  console.log('\n=== B10a. Duplicate access requests -> REFUSED ===');
  let r = await insert('student-1');
  check('the first request is allowed', r.allowed, 'status=' + r.status + ' ' + JSON.stringify(r.payload));

  // Simulate the row the allowed request would have written.
  REQUESTS.push({ interviewer_id: 'iv-1', student_id: 'student-1', status: 'pending', requested_at: '2024-01-01' });

  r = await insert('student-1');
  check('a second request to the same student is refused', !r.allowed && r.status === 409,
    'status=' + r.status + ' ' + JSON.stringify(r.payload));
  check('  ...and the message names the existing status',
    /already have a pending request/i.test((r.payload || {}).error || ''), JSON.stringify(r.payload));

  console.log('\n--- spam attempt: ten requests in a row ---');
  let blocked = 0;
  for (let i = 0; i < 10; i++) {
    const x = await insert('student-1');
    if (!x.allowed && x.status === 409) blocked++;
  }
  check('all 10 further requests refused', blocked === 10, 'blocked=' + blocked);

  console.log('\n--- an approved/denied request also blocks a re-request ---');
  REQUESTS = [{ interviewer_id: 'iv-1', student_id: 'student-2', status: 'approved', requested_at: '2024-01-01' }];
  r = await insert('student-2');
  check('existing APPROVED request blocks a new one', !r.allowed && r.status === 409,
    JSON.stringify(r.payload));
  check('  ...message reflects the approved status',
    /already have a approved request/i.test((r.payload || {}).error || ''), JSON.stringify(r.payload));
  REQUESTS = [{ interviewer_id: 'iv-1', student_id: 'student-2', status: 'denied', requested_at: '2024-01-01' }];
  r = await insert('student-2');
  check('existing DENIED request blocks a new one (matches the UI rule)',
    !r.allowed && r.status === 409, JSON.stringify(r.payload));

  console.log('\n--- most recent status is reported when several rows exist ---');
  REQUESTS = [
    { interviewer_id: 'iv-1', student_id: 'student-2', status: 'denied', requested_at: '2024-01-01' },
    { interviewer_id: 'iv-1', student_id: 'student-2', status: 'approved', requested_at: '2024-06-01' },
  ];
  r = await insert('student-2');
  check('reports the newest request, deterministically',
    /approved/.test((r.payload || {}).error || ''), JSON.stringify(r.payload));

  console.log('\n--- the block is per interviewer, not global ---');
  REQUESTS = [{ interviewer_id: 'iv-1', student_id: 'student-1', status: 'pending', requested_at: '2024-01-01' }];
  r = await insert('student-1', IV2);
  check('a DIFFERENT interviewer can still request the same student', r.allowed,
    'status=' + r.status + ' ' + JSON.stringify(r.payload));

  console.log('\n--- batched duplicates in one request ---');
  REQUESTS = [];
  r = await run(
    { table: 'access_requests', method: 'insert', columns: '*', filters: [],
      data: [{ student_id: 'student-1', student_uid: '1' }, { student_id: 'student-1', student_uid: '1' }] },
    IV
  );
  check('the same student twice in one batch is refused', !r.allowed && r.status === 409,
    'status=' + r.status + ' ' + JSON.stringify(r.payload));
  r = await run(
    { table: 'access_requests', method: 'insert', columns: '*', filters: [],
      data: [{ student_id: 'student-1', student_uid: '1' }, { student_id: 'student-2', student_uid: '2' }] },
    IV
  );
  check('two DIFFERENT students in one batch is still allowed', r.allowed, JSON.stringify(r.payload));

  // ================= 2. self-request refused ============================
  console.log('\n=== B10b. Self-request -> REFUSED ===');
  REQUESTS = [];
  r = await insert('iv-1');
  check('interviewer requesting access from themselves is refused',
    !r.allowed && r.status === 400, 'status=' + r.status + ' ' + JSON.stringify(r.payload));
  check('  ...with a message naming the actual problem',
    /yourself/i.test((r.payload || {}).error || ''), JSON.stringify(r.payload));

  // ================= 3. non-student targets refused =====================
  console.log('\n=== B10c. Non-student targets -> REFUSED ===');
  for (const [target, what] of [
    ['provider-1', 'a certificate provider'],
    ['admin-1', 'an administrator'],
    ['iv-2', 'another interviewer'],
    ['norole-1', 'an account with no role'],
  ]) {
    r = await insert(target);
    check(`request against ${what} refused`, !r.allowed && r.status === 400,
      'status=' + r.status + ' ' + JSON.stringify(r.payload));
  }
  r = await insert('provider-1');
  check('  ...message says a student account is required',
    /student account/i.test((r.payload || {}).error || ''), JSON.stringify(r.payload));

  // ================= PRESERVED BEHAVIOUR ================================
  console.log('\n=== Preserved: the normal RequestAccess flow still works ===');
  REQUESTS = [];
  r = await insert('student-1');
  check('a genuine first request to a real student is allowed', r.allowed, JSON.stringify(r.payload));
  check('  ...interviewer_id is still forced to the caller',
    r.req.body.data.interviewer_id === 'iv-1', JSON.stringify(r.req.body.data));
  check('  ...status is still forced to pending',
    r.req.body.data.status === 'pending', JSON.stringify(r.req.body.data));

  r = await insert('student-1', STUDENT);
  check('a student still cannot create an access request (403)',
    !r.allowed && r.status === 403, JSON.stringify(r.payload));
  r = await insert('student-1', { id: 'admin-1', role: 'student_admin' });
  check('an admin still cannot create one either (403)',
    !r.allowed && r.status === 403, JSON.stringify(r.payload));

  r = await run(
    { table: 'access_requests', method: 'insert', columns: '*', filters: [], data: { student_uid: '123' } },
    IV
  );
  check('missing student_id still refused (400)', !r.allowed && r.status === 400, JSON.stringify(r.payload));
  r = await insert('ghost-user');
  check('non-existent target still refused (400)', !r.allowed && r.status === 400, JSON.stringify(r.payload));

  console.log('\n--- select and update branches untouched ---');
  r = await run(
    { table: 'access_requests', method: 'select', columns: '*', filters: [] },
    IV
  );
  check('interviewer select still scoped to their own requests',
    r.allowed && JSON.stringify(r.req.body.filters).includes('interviewer_id'),
    JSON.stringify(r.req.body.filters));
  r = await run(
    { table: 'access_requests', method: 'select', columns: '*', filters: [] },
    STUDENT
  );
  check('student select still scoped to requests addressed to them',
    r.allowed && JSON.stringify(r.req.body.filters).includes('student_id'),
    JSON.stringify(r.req.body.filters));
  r = await run(
    { table: 'access_requests', method: 'update', columns: '*', filters: [], data: { status: 'approved' } },
    STUDENT
  );
  check('update still requires an id filter (400)', !r.allowed && r.status === 400,
    JSON.stringify(r.payload));

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
