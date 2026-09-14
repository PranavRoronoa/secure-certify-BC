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
 * B1 validation harness — static/logic only.
 *
 * Stubs server/db.cjs, server/grants.cjs and server/fileAccess.cjs in
 * require.cache BEFORE authorize.cjs is loaded, so the real SQLite database is
 * never opened and no migration runs. Exercises authorizeDataRequest directly
 * and asserts on the column list it hands to data.cjs.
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
let GRANTS = []; // rows returned for the interviewer grant lookup

stub('db.cjs', {
  query: async (sql) => {
    if (/FROM certificate_access_grants/i.test(sql)) return GRANTS;
    return [];
  },
  run: async () => ({ changes: 0 }),
  generateUniqueQrToken: async () => 'STUB_TOKEN',
});
stub('grants.cjs', { userExists: async () => true });
stub('fileAccess.cjs', {
  resolveSafeFilePath: () => null,
  computeFileHash: async () => 'deadbeef',
});

const { authorizeDataRequest } = await import(path.join(SERVER, 'middleware', 'authorize.js'));

// --- test driver ---------------------------------------------------------
let pass = 0;
let fail = 0;

function check(name, cond, detail) {
  if (cond) {
    pass++;
    console.log('  PASS  ' + name);
  } else {
    fail++;
    console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : ''));
  }
}

async function run(body, user) {
  const req = { body: JSON.parse(JSON.stringify(body)), authUser: user };
  let status = 200;
  let payload = null;
  let passed = false;
  const res = {
    status(c) { status = c; return this; },
    json(p) { payload = p; return this; },
  };
  await authorizeDataRequest(req, res, () => { passed = true; });
  return { req, status, payload, allowed: passed };
}

const INTERVIEWER = { id: 'iv-1', role: 'interviewer' };
const STUDENT = { id: 'st-1', role: 'student' };
const PROVIDER = { id: 'pv-1', role: 'certificate_provider' };
const ADMIN = { id: 'ad-1', role: 'student_admin' };

const SECRET = [
  'qr_token', 'sha256_hash', 'certificate_ocr_data', 'certificate_ai_analysis',
  'certificate_ocr_status', 'certificate_ai_status', 'blockchain_tx_hash',
  'blockchain_reference', 'revoked_at',
];

function cols(r) { return r.req.body.columns; }
function has(r, c) {
  return String(cols(r)).split(',').map((x) => x.trim()).includes(c);
}

(async () => {
  console.log('\n=== B1: view-only interviewer must not receive qr_token ===');
  GRANTS = [{ certificate_id: 'c-1' }];
  let r = await run(
    { table: 'certificates', method: 'select', columns: '*', filters: [] },
    INTERVIEWER
  );
  check('interviewer select * is allowed', r.allowed);
  check('columns are pinned (not "*")', cols(r) !== '*', 'got: ' + cols(r));
  check('qr_token NOT returned', !has(r, 'qr_token'), 'got: ' + cols(r));
  check('sha256_hash NOT returned', !has(r, 'sha256_hash'));
  check('certificate_ocr_data NOT returned', !has(r, 'certificate_ocr_data'));
  check('certificate_ai_analysis NOT returned', !has(r, 'certificate_ai_analysis'));
  check('file_url NOT returned', !has(r, 'file_url'));
  check('rows still restricted to granted ids',
    JSON.stringify(r.req.body.filters) === JSON.stringify([{ type: 'in', column: 'id', value: ['c-1'] }]),
    JSON.stringify(r.req.body.filters));
  check('UI fields preserved (name/uid/status/issued_at/file_type/blockchain_status)',
    ['id', 'certificate_name', 'student_uid', 'status', 'issued_at', 'file_type', 'blockchain_status']
      .every((c) => has(r, c)), 'got: ' + cols(r));

  console.log('\n=== interviewer cannot opt back in by naming the column ===');
  r = await run(
    { table: 'certificates', method: 'select', columns: 'id, qr_token', filters: [] },
    INTERVIEWER
  );
  check('explicit qr_token request is overridden', r.allowed && !has(r, 'qr_token'),
    'allowed=' + r.allowed + ' cols=' + cols(r));

  console.log('\n=== interviewer with no grants still gets nothing ===');
  GRANTS = [];
  r = await run({ table: 'certificates', method: 'select', columns: '*', filters: [] }, INTERVIEWER);
  check('forceEmpty still set', r.req.__forceEmpty === true);

  console.log('\n=== owner/provider/admin keep what the UI needs ===');
  GRANTS = [];
  r = await run(
    { table: 'certificates', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'student_id', value: 'st-1' }] },
    STUDENT
  );
  check('student select own certs allowed', r.allowed);
  check('student DOES get qr_token (QR dialog)', has(r, 'qr_token'), 'got: ' + cols(r));
  check('student gets blockchain_status', has(r, 'blockchain_status'));
  check('student gets file_url (React key fallback)', has(r, 'file_url'));
  check('student does NOT get ocr/ai/sha256',
    !has(r, 'sha256_hash') && !has(r, 'certificate_ocr_data') && !has(r, 'certificate_ai_analysis'));

  r = await run(
    { table: 'certificates', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'provider_id', value: 'pv-1' }] },
    PROVIDER
  );
  check('provider select own issued allowed', r.allowed);
  check('provider gets no ocr/ai/sha256',
    !has(r, 'sha256_hash') && !has(r, 'certificate_ocr_data') && !has(r, 'certificate_ai_analysis'));

  r = await run({ table: 'certificates', method: 'select', columns: '*', filters: [] }, ADMIN);
  check('admin select all allowed', r.allowed);
  check('admin gets no ocr/ai/sha256 either',
    SECRET.filter((c) => c !== 'qr_token').every((c) => !has(r, c)), 'got: ' + cols(r));

  console.log('\n=== public verify-by-UID lookup unchanged ===');
  r = await run(
    {
      table: 'certificates', method: 'select', columns: '*',
      filters: [
        { type: 'eq', column: 'student_uid', value: '123' },
        { type: 'eq', column: 'status', value: 'issued' },
      ],
    },
    INTERVIEWER
  );
  check('verify-by-UID allowed', r.allowed);
  check('pinned to VERIFY_LOOKUP_COLUMNS',
    cols(r) === 'id, certificate_name, student_uid, status, issued_at, file_type', 'got: ' + cols(r));
  check('verify-by-UID leaks no qr_token', !has(r, 'qr_token'));

  console.log('\n=== count queries still work (COUNT(*) leaks no values) ===');
  r = await run({ table: 'certificates', method: 'select', columns: 'exact', filters: [] }, ADMIN);
  check('admin exact count preserved', r.allowed && cols(r) === 'exact', 'got: ' + cols(r));
  GRANTS = [{ certificate_id: 'c-1' }];
  r = await run({ table: 'certificates', method: 'select', columns: 'exact', filters: [] }, INTERVIEWER);
  check('interviewer exact count preserved', r.allowed && cols(r) === 'exact', 'got: ' + cols(r));

  console.log('\n=== unreadable columns are still rejected outright ===');
  for (const c of ['sha256_hash', 'certificate_ocr_data', 'certificate_ai_analysis', 'encrypted_password']) {
    r = await run({ table: 'certificates', method: 'select', columns: 'id, ' + c, filters: [] }, ADMIN);
    check('explicit "' + c + '" rejected 400', !r.allowed && r.status === 400,
      'allowed=' + r.allowed + ' status=' + r.status);
  }

  console.log('\n=== SQL-expression smuggling still blocked (pre-existing control) ===');
  r = await run(
    {
      table: 'profiles', method: 'select',
      columns: '(SELECT encrypted_password FROM users) AS x',
      filters: [{ type: 'eq', column: 'id', value: 'st-1' }],
    },
    STUDENT
  );
  check('subquery in columns rejected 400', !r.allowed && r.status === 400);

  console.log('\n=== other tables unchanged ===');
  r = await run(
    { table: 'profiles', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'id', value: 'st-1' }] },
    STUDENT
  );
  check('profiles * expands to the same 7 columns',
    cols(r) === 'id, email, full_name, avatar_url, student_uid, created_at, updated_at', 'got: ' + cols(r));

  r = await run(
    { table: 'profiles', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'student_uid', value: '123' }] },
    PROVIDER
  );
  check('profiles UID lookup still pinned to id', cols(r) === 'id', 'got: ' + cols(r));

  r = await run(
    { table: 'access_requests', method: 'select', columns: '*', filters: [] },
    STUDENT
  );
  check('access_requests * expands and stays scoped',
    r.allowed && String(cols(r)).includes('approved_certificate_ids')
      && JSON.stringify(r.req.body.filters).includes('student_id'), 'got: ' + cols(r));

  r = await run({ table: 'user_roles', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'user_id', value: 'st-1' }] }, STUDENT);
  check('user_roles * expands to 4 columns',
    cols(r) === 'id, user_id, role, created_at', 'got: ' + cols(r));

  console.log('\n=== write paths untouched ===');
  r = await run(
    { table: 'certificates', method: 'insert', columns: '*', filters: [], data: { qr_token: 'x' } },
    PROVIDER
  );
  check('client cannot write qr_token (still 400)', !r.allowed && r.status === 400);
  r = await run(
    { table: 'certificates', method: 'insert', columns: '*', filters: [], data: { sha256_hash: 'x' } },
    PROVIDER
  );
  check('client cannot write sha256_hash (still 400)', !r.allowed && r.status === 400);
  r = await run({ table: 'certificates', method: 'delete', columns: '*', filters: [] }, ADMIN);
  check('certificate delete still denied', !r.allowed && r.status === 403);
  r = await run({ table: 'certificates', method: 'update', columns: '*', filters: [], data: { status: 'issued' } }, ADMIN);
  check('certificate update still denied', !r.allowed && r.status === 403);
  r = await run(
    { table: 'certificates', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'student_id', value: 'OTHER' }] },
    STUDENT
  );
  check("student cannot read another student's certs", !r.allowed && r.status === 403);

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})();
