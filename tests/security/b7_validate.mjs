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
 * B7 validation harness.
 *
 * server/db.cjs is stubbed in require.cache before anything loads, so the real
 * SQLite database is never opened. authorizeDataRequest is the real module.
 *
 * The headline assertion is that an UNSCOPED role update is refused: with the
 * pre-fix code it reached data.cjs, which builds its WHERE clause purely from
 * `filters` and would therefore have emitted
 *     UPDATE user_roles SET role = ?
 * with no WHERE - rewriting every account on the platform in one request.
 * That SQL construction is reproduced here from data.cjs to show what the
 * authorization layer is actually preventing.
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

let EXISTING_ROLE_ROWS = []; // rows returned for "does this user already have a role"
let ADMIN_COUNT = 1;

stub('db.cjs', {
  query: async (sql) => {
    if (/SELECT id FROM user_roles WHERE user_id/i.test(sql)) return EXISTING_ROLE_ROWS;
    if (/COUNT\(\*\) as c FROM user_roles WHERE role/i.test(sql)) return [{ c: ADMIN_COUNT }];
    if (/FROM certificate_access_grants/i.test(sql)) return [];
    return [];
  },
  run: async () => ({ changes: 0 }),
  generateUniqueQrToken: async () => 'STUB',
});
stub('grants.cjs', { userExists: async () => true });
stub('fileAccess.cjs', {
  resolveSafeFilePath: () => null,
  computeFileHash: async () => 'x',
});

const { authorizeDataRequest } = await import(path.join(SERVER, 'middleware', 'authorize.js'));

// Mirrors the WHERE-clause construction in server/data.cjs, so a test can show
// the SQL an allowed request would produce.
function whereClauseFor(filters) {
  const conditions = (filters || []).map((f) => {
    if (f.type === 'eq') return f.value === null ? `${f.column} IS NULL` : `${f.column} = ?`;
    if (f.type === 'in') return `${f.column} IN (...)`;
    return '';
  }).filter(Boolean);
  return conditions.length > 0 ? ` WHERE ${conditions.join(' AND ')}` : '';
}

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

const ADMIN = { id: 'admin-1', role: 'student_admin' };
const STUDENT = { id: 'student-1', role: 'student' };
const NOROLE = { id: 'new-1', role: null };

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

(async () => {
  // ============ THE VULNERABILITY: unscoped mass role update ============
  console.log('\n=== B7a. Unscoped role update (mass rewrite) -> REFUSED ===');
  EXISTING_ROLE_ROWS = [];
  let r = await run(
    { table: 'user_roles', method: 'update', columns: '*', filters: [], data: { role: 'student' } },
    ADMIN
  );
  check('admin update with NO filters refused', !r.allowed && r.status === 400,
    'allowed=' + r.allowed + ' status=' + r.status + ' ' + JSON.stringify(r.payload));
  check('error explains a target is required',
    /target a single account/i.test((r.payload || {}).error || ''), JSON.stringify(r.payload));
  check('the SQL this WOULD have produced had no WHERE clause (the bug)',
    whereClauseFor([]) === '', JSON.stringify(whereClauseFor([])));

  // A filter on a non-scoping column must not count as a scope.
  r = await run(
    { table: 'user_roles', method: 'update', columns: '*', filters: [{ type: 'eq', column: 'role', value: 'student' }], data: { role: 'student_admin' } },
    ADMIN
  );
  check('filtering by `role` alone is NOT a valid scope', !r.allowed && r.status === 400,
    JSON.stringify(r.payload));
  r = await run(
    { table: 'user_roles', method: 'update', columns: '*', filters: [{ type: 'eq', column: 'user_id', value: null }], data: { role: 'student' } },
    ADMIN
  );
  check('a null-valued scope filter is refused', !r.allowed && r.status === 400);
  r = await run(
    { table: 'user_roles', method: 'update', columns: '*', filters: [{ type: 'eq', column: 'user_id', value: '   ' }], data: { role: 'student' } },
    ADMIN
  );
  check('a blank scope filter is refused', !r.allowed && r.status === 400);

  // ============ role value validation ==================================
  console.log('\n=== B7b. Arbitrary role values -> REFUSED ===');
  for (const bad of ['wizard', 'admin', 'STUDENT', '', null, 123, 'student_admin ']) {
    r = await run(
      { table: 'user_roles', method: 'update', columns: '*', filters: [{ type: 'eq', column: 'user_id', value: 'u1' }], data: { role: bad } },
      ADMIN
    );
    check(`update to role ${JSON.stringify(bad)} refused`, !r.allowed && r.status === 400,
      'status=' + r.status + ' ' + JSON.stringify(r.payload));
  }
  EXISTING_ROLE_ROWS = [];
  for (const bad of ['wizard', 'superuser', '']) {
    r = await run(
      { table: 'user_roles', method: 'insert', columns: '*', filters: [], data: { user_id: 'u9', role: bad } },
      ADMIN
    );
    check(`admin INSERT of role ${JSON.stringify(bad)} refused`, !r.allowed && r.status === 400,
      'status=' + r.status + ' ' + JSON.stringify(r.payload));
  }

  // ============ privilege re-pointing ==================================
  console.log('\n=== B7c. Re-pointing a role row at another account -> REFUSED ===');
  for (const field of ['user_id', 'id', 'created_at']) {
    r = await run(
      { table: 'user_roles', method: 'update', columns: '*', filters: [{ type: 'eq', column: 'id', value: 'r1' }], data: { role: 'student', [field]: 'victim' } },
      ADMIN
    );
    check(`update touching "${field}" refused`, !r.allowed && r.status === 403, JSON.stringify(r.payload));
  }

  // ============ duplicate role rows ====================================
  console.log('\n=== B7d. Admin can no longer create a second role row ===');
  EXISTING_ROLE_ROWS = [{ id: 'existing-role' }];
  r = await run(
    { table: 'user_roles', method: 'insert', columns: '*', filters: [], data: { user_id: 'u1', role: 'certificate_provider' } },
    ADMIN
  );
  check('admin INSERT for an account that already has a role refused',
    !r.allowed && r.status === 403, 'status=' + r.status + ' ' + JSON.stringify(r.payload));
  check('  ...reason states a role already exists',
    /already been assigned/i.test((r.payload || {}).error || ''), JSON.stringify(r.payload));

  // ============ PRESERVED BEHAVIOUR ====================================
  console.log('\n=== Preserved: the real ManageUsers flows still work ===');
  EXISTING_ROLE_ROWS = [];
  for (const role of ['student', 'interviewer', 'certificate_provider', 'student_admin']) {
    r = await run(
      { table: 'user_roles', method: 'update', columns: '*', filters: [{ type: 'eq', column: 'user_id', value: 'u1' }], data: { role } },
      ADMIN
    );
    check(`admin can set role "${role}" (scoped by user_id)`, r.allowed,
      'status=' + r.status + ' ' + JSON.stringify(r.payload));
  }
  r = await run(
    { table: 'user_roles', method: 'update', columns: '*', filters: [{ type: 'eq', column: 'id', value: 'role-row-1' }], data: { role: 'student' } },
    ADMIN
  );
  check('admin can also scope by the role row id', r.allowed, JSON.stringify(r.payload));
  check('the allowed update produces a real WHERE clause',
    whereClauseFor([{ type: 'eq', column: 'user_id', value: 'u1' }]) === ' WHERE user_id = ?');

  EXISTING_ROLE_ROWS = [];
  r = await run(
    { table: 'user_roles', method: 'insert', columns: '*', filters: [], data: { user_id: 'u-new', role: 'interviewer' } },
    ADMIN
  );
  check('admin can assign a role to an account that has none', r.allowed, JSON.stringify(r.payload));
  r = await run({ table: 'user_roles', method: 'select', columns: '*', filters: [] }, ADMIN);
  check('admin can still read the whole role table (ManageUsers list)', r.allowed);

  console.log('\n--- non-admin restrictions unchanged ---');
  r = await run(
    { table: 'user_roles', method: 'update', columns: '*', filters: [{ type: 'eq', column: 'user_id', value: 'student-1' }], data: { role: 'student_admin' } },
    STUDENT
  );
  check('student cannot update any role (403)', !r.allowed && r.status === 403, JSON.stringify(r.payload));
  r = await run(
    { table: 'user_roles', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'user_id', value: 'student-1' }] },
    STUDENT
  );
  check('student can still read their OWN role', r.allowed);
  r = await run(
    { table: 'user_roles', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'user_id', value: 'someone-else' }] },
    STUDENT
  );
  check("student still cannot read someone else's role (403)", !r.allowed && r.status === 403);

  console.log('\n--- self-assignment rules unchanged ---');
  EXISTING_ROLE_ROWS = [];
  ADMIN_COUNT = 1;
  r = await run(
    { table: 'user_roles', method: 'insert', columns: '*', filters: [], data: { user_id: 'new-1', role: 'student_admin' } },
    NOROLE
  );
  check('self-assigning admin refused while an admin exists (403)', !r.allowed && r.status === 403,
    JSON.stringify(r.payload));
  ADMIN_COUNT = 0;
  r = await run(
    { table: 'user_roles', method: 'insert', columns: '*', filters: [], data: { user_id: 'new-1', role: 'student_admin' } },
    NOROLE
  );
  check('bootstrap admin still allowed when none exists', r.allowed, JSON.stringify(r.payload));
  ADMIN_COUNT = 1;
  r = await run(
    { table: 'user_roles', method: 'insert', columns: '*', filters: [], data: { user_id: 'new-1', role: 'student' } },
    NOROLE
  );
  check('self-assigning a self-serve role still allowed', r.allowed, JSON.stringify(r.payload));
  r = await run(
    { table: 'user_roles', method: 'insert', columns: '*', filters: [], data: { user_id: 'someone-else', role: 'student' } },
    NOROLE
  );
  check('cannot assign a role to another account (403)', !r.allowed && r.status === 403);
  EXISTING_ROLE_ROWS = [{ id: 'r' }];
  r = await run(
    { table: 'user_roles', method: 'insert', columns: '*', filters: [], data: { user_id: 'student-1', role: 'certificate_provider' } },
    STUDENT
  );
  check('cannot escalate by adding a second role to own account (403)',
    !r.allowed && r.status === 403, JSON.stringify(r.payload));

  console.log('\n--- other methods / tables unaffected ---');
  r = await run({ table: 'user_roles', method: 'delete', columns: '*', filters: [] }, ADMIN);
  check('delete on user_roles still denied', !r.allowed && r.status === 403);
  r = await run(
    { table: 'profiles', method: 'update', columns: '*', filters: [{ type: 'eq', column: 'id', value: 'student-1' }], data: { full_name: 'X' } },
    STUDENT
  );
  check('profiles update still works (untouched)', r.allowed, JSON.stringify(r.payload));

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
