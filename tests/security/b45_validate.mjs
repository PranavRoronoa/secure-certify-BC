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
 * B4 / B5 validation harness.
 *
 * server/db.cjs is stubbed, but the stub is backed by a REAL in-memory SQLite
 * database (:memory:) using the sqlite3 driver already in the project. That
 * matters here: the whole fix rests on SQLite's COLLATE NOCASE semantics, and
 * a hand-written JS fake of the query layer would prove nothing about them.
 * The on-disk database.sqlite is never opened.
 *
 * bcrypt and jsonwebtoken are the real libraries.
 */
import path from 'path';
import Module from 'module';
import sqlite3 from 'sqlite3';

const SERVER = path.resolve(__dirname, 'backend');
process.env.JWT_SECRET = process.env.JWT_SECRET || 'test-secret-for-harness-only';

// --- real in-memory database ---------------------------------------------
const mem = new sqlite3.Database(':memory:');
const memQuery = (sql, params = []) =>
  new Promise((res, rej) => mem.all(sql, params, (e, r) => (e ? rej(e) : res(r))));
const memRun = (sql, params = []) =>
  new Promise((res, rej) =>
    mem.run(sql, params, function (e) { e ? rej(e) : res({ lastID: this.lastID, changes: this.changes }); })
  );

function stub(file, exports) {
  const full = path.join(SERVER, file);
  const m = new Module(full);
  m.filename = full;
  m.loaded = true;
  m.exports = exports;
  require.cache[full] = m;
}

let codeCounter = 0;
stub('db.cjs', {
  query: memQuery,
  run: memRun,
  generateUniqueUserCode: async () => `USR-TEST${String(++codeCounter).padStart(4, '0')}`,
  generateUniqueQrToken: async () => 'STUB',
  db: mem,
  ready: Promise.resolve(),
});
stub('fileAccess.cjs', {
  resolveSafeFilePath: () => null,
  computeFileHash: async () => 'a'.repeat(64),
  computeIntegrityResult: async () => ({ result: 'NO_FINGERPRINT' }),
});

const { router } = await import(path.join(SERVER, 'routes', 'auth.js'));
const { requireAuth } = await import(path.join(SERVER, 'middleware', 'authorize.js'));

function handlerFor(method, routePath) {
  for (const layer of router.stack) {
    if (layer.route && layer.route.path === routePath && layer.route.methods[method]) {
      const st = layer.route.stack;
      return st[st.length - 1].handle;
    }
  }
  throw new Error('route not found: ' + routePath);
}
const signup = handlerFor('post', '/signup');
const login = handlerFor('post', '/login');
const session = handlerFor('get', '/session');

async function call(handler, { body = {}, headers = {}, ip = '1.2.3.4' } = {}) {
  const req = { body, headers, ip, params: {}, query: {} };
  const out = { status: 200, body: null };
  const res = {
    status(c) { out.status = c; return this; },
    json(b) { out.body = b; return this; },
    set() { return this; },
  };
  await handler(req, res);
  return out;
}

// --- driver ---------------------------------------------------------------
let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

(async () => {
  // Schema mirrors server/db.cjs for the tables auth.cjs touches.
  await memRun(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL,
    encrypted_password TEXT NOT NULL, user_code TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
  // The B5 backstop index, so every app-level flow below runs against the same
  // schema the server will actually have after startup.
  await memRun('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_nocase ON users(email COLLATE NOCASE)');
  await memRun(`CREATE TABLE profiles (id TEXT PRIMARY KEY, email TEXT NOT NULL, full_name TEXT NOT NULL,
    avatar_url TEXT, student_uid TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
  await memRun(`CREATE TABLE user_roles (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, role TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);

  const ok = { full_name: 'Test User', role: 'student', student_uid: 'UID-1' };

  // ---- 1. password < 8 rejected ----------------------------------------
  console.log('\n=== 1. Password shorter than 8 characters -> REJECTED ===');
  for (const pw of ['', 'a', 'short', '1234567']) {
    const r = await call(signup, { body: { email: `pw${pw.length}@x.com`, password: pw, data: ok } });
    check(`password of length ${pw.length} rejected 400`, r.status === 400, JSON.stringify(r.body));
  }
  let r = await call(signup, { body: { email: 'msg@x.com', password: 'short', data: ok } });
  check('error names the 8-character rule', /8 characters/.test(r.body.error || ''), JSON.stringify(r.body));
  let cnt = await memQuery('SELECT COUNT(*) c FROM users');
  check('NO account was created by any rejected signup', cnt[0].c === 0, 'users=' + cnt[0].c);
  cnt = await memQuery('SELECT COUNT(*) c FROM profiles');
  check('no orphan profile row either', cnt[0].c === 0);

  // ---- 2. password >= 8 preserves the existing flow ---------------------
  console.log('\n=== 2. Password >= 8 -> existing signup flow PRESERVED ===');
  r = await call(signup, { body: { email: 'alice@example.com', password: 'password123', data: ok } });
  check('signup succeeds (200)', r.status === 200, JSON.stringify(r.body));
  check('session token returned', !!(r.body.session && r.body.session.access_token));
  check('user_code issued server-side', /^USR-/.test(r.body.user.user_code || ''));
  const rows = await memQuery('SELECT * FROM users');
  check('exactly one user row', rows.length === 1);
  check('password is bcrypt-hashed, never stored plain',
    rows[0].encrypted_password !== 'password123' && rows[0].encrypted_password.startsWith('$2'),
    rows[0].encrypted_password.slice(0, 10));
  const profs = await memQuery('SELECT * FROM profiles');
  check('profile row created', profs.length === 1 && profs[0].full_name === 'Test User');
  const roles = await memQuery('SELECT * FROM user_roles');
  check('role assigned', roles.length === 1 && roles[0].role === 'student');
  check('exactly-8 characters accepted (boundary)',
    (await call(signup, { body: { email: 'eight@x.com', password: '12345678', data: { ...ok, student_uid: 'UID-8' } } })).status === 200);

  // ---- 3. mixed-case email cannot create a duplicate identity -----------
  console.log('\n=== 3. Mixed-case email cannot create a DUPLICATE IDENTITY ===');
  for (const variant of ['ALICE@example.com', 'Alice@Example.com', '  alice@example.com  ']) {
    r = await call(signup, { body: { email: variant, password: 'password123', data: { ...ok, student_uid: 'x' + variant } } });
    check(`"${variant.trim()}" rejected as existing user`,
      r.status === 400 && /already exists/i.test(r.body.error || ''), JSON.stringify(r.body));
  }
  cnt = await memQuery("SELECT COUNT(*) c FROM users WHERE LOWER(TRIM(email)) = 'alice@example.com'");
  check('still exactly one alice identity', cnt[0].c === 1, 'count=' + cnt[0].c);

  console.log('\n--- new accounts are stored normalized ---');
  await call(signup, { body: { email: '  BOB@Example.COM  ', password: 'password123', data: { ...ok, student_uid: 'UID-BOB' } } });
  const bob = await memQuery("SELECT email FROM users WHERE email = 'bob@example.com'");
  check('stored lowercase and trimmed', bob.length === 1, JSON.stringify(await memQuery('SELECT email FROM users')));
  const bobProf = await memQuery("SELECT email FROM profiles WHERE email = 'bob@example.com'");
  check('profiles row normalized too', bobProf.length === 1);

  console.log('\n--- DB backstop: the concurrent-signup race is closed ---');
  // Simulates two sign-ups racing: both pass the application existence check,
  // then both insert. The second insert is what the index has to stop.
  let raceErr = null;
  try {
    await memRun('INSERT INTO users (id, email, encrypted_password, user_code) VALUES (?,?,?,?)',
      ['race-1', 'ALICE@EXAMPLE.COM', 'hash', 'USR-RACE0001']);
  } catch (e) { raceErr = e; }
  check('direct INSERT bypassing the app check is rejected by the index',
    raceErr !== null && /UNIQUE constraint/i.test(raceErr.message), raceErr && raceErr.message);
  const aliceCount = await memQuery("SELECT COUNT(*) c FROM users WHERE email = 'alice@example.com' COLLATE NOCASE");
  check('  ...still exactly one alice account', aliceCount[0].c === 1, 'count=' + aliceCount[0].c);

  // ---- 4. login works regardless of casing ------------------------------
  console.log('\n=== 4. Login works consistently REGARDLESS OF CASING ===');
  let n = 0;
  for (const variant of ['alice@example.com', 'ALICE@EXAMPLE.COM', 'Alice@Example.com', '  alice@example.com  ']) {
    r = await call(login, { body: { email: variant, password: 'password123' }, ip: '10.0.0.' + ++n });
    check(`login with "${variant.trim()}" succeeds`, r.status === 200 && !!r.body.session,
      JSON.stringify(r.body));
  }
  r = await call(login, { body: { email: 'ALICE@EXAMPLE.COM', password: 'wrong-password' }, ip: '10.1.0.1' });
  check('wrong password still rejected regardless of casing',
    r.status === 400 && /invalid credentials/i.test(r.body.error || ''), JSON.stringify(r.body));

  console.log('\n--- LEGACY account stored with mixed case still signs in ---');
  // Mirrors the real row found in database.sqlite: "Pranavss@gmail.com".
  const bcrypt = await import('bcryptjs');
  await memRun('INSERT INTO users (id, email, encrypted_password, user_code) VALUES (?,?,?,?)',
    ['legacy-1', 'Pranavss@gmail.com', await bcrypt.hash('legacypass123', 10), 'USR-LEGACY01']);
  for (const variant of ['pranavss@gmail.com', 'Pranavss@gmail.com', 'PRANAVSS@GMAIL.COM']) {
    r = await call(login, { body: { email: variant, password: 'legacypass123' }, ip: '10.2.0.' + ++n });
    check(`legacy mixed-case row signs in via "${variant}"`, r.status === 200 && !!r.body.session,
      JSON.stringify(r.body));
  }
  check('legacy row was NOT rewritten in the database',
    (await memQuery("SELECT email FROM users WHERE id='legacy-1'"))[0].email === 'Pranavss@gmail.com');
  r = await call(signup, { body: { email: 'PRANAVSS@GMAIL.COM', password: 'password123', data: ok } });
  check('cannot register a case-variant of the legacy account',
    r.status === 400 && /already exists/i.test(r.body.error || ''), JSON.stringify(r.body));

  // ---- 5. authentication / role resolution intact -----------------------
  console.log('\n=== 5. Authentication + role resolution INTACT ===');
  r = await call(login, { body: { email: 'alice@example.com', password: 'password123' }, ip: '10.3.0.1' });
  const token = r.body.session.access_token;
  const sess = await call(session, { headers: { authorization: 'Bearer ' + token } });
  check('/session resolves the token', !!(sess.body.session && sess.body.session.user), JSON.stringify(sess.body));
  check('/session returns the normalized email',
    sess.body.session.user.email === 'alice@example.com', JSON.stringify(sess.body.session.user));

  let authed = null;
  const req = { headers: { authorization: 'Bearer ' + token } };
  await requireAuth(req, { status: () => ({ json: () => {} }) }, () => { authed = req.authUser; });
  check('requireAuth authenticates the token', !!authed, JSON.stringify(authed));
  check('requireAuth resolves the role from the database', authed && authed.role === 'student',
    JSON.stringify(authed));
  check('requireAuth reads email from the DB, not the JWT', authed && authed.email === 'alice@example.com');

  const badSess = await call(session, { headers: { authorization: 'Bearer not-a-token' } });
  check('invalid token yields no session', badSess.body.session === null);

  console.log('\n--- signup guards unchanged ---');
  r = await call(signup, { body: { email: 'noemail@x.com', password: '' } });
  check('missing password still 400', r.status === 400);
  r = await call(signup, { body: { email: '', password: 'password123' } });
  check('missing email still 400', r.status === 400);
  r = await call(signup, { body: { email: 'dup-uid@x.com', password: 'password123', data: { ...ok, student_uid: 'UID-1' } } });
  check('duplicate student_uid still 409', r.status === 409, JSON.stringify(r.body));
  r = await call(signup, { body: { email: 'badrole@x.com', password: 'password123', data: { full_name: 'x', role: 'wizard' } } });
  check('invalid role still rejected', r.status === 400, JSON.stringify(r.body));

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  mem.close();
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
