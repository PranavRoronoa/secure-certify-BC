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
 * B12 validation harness.
 *
 * The decisive test is behavioural, not a grep: Math.random is frozen to a
 * constant before any identifier is generated. A generator still built on it
 * would emit the same value every time. Anything that keeps varying is drawing
 * from somewhere else.
 *
 * Part A  - grants.cjs generateId (db.cjs stubbed; live DB never opened)
 * Part B  - auth.cjs user + role-row ids, through the real signup handler
 *           against an in-memory SQLite
 * Part C  - db.cjs generateUserCode, run from a SANDBOX copy of server/ so the
 *           real module executes against a COPY of the database
 * Part D  - static confirmation that no Math.random call remains in code
 */
import fs from 'fs';
import path from 'path';
import Module from 'module';
import { execFileSync } from 'child_process';
import sqlite3 from 'sqlite3';

const PROJECT = __dirname;
const SERVER = path.join(PROJECT, 'backend');
const SCRATCH = process.env.B12_SCRATCH;

// ---- freeze the weak PRNG before anything under test is loaded -----------
const FROZEN = 0.4242424242;
const realRandom = Math.random;
Math.random = () => FROZEN;

function stub(file, exports) {
  const full = path.join(SERVER, file);
  const m = new Module(full);
  m.filename = full;
  m.loaded = true;
  m.exports = exports;
  require.cache[full] = m;
}

const mem = new sqlite3.Database(':memory:');
const q = (sql, p = []) => new Promise((res, rej) => mem.all(sql, p, (e, r) => (e ? rej(e) : res(r))));
const run = (sql, p = []) =>
  new Promise((res, rej) => mem.run(sql, p, function (e) { e ? rej(e) : res({ changes: this.changes }); }));

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

// The exact shape the hand-rolled template used to emit, so compatibility is
// asserted rather than assumed.
const UUID_V4 = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const USER_CODE = /^USR-[A-Z0-9]{8}$/;
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

(async () => {
  check('Math.random is frozen for this run', Math.random() === Math.random() && Math.random() === FROZEN);

  // ================= A. grants.cjs generateId ==========================
  console.log('\n=== B12a. Grant ids (grants.cjs) ===');
  let CODES = {};
  stub('db.cjs', { query: async () => [], run: async () => ({ changes: 1 }) });
  const grants = await import(path.join(SERVER, 'services', 'grants.js'));

  const ids = Array.from({ length: 500 }, () => grants.generateId());
  check('500 grant ids are all distinct despite frozen Math.random',
    new Set(ids).size === 500, 'unique=' + new Set(ids).size);
  check('  ...every one is a valid RFC 4122 v4 UUID', ids.every((i) => UUID_V4.test(i)),
    ids.find((i) => !UUID_V4.test(i)));
  check('  ...format identical to the old template (same length/shape)',
    ids[0].length === 36 && ids[0][14] === '4');

  // ================= B. auth.cjs ids, via the real signup ===============
  console.log('\n=== B12b. Account + role-row ids (auth.cjs signup) ===');
  for (const k of Object.keys(require.cache)) if (k.startsWith(SERVER)) delete require.cache[k];

  await run(`CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL,
    encrypted_password TEXT NOT NULL, user_code TEXT, created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
  await run('CREATE UNIQUE INDEX idx_users_email_nocase ON users(email COLLATE NOCASE)');
  await run(`CREATE TABLE profiles (id TEXT PRIMARY KEY, email TEXT NOT NULL, full_name TEXT NOT NULL,
    avatar_url TEXT, student_uid TEXT)`);
  await run(`CREATE TABLE user_roles (id TEXT PRIMARY KEY, user_id TEXT NOT NULL, role TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);

  process.env.JWT_SECRET = process.env.JWT_SECRET || 'b12-harness-secret';
  let codeSeq = 0;
  stub('db.cjs', {
    query: q, run,
    generateUniqueUserCode: async () => `USR-SEQ${String(++codeSeq).padStart(5, '0')}`,
    generateUniqueQrToken: async () => 'STUB',
  });
  stub('fileAccess.cjs', { resolveSafeFilePath: () => null, computeFileHash: async () => 'x' });
  const { router } = await import(path.join(SERVER, 'routes', 'auth.js'));
  const signupHandler = (() => {
    for (const l of router.stack) {
      if (l.route && l.route.path === '/signup' && l.route.methods.post) {
        return l.route.stack[l.route.stack.length - 1].handle;
      }
    }
    throw new Error('signup route not found');
  })();

  async function signup(email, uid) {
    const req = { body: { email, password: 'password123', data: { full_name: 'T', role: 'student', student_uid: uid } }, headers: {}, ip: '1.2.3.4' };
    const out = { status: 200, body: null };
    await signupHandler(req, { status(c) { out.status = c; return this; }, json(b) { out.body = b; return this; } });
    return out;
  }

  const created = [];
  for (let i = 0; i < 25; i++) {
    const r = await signup(`b12-${i}@example.com`, `UID-${i}`);
    if (r.status === 200) created.push(r.body.user.id);
  }
  check('25 signups all succeeded', created.length === 25, 'created=' + created.length);
  check('every account id is distinct despite frozen Math.random',
    new Set(created).size === 25, 'unique=' + new Set(created).size);
  check('  ...every account id is a valid v4 UUID', created.every((i) => UUID_V4.test(i)),
    created.find((i) => !UUID_V4.test(i)));

  const roleRows = await q('SELECT id FROM user_roles');
  check('role-row ids are distinct too', new Set(roleRows.map((r) => r.id)).size === roleRows.length,
    'rows=' + roleRows.length);
  check('  ...and are valid v4 UUIDs', roleRows.every((r) => UUID_V4.test(r.id)));
  check('account id and role-row id never collide',
    !created.some((id) => roleRows.some((r) => r.id === id)));

  const stored = await q('SELECT id FROM users');
  check('ids stored in the database match what was returned',
    stored.every((r) => UUID_V4.test(r.id)) && stored.length === 25);
  await new Promise((r) => mem.close(r));

  // ================= C. db.cjs user codes, real module, DB copy =========
  console.log('\n=== B12c. User IDs (db.cjs generateUserCode) ===');
  const SANDBOX = path.join(SCRATCH, 'b12_sandbox');
  fs.rmSync(SANDBOX, { recursive: true, force: true });
  fs.mkdirSync(path.join(SANDBOX, 'server'), { recursive: true });
  for (const f of fs.readdirSync(SERVER)) {
    if (f.endsWith('.cjs')) fs.copyFileSync(path.join(SERVER, f), path.join(SANDBOX, 'server', f));
  }
  fs.writeFileSync(path.join(SANDBOX, '.env'), 'JWT_SECRET=b12-sandbox-secret\n');
  const LIVE_DB = path.join(PROJECT, 'database.sqlite');
  const liveBefore = fs.readFileSync(LIVE_DB);
  fs.copyFileSync(LIVE_DB, path.join(SANDBOX, 'database.sqlite'));

  // Freeze Math.random inside the child too, then draw many codes.
  fs.writeFileSync(path.join(SANDBOX, 'probe.cjs'), [
    'Math.random = () => 0.4242424242;',
    "const db = require('./server/db.cjs');",
    'db.ready.then(async () => {',
    '  const codes = [];',
    '  for (let i = 0; i < 400; i++) codes.push(await db.generateUniqueUserCode());',
    '  console.log(JSON.stringify(codes));',
    '  process.exit(0);',
    "}).catch((e) => { console.error('ERR', e && e.message); process.exit(1); });",
  ].join('\n'));

  const raw = execFileSync(process.execPath, ['probe.cjs'], {
    cwd: SANDBOX,
    env: { ...process.env, NODE_PATH: path.join(PROJECT, 'node_modules') },
    encoding: 'utf-8',
  });
  const codes = JSON.parse(raw.trim().split('\n').pop());

  check('400 user codes drawn from the real generator', codes.length === 400);
  check('all 400 are distinct despite frozen Math.random',
    new Set(codes).size === 400, 'unique=' + new Set(codes).size);
  check('  ...every one matches USER_CODE_PATTERN (format unchanged)',
    codes.every((c) => USER_CODE.test(c)), codes.find((c) => !USER_CODE.test(c)));
  check('  ...every character comes from the approved alphabet',
    codes.every((c) => c.slice(4).split('').every((ch) => ALPHABET.includes(ch))),
    codes.find((c) => !c.slice(4).split('').every((ch) => ALPHABET.includes(ch))));
  // The alphabet excludes 0, O, 1 and I. It does NOT exclude L, despite the
  // comment above USER_CODE_ALPHABET in db.cjs claiming it does - the string
  // is 'ABCDEFGHJKLMNPQRSTUVWXYZ...' and L is present. Asserted against the
  // actual alphabet, which is what existing stored codes were drawn from.
  check('  ...excluded characters (0 O 1 I) still never appear',
    !codes.some((c) => /[0O1I]/.test(c.slice(4))), codes.find((c) => /[0O1I]/.test(c.slice(4))));
  check('  ...exclusion set is unchanged from before the fix',
    ALPHABET.length === 32 && !/[0O1I]/.test(ALPHABET) && ALPHABET.includes('L'));

  // Distribution sanity: with 3200 characters drawn, every one of the 32
  // alphabet symbols should appear. A constant-seeded generator would emit one.
  const seenChars = new Set(codes.flatMap((c) => c.slice(4).split('')));
  check('  ...draws span the whole alphabet (32/32 symbols seen)',
    seenChars.size === 32, 'seen=' + seenChars.size);

  check('LIVE database untouched by the sandbox run',
    fs.readFileSync(LIVE_DB).equals(liveBefore));
  fs.rmSync(SANDBOX, { recursive: true, force: true });

  // ================= D. static confirmation =============================
  console.log('\n=== B12d. No Math.random remains in identifier code ===');
  let codeHits = [];
  for (const f of fs.readdirSync(SERVER)) {
    if (!f.endsWith('.cjs')) continue;
    const src = fs.readFileSync(path.join(SERVER, f), 'utf-8');
    src.split(/\r?\n/).forEach((line, i) => {
      const stripped = line.trim();
      if (stripped.startsWith('//') || stripped.startsWith('*')) return; // comments
      if (/Math\.random/.test(line)) codeHits.push(`${f}:${i + 1}`);
    });
  }
  check('zero Math.random calls in executable server code', codeHits.length === 0,
    codeHits.join(', '));
  for (const [f, fn] of [['auth.cjs', 'crypto.randomUUID()'], ['grants.cjs', 'crypto.randomUUID()'], ['db.cjs', 'crypto.randomInt(']]) {
    const src = fs.readFileSync(path.join(SERVER, f), 'utf-8');
    check(`${f} uses ${fn}`, src.includes(fn));
    check(`  ...and requires crypto`, /require\('crypto'\)/.test(src));
  }

  Math.random = realRandom;
  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { Math.random = realRandom; console.error('HARNESS ERROR', e); process.exit(1); });
