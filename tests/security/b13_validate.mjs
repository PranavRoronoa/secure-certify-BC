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
 * B13 validation harness.
 *
 * The two properties B13 is about cannot both be tested in one process:
 * "survives a restart" needs a second process. So Part B runs the real
 * tokenBlacklist.cjs inside a SANDBOX copy of server/, in separate child
 * processes, with its store file inside the sandbox. The live database and the
 * project's own store file are never touched.
 *
 * Part A tests pruning/bounding in-process against a sandbox store.
 * Part C drives the real /logout and /session handlers.
 */
import fs from 'fs';
import path from 'path';
import Module from 'module';
import { execFileSync } from 'child_process';
import jwt from 'jsonwebtoken';
import sqlite3 from 'sqlite3';

const PROJECT = __dirname;
const SERVER = path.join(PROJECT, 'backend');
const SCRATCH = process.env.B13_SCRATCH;
const SANDBOX = path.join(SCRATCH, 'b13_sandbox');
const SECRET = 'b13-harness-secret';

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

function buildSandbox() {
  fs.rmSync(SANDBOX, { recursive: true, force: true });
  fs.mkdirSync(path.join(SANDBOX, 'server'), { recursive: true });
  for (const f of fs.readdirSync(SERVER)) {
    if (f.endsWith('.cjs')) fs.copyFileSync(path.join(SERVER, f), path.join(SANDBOX, 'server', f));
  }
  fs.writeFileSync(path.join(SANDBOX, '.env'), `JWT_SECRET=${SECRET}\n`);
}

// Runs a snippet against the sandbox copy of tokenBlacklist.cjs, in its own
// process, and returns whatever it prints as JSON.
function inChild(body) {
  const file = path.join(SANDBOX, `probe_${Math.random().toString(36).slice(2)}.cjs`);
  fs.writeFileSync(file, [
    "const bl = require('./server/tokenBlacklist.cjs');",
    "const jwt = require('jsonwebtoken');",
    `const SECRET = ${JSON.stringify(SECRET)};`,
    body,
  ].join('\n'));
  const out = execFileSync(process.execPath, [path.basename(file)], {
    cwd: SANDBOX,
    env: { ...process.env, NODE_PATH: path.join(PROJECT, 'node_modules') },
    encoding: 'utf-8',
  });
  fs.unlinkSync(file);
  return JSON.parse(out.trim().split('\n').pop());
}

const STORE = path.join(SANDBOX, 'revoked-tokens.json');
const token = (sub, ttl) => jwt.sign({ id: sub }, SECRET, { expiresIn: ttl });

(async () => {
  buildSandbox();
  check('sandbox built from the real server modules',
    fs.readFileSync(path.join(SANDBOX, 'server', 'tokenBlacklist.cjs'))
      .equals(fs.readFileSync(path.join(SERVER, 'utils', 'tokenBlacklist.js'))));

  // ============ A. the store persists across processes ==================
  console.log('\n=== B13a. A logout now SURVIVES a server restart ===');
  const t1 = token('u1', '7d');

  let r = inChild(`
    bl.add(${JSON.stringify(t1)});
    console.log(JSON.stringify({ has: bl.has(${JSON.stringify(t1)}), size: bl.size() }));
  `);
  check('process 1: token is revoked', r.has === true && r.size === 1, JSON.stringify(r));
  check('  ...and a store file was written', fs.existsSync(STORE));

  r = inChild(`console.log(JSON.stringify({ has: bl.has(${JSON.stringify(t1)}), size: bl.size() }));`);
  check('process 2 (a "restart") STILL rejects the token', r.has === true, JSON.stringify(r));
  check('  ...loaded from the store, not memory', r.size === 1, JSON.stringify(r));

  const other = token('u2', '7d');
  r = inChild(`console.log(JSON.stringify({ has: bl.has(${JSON.stringify(other)}) }));`);
  check('a token that was never revoked is still accepted', r.has === false, JSON.stringify(r));

  // ============ B. the store is bounded =================================
  console.log('\n=== B13b. The store is BOUNDED (expired entries dropped) ===');
  fs.rmSync(STORE, { force: true });

  r = inChild(`
    const live = jwt.sign({ id: 'live' }, SECRET, { expiresIn: '7d' });
    const dead = jwt.sign({ id: 'dead' }, SECRET, { expiresIn: -60 });
    bl.add(live); bl.add(dead);
    console.log(JSON.stringify({ size: bl.size(), liveHas: bl.has(live), deadHas: bl.has(dead) }));
  `);
  check('an already-expired token is not retained', r.size === 1, 'size=' + r.size);
  check('  ...has() reports false for it (verify would reject it anyway)', r.deadHas === false);
  check('  ...while the live token is still revoked', r.liveHas === true);

  fs.rmSync(STORE, { force: true }); // persistence is real now: start clean
  r = inChild(`
    for (let i = 0; i < 200; i++) bl.add(jwt.sign({ i }, SECRET, { expiresIn: -60 }));
    console.log(JSON.stringify({ size: bl.size() }));
  `);
  check('200 expired logouts leave the store empty (no unbounded growth)',
    r.size === 0, 'size=' + r.size);

  fs.rmSync(STORE, { force: true });
  r = inChild(`
    for (let i = 0; i < 50; i++) bl.add(jwt.sign({ i }, SECRET, { expiresIn: '7d' }));
    console.log(JSON.stringify({ size: bl.size() }));
  `);
  check('50 live logouts are all retained', r.size === 50, 'size=' + r.size);
  const onDisk = JSON.parse(fs.readFileSync(STORE, 'utf-8'));
  check('  ...and all 50 persisted', Object.keys(onDisk).length === 50,
    'keys=' + Object.keys(onDisk).length);

  console.log('\n--- the file never contains a usable token ---');
  check('every stored key is a SHA-256 fingerprint, not a JWT',
    Object.keys(onDisk).every((k) => /^[0-9a-f]{64}$/.test(k)),
    Object.keys(onDisk).find((k) => !/^[0-9a-f]{64}$/.test(k)));
  const rawFile = fs.readFileSync(STORE, 'utf-8');
  check('  ...no JWT appears anywhere in the file', !/eyJ[A-Za-z0-9_-]{10,}/.test(rawFile));
  check('every stored value is a numeric expiry',
    Object.values(onDisk).every((v) => typeof v === 'number' && v > Date.now()));

  console.log('\n--- expired entries are dropped on load, not just on write ---');
  const past = Date.now() - 1000;
  fs.writeFileSync(STORE, JSON.stringify({ ['a'.repeat(64)]: past, ['b'.repeat(64)]: Date.now() + 3600000 }));
  r = inChild(`console.log(JSON.stringify({ size: bl.size() }));`);
  check('a stale entry in the file is discarded at startup', r.size === 1, 'size=' + r.size);

  // ============ C. robustness ===========================================
  console.log('\n=== B13c. Robustness ===');
  fs.writeFileSync(STORE, 'this is not json{{{');
  r = inChild(`
    const t = jwt.sign({ id: 'x' }, SECRET, { expiresIn: '7d' });
    bl.add(t);
    console.log(JSON.stringify({ has: bl.has(t), size: bl.size() }));
  `);
  check('a corrupt store file does not crash startup', r.has === true, JSON.stringify(r));
  check('  ...and the store recovers to a usable state', r.size === 1);

  fs.rmSync(STORE, { force: true });
  r = inChild(`console.log(JSON.stringify({ size: bl.size(), has: bl.has('anything') }));`);
  check('a missing store file is fine (empty, no throw)', r.size === 0 && r.has === false);

  r = inChild(`
    bl.add(null); bl.add(undefined); bl.add('');
    console.log(JSON.stringify({ size: bl.size(), hasEmpty: bl.has('') }));
  `);
  check('empty/absent tokens are ignored', r.size === 0 && r.hasEmpty === false, JSON.stringify(r));

  r = inChild(`
    bl.add('not-a-jwt-at-all');
    console.log(JSON.stringify({ has: bl.has('not-a-jwt-at-all'), size: bl.size() }));
  `);
  check('a malformed token is still revoked (bounded by the fallback TTL)',
    r.has === true && r.size === 1, JSON.stringify(r));

  check('no .tmp file is left behind', !fs.existsSync(`${STORE}.tmp`));

  // ============ D. the real logout/session handlers ======================
  console.log('\n=== B13d. The real /logout and /session handlers ===');
  for (const k of Object.keys(require.cache)) if (k.startsWith(SERVER)) delete require.cache[k];
  process.env.JWT_SECRET = SECRET;

  const mem = new sqlite3.Database(':memory:');
  const q = (sql, p = []) => new Promise((res, rej) => mem.all(sql, p, (e, r) => (e ? rej(e) : res(r))));
  const run = (sql, p = []) => new Promise((res, rej) => mem.run(sql, p, function (e) { e ? rej(e) : res(this); }));
  await run('CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT, user_code TEXT)');
  await run("INSERT INTO users VALUES ('u1','u1@e.com','USR-AAAA2345')");
  await run('CREATE TABLE user_roles (id TEXT PRIMARY KEY, user_id TEXT, role TEXT)');
  await run("INSERT INTO user_roles VALUES ('r1','u1','student')");

  function stub(file, exports) {
    const full = path.join(SERVER, file);
    const m = new Module(full);
    m.filename = full; m.loaded = true; m.exports = exports;
    require.cache[full] = m;
  }
  stub('db.cjs', { query: q, run, generateUniqueUserCode: async () => 'USR-X', generateUniqueQrToken: async () => 'S' });
  stub('fileAccess.cjs', { resolveSafeFilePath: () => null, computeFileHash: async () => 'x' });
  // Keep the project's real store file out of the way: point the module under
  // test at an isolated in-memory double with the same contract.
  const isolated = new Map();
  stub('tokenBlacklist.cjs', {
    add: (t) => { if (t) isolated.set(t, 1); },
    has: (t) => !!t && isolated.has(t),
    size: () => isolated.size,
  });

  const { router } = await import(path.join(SERVER, 'routes', 'auth.js'));
  const { requireAuth } = await import(path.join(SERVER, 'middleware', 'authorize.js'));
  const handler = (m, p) => {
    for (const l of router.stack) {
      if (l.route && l.route.path === p && l.route.methods[m]) return l.route.stack[l.route.stack.length - 1].handle;
    }
    throw new Error('route not found ' + p);
  };
  const logout = handler('post', '/logout');
  const session = handler('get', '/session');

  async function call(h, headers) {
    const out = { status: 200, body: null };
    await h({ headers, body: {}, ip: '1.1.1.1', params: {}, query: {} },
      { status(c) { out.status = c; return this; }, json(b) { out.body = b; return this; } });
    return out;
  }

  const live = jwt.sign({ id: 'u1', email: 'u1@e.com' }, SECRET, { expiresIn: '7d' });
  const auth = { authorization: 'Bearer ' + live };

  let s = await call(session, auth);
  check('session valid before logout', !!(s.body && s.body.session), JSON.stringify(s.body));
  await call(logout, auth);
  s = await call(session, auth);
  check('session is null after logout', s.body.session === null, JSON.stringify(s.body));

  let denied = null, allowed = false;
  await requireAuth({ headers: auth },
    { status(c) { denied = c; return this; }, json() { return this; } },
    () => { allowed = true; });
  check('requireAuth rejects the revoked token', !allowed && denied === 401,
    'allowed=' + allowed + ' status=' + denied);

  // Signing in again issues a token with a fresh jti, so it is a different
  // string even within the same second and is unaffected by the revocation.
  const crypto = await import('crypto');
  const fresh = jwt.sign({ id: 'u1', email: 'u1@e.com', jti: crypto.randomUUID() }, SECRET, { expiresIn: '7d' });
  check('a re-issued token is a DIFFERENT string from the revoked one', fresh !== live);
  allowed = false;
  await requireAuth({ headers: { authorization: 'Bearer ' + fresh } },
    { status(c) { denied = c; return this; }, json() { return this; } },
    () => { allowed = true; });
  check('a new token for the same user still works (only that session ended)', allowed);

  // Without a jti these two would be byte-identical, and revoking one would
  // silently revoke the other - which is what the jti in auth.cjs prevents.
  const authSrc = fs.readFileSync(path.join(SERVER, 'routes', 'auth.js'), 'utf-8');
  // Counted over executable lines only: a comment mentioning jwt.sign() is not
  // a call site, and randomUUID()'s own parenthesis defeats a naive [^)]* match.
  const codeLines = authSrc.split(String.fromCharCode(10)).filter((l) => !l.trim().startsWith('//'));
  const signLines = codeLines.filter((l) => l.includes("jwt.sign("));
  check('every jwt.sign call site in auth.cjs stamps a unique jti',
    signLines.length === 2 && signLines.every((l) => l.includes("jti: crypto.randomUUID()")),
    JSON.stringify(signLines.map((l) => l.trim())));
  const a1 = jwt.sign({ id: 'x', email: 'y', jti: crypto.randomUUID() }, SECRET, { expiresIn: '7d' });
  const a2 = jwt.sign({ id: 'x', email: 'y', jti: crypto.randomUUID() }, SECRET, { expiresIn: '7d' });
  check('  ...so same-user tokens issued in the same second are distinct', a1 !== a2);
  await new Promise((r) => mem.close(r));

  // ============ E. nothing in the project was disturbed ==================
  console.log('\n=== Project state ===');
  check('no revoked-tokens.json was created in the project',
    !fs.existsSync(path.join(PROJECT, 'revoked-tokens.json')));
  const gi = fs.readFileSync(path.join(PROJECT, '.gitignore'), 'utf-8');
  check('.gitignore excludes the store', /^revoked-tokens\.json$/m.test(gi));
  check('  ...and its temp file', /^revoked-tokens\.json\.tmp$/m.test(gi));

  fs.rmSync(SANDBOX, { recursive: true, force: true });
  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
