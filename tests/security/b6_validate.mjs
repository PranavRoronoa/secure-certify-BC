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
 * B6 validation harness.
 *
 * Runs the REAL server/db.cjs migration chain, unmodified, inside a sandbox
 * directory: server/*.cjs is copied to <sandbox>/server/ so db.cjs's hardcoded
 * path.resolve(__dirname, '..', 'database.sqlite') resolves to a COPY of the
 * database inside the sandbox. The live database.sqlite is never opened.
 *
 * <sandbox>/boot.cjs mirrors server/index.cjs's startup gate exactly:
 *     dbReady.then(listen).catch(() => process.exit(1))
 * so the exit code tells us whether the real server would have started.
 */
import fs from 'fs';
import path from 'path';
import os from 'os';
import { execFileSync } from 'child_process';
import sqlite3 from 'sqlite3';

const PROJECT = __dirname;                       // secure-certify-main (copied in at run time)
const SCRATCH = process.env.B6_SCRATCH;
const SANDBOX = path.join(SCRATCH, 'b6_sandbox');
const SANDBOX_DB = path.join(SANDBOX, 'database.sqlite');
const LIVE_DB = path.join(PROJECT, 'database.sqlite');

const q = (db, sql, p = []) => new Promise((res, rej) => db.all(sql, p, (e, r) => (e ? rej(e) : res(r))));
const run = (db, sql, p = []) => new Promise((res, rej) => db.run(sql, p, function (e) { e ? rej(e) : res(this); }));
const close = (db) => new Promise((res) => db.close(res));

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

// --- sandbox construction -------------------------------------------------
function buildSandbox() {
  fs.rmSync(SANDBOX, { recursive: true, force: true });
  fs.mkdirSync(path.join(SANDBOX, 'server'), { recursive: true });
  for (const f of fs.readdirSync(path.join(PROJECT, 'backend'))) {
    if (f.endsWith('.cjs')) {
      fs.copyFileSync(path.join(PROJECT, 'backend', f), path.join(SANDBOX, 'server', f));
    }
  }
  fs.writeFileSync(path.join(SANDBOX, '.env'), 'JWT_SECRET=sandbox-secret-for-tests-only\n');
  // Mirrors server/index.cjs's gate, minus binding a port.
  fs.writeFileSync(path.join(SANDBOX, 'boot.cjs'), [
    "const { ready } = require('./server/db.cjs');",
    'ready',
    "  .then(() => { console.log('WOULD_LISTEN'); process.exit(0); })",
    "  .catch((err) => { console.error('FATAL: database initialization failed:', err && err.message); process.exit(1); });",
  ].join('\n'));
}

// Runs the sandbox boot; returns { code, stdout, stderr }.
function boot() {
  try {
    const stdout = execFileSync(process.execPath, ['boot.cjs'], {
      cwd: SANDBOX,
      env: { ...process.env, NODE_PATH: path.join(PROJECT, 'node_modules') },
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { code: 0, stdout, stderr: '' };
  } catch (e) {
    return { code: e.status === undefined ? -1 : e.status, stdout: e.stdout || '', stderr: e.stderr || '' };
  }
}

async function snapshot(file) {
  const db = new sqlite3.Database(file);
  const profiles = await q(db, 'SELECT id, email, student_uid FROM profiles ORDER BY id');
  const users = await q(db, 'SELECT id, email FROM users ORDER BY id');
  const idx = await q(db, 'PRAGMA index_list(profiles)');
  await close(db);
  return { profiles, users, uidIndex: idx.find((i) => i.name === 'idx_profiles_student_uid') || null };
}

(async () => {
  buildSandbox();
  check('sandbox built from the real server modules',
    fs.existsSync(path.join(SANDBOX, 'server', 'db.cjs')));
  check('sandbox db.cjs is byte-identical to the real one',
    fs.readFileSync(path.join(SANDBOX, 'server', 'db.cjs')).equals(fs.readFileSync(path.join(PROJECT, 'backend', 'db.cjs'))));

  const liveHashBefore = fs.readFileSync(LIVE_DB);

  // ================= 1. clean database -> index created =================
  console.log('\n=== 1. Clean database -> unique index created, server would start ===');
  fs.copyFileSync(LIVE_DB, SANDBOX_DB);
  let db = new sqlite3.Database(SANDBOX_DB);
  await run(db, 'DROP INDEX IF EXISTS idx_profiles_student_uid');
  await close(db);
  check('  (precondition) index removed', (await snapshot(SANDBOX_DB)).uidIndex === null);

  let r = boot();
  check('startup succeeds (exit 0)', r.code === 0, 'code=' + r.code + ' stderr=' + r.stderr);
  check('reached the listen gate', /WOULD_LISTEN/.test(r.stdout), r.stdout);
  let snap = await snapshot(SANDBOX_DB);
  check('index created', !!snap.uidIndex);
  check('index is UNIQUE', snap.uidIndex && Number(snap.uidIndex.unique) === 1, JSON.stringify(snap.uidIndex));

  // ================= 2. duplicates -> fails closed ======================
  console.log('\n=== 2. Existing duplicate student_uid -> FAILS CLOSED ===');
  fs.copyFileSync(LIVE_DB, SANDBOX_DB);
  db = new sqlite3.Database(SANDBOX_DB);
  await run(db, 'DROP INDEX IF EXISTS idx_profiles_student_uid');
  const victim = (await q(db, "SELECT id, student_uid FROM profiles WHERE student_uid IS NOT NULL LIMIT 1"))[0];
  await run(db, 'INSERT INTO users (id, email, encrypted_password) VALUES (?,?,?)',
    ['dupe-user', 'dupe@example.com', 'h']);
  await run(db, 'INSERT INTO profiles (id, email, full_name, student_uid) VALUES (?,?,?,?)',
    ['dupe-user', 'dupe@example.com', 'Duplicate Person', victim.student_uid]);
  await close(db);
  const beforeDup = await snapshot(SANDBOX_DB);
  check('  (precondition) a duplicate student_uid now exists', beforeDup.profiles.filter((p) => p.student_uid === victim.student_uid).length === 2);

  r = boot();
  check('startup REFUSED (exit 1)', r.code === 1, 'code=' + r.code);
  check('did NOT reach the listen gate', !/WOULD_LISTEN/.test(r.stdout), r.stdout);
  check('error is the fatal startup message', /FATAL: database initialization failed/.test(r.stderr), r.stderr.slice(0, 300));
  check('error names the duplicate condition', /duplicate student_uid/i.test(r.stderr), r.stderr.slice(0, 300));
  check('error names the offending UID', r.stderr.includes(victim.student_uid), r.stderr.slice(0, 300));
  check('error states no data was changed', /No user data has been changed/i.test(r.stderr));

  const afterDup = await snapshot(SANDBOX_DB);
  check('NO profile row was modified or deleted',
    JSON.stringify(beforeDup.profiles) === JSON.stringify(afterDup.profiles));
  check('NO user row was modified or deleted',
    JSON.stringify(beforeDup.users) === JSON.stringify(afterDup.users));
  check('index still absent (never forced through)', afterDup.uidIndex === null);

  console.log('\n--- and it stays refused until the duplicate is resolved ---');
  r = boot();
  check('a second start also refuses (not a one-off)', r.code === 1, 'code=' + r.code);
  db = new sqlite3.Database(SANDBOX_DB);
  await run(db, "DELETE FROM profiles WHERE id='dupe-user'");
  await run(db, "DELETE FROM users WHERE id='dupe-user'");
  await close(db);
  r = boot();
  check('once resolved, startup succeeds again', r.code === 0, 'code=' + r.code + ' ' + r.stderr);
  check('  ...and the index is now created and UNIQUE',
    Number(((await snapshot(SANDBOX_DB)).uidIndex || {}).unique) === 1);

  // ============ new: a same-named NON-unique index is caught ============
  console.log('\n=== 2b. A same-named NON-UNIQUE index no longer passes silently ===');
  fs.copyFileSync(LIVE_DB, SANDBOX_DB);
  db = new sqlite3.Database(SANDBOX_DB);
  await run(db, 'DROP INDEX IF EXISTS idx_profiles_student_uid');
  await run(db, 'CREATE INDEX idx_profiles_student_uid ON profiles(student_uid)'); // NOT unique
  await close(db);
  check('  (precondition) a non-unique index of that name exists',
    Number(((await snapshot(SANDBOX_DB)).uidIndex || {}).unique) === 0);
  r = boot();
  check('startup REFUSED (exit 1)', r.code === 1, 'code=' + r.code);
  check('error says the index is not UNIQUE', /not UNIQUE/i.test(r.stderr), r.stderr.slice(0, 300));

  // ================= 3. existing valid database unchanged ===============
  console.log('\n=== 3. Existing valid database -> UNCHANGED ===');
  fs.copyFileSync(LIVE_DB, SANDBOX_DB);
  const before3 = await snapshot(SANDBOX_DB);
  check('  (precondition) index already present and unique', Number((before3.uidIndex || {}).unique) === 1);
  r = boot();
  check('startup succeeds (exit 0)', r.code === 0, 'code=' + r.code + ' ' + r.stderr);
  const after3 = await snapshot(SANDBOX_DB);
  check('profiles unchanged', JSON.stringify(before3.profiles) === JSON.stringify(after3.profiles));
  check('users unchanged', JSON.stringify(before3.users) === JSON.stringify(after3.users));
  check('index unchanged', JSON.stringify(before3.uidIndex) === JSON.stringify(after3.uidIndex));
  r = boot();
  check('migration is idempotent across restarts', r.code === 0, 'code=' + r.code);

  // ================= 4. duplicate insert rejected by the DB =============
  console.log('\n=== 4. Duplicate student_uid INSERT rejected by the DB constraint ===');
  db = new sqlite3.Database(SANDBOX_DB);
  const existing = (await q(db, 'SELECT student_uid FROM profiles WHERE student_uid IS NOT NULL LIMIT 1'))[0];
  let insErr = null;
  try {
    await run(db, 'INSERT INTO users (id,email,encrypted_password) VALUES (?,?,?)', ['x1', 'x1@e.com', 'h']);
    await run(db, 'INSERT INTO profiles (id,email,full_name,student_uid) VALUES (?,?,?,?)',
      ['x1', 'x1@e.com', 'X', existing.student_uid]);
  } catch (e) { insErr = e; }
  check('direct duplicate INSERT rejected', insErr !== null && /UNIQUE constraint/i.test(insErr.message),
    insErr && insErr.message);

  // 5. normalization behaviour preserved
  console.log('\n=== 5. Existing student_uid behaviour preserved ===');
  let nullErr = null;
  try {
    await run(db, 'INSERT INTO users (id,email,encrypted_password) VALUES (?,?,?)', ['n1', 'n1@e.com', 'h']);
    await run(db, 'INSERT INTO profiles (id,email,full_name,student_uid) VALUES (?,?,?,?)', ['n1', 'n1@e.com', 'N1', null]);
    await run(db, 'INSERT INTO users (id,email,encrypted_password) VALUES (?,?,?)', ['n2', 'n2@e.com', 'h']);
    await run(db, 'INSERT INTO profiles (id,email,full_name,student_uid) VALUES (?,?,?,?)', ['n2', 'n2@e.com', 'N2', null]);
  } catch (e) { nullErr = e; }
  check('multiple NULL student_uid values still allowed (SQLite UNIQUE semantics)', nullErr === null,
    nullErr && nullErr.message);
  await run(db, "UPDATE profiles SET student_uid = '   ' WHERE id='n1'");
  await close(db);
  r = boot();
  check('blank-to-NULL normalization still runs on startup', r.code === 0, 'code=' + r.code + ' ' + r.stderr);
  db = new sqlite3.Database(SANDBOX_DB);
  const normalized = (await q(db, "SELECT student_uid FROM profiles WHERE id='n1'"))[0];
  check('  ...blank value normalized to NULL', normalized.student_uid === null, JSON.stringify(normalized));
  await close(db);

  // --- the live database must be untouched throughout -------------------
  console.log('\n=== Live database integrity ===');
  check('LIVE database.sqlite byte-identical after all tests',
    fs.readFileSync(LIVE_DB).equals(liveHashBefore));

  fs.rmSync(SANDBOX, { recursive: true, force: true });

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
