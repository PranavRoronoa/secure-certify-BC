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
 * B5 unique-index validation.
 *
 * Part A rehearses the migration against a COPY of the real database.sqlite,
 * so the pre-check and the CREATE are exercised on production data without the
 * original ever being opened.
 *
 * Part B tests the semantics in a fresh in-memory database: the race the index
 * closes, the legacy mixed-case account, idempotency, and the fail-closed
 * behaviour when duplicates already exist.
 *
 * The SQL under test is read out of server/db.cjs at runtime rather than
 * retyped here, so the tests cannot drift from the migration.
 */
import fs from 'fs';
import path from 'path';
import sqlite3 from 'sqlite3';

const SERVER = path.resolve(__dirname, 'backend');
const SCRATCH = process.env.B5_SCRATCH;
const COPY = path.join(SCRATCH, 'b5_migration_rehearsal.sqlite');

// --- extract the real SQL from the migration so tests track the source -----
const dbSource = fs.readFileSync(path.join(SERVER, 'db.js'), 'utf-8');
const INDEX_SQL = (dbSource.match(/'(CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_nocase[^']*)'/) || [])[1];
const PRECHECK_SQL = (dbSource.match(/(SELECT email, COUNT\(\*\) AS c[\s\S]*?HAVING c > 1)/) || [])[1];

const open = (file) => new sqlite3.Database(file);
const q = (db, sql, p = []) => new Promise((res, rej) => db.all(sql, p, (e, r) => (e ? rej(e) : res(r))));
const run = (db, sql, p = []) => new Promise((res, rej) => db.run(sql, p, function (e) { e ? rej(e) : res(this); }));
const close = (db) => new Promise((res) => db.close(res));

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}
async function expectFail(fn) {
  try { await fn(); return null; } catch (e) { return e; }
}

(async () => {
  check('index SQL extracted from db.cjs', !!INDEX_SQL, String(INDEX_SQL));
  check('pre-check SQL extracted from db.cjs', !!PRECHECK_SQL);
  check('index uses COLLATE NOCASE on users(email)',
    /users\(email COLLATE NOCASE\)/.test(INDEX_SQL || ''), INDEX_SQL);
  check('index is created IF NOT EXISTS (idempotent)',
    /IF NOT EXISTS/.test(INDEX_SQL || ''));

  // ================= PART A: rehearsal on real data =====================
  console.log('\n=== A. Migration rehearsal against a COPY of the real database ===');
  fs.copyFileSync(path.join(__dirname, 'database.sqlite'), COPY);
  const real = open(COPY);

  const before = await q(real, 'SELECT id, email FROM users ORDER BY id');
  const beforeProfiles = await q(real, 'SELECT id, email FROM profiles ORDER BY id');
  check('copy opened with the real user rows', before.length > 0, 'users=' + before.length);

  const dupes = await q(real, PRECHECK_SQL);
  check('pre-check finds NO case-duplicates in real data', dupes.length === 0, JSON.stringify(dupes));

  const err = await expectFail(() => run(real, INDEX_SQL));
  check('CREATE UNIQUE INDEX succeeds on real data', err === null, err && err.message);

  const idx = await q(real, "SELECT name FROM sqlite_master WHERE type='index' AND name='idx_users_email_nocase'");
  check('index now present', idx.length === 1);

  const after = await q(real, 'SELECT id, email FROM users ORDER BY id');
  const afterProfiles = await q(real, 'SELECT id, email FROM profiles ORDER BY id');
  check('NO user row was modified by the migration',
    JSON.stringify(before) === JSON.stringify(after), JSON.stringify(after));
  check('NO profile row was modified by the migration',
    JSON.stringify(beforeProfiles) === JSON.stringify(afterProfiles));

  const legacy = before.find((u) => u.email !== u.email.toLowerCase());
  check('the real mixed-case account survived the migration untouched',
    !!legacy && after.some((u) => u.id === legacy.id && u.email === legacy.email),
    JSON.stringify(legacy));
  if (legacy) {
    const found = await q(real, 'SELECT id FROM users WHERE email = ? COLLATE NOCASE', [legacy.email.toLowerCase()]);
    check('  ...and is still resolvable by its normalized form', found.length === 1);
    const dup = await expectFail(() =>
      run(real, 'INSERT INTO users (id, email, encrypted_password) VALUES (?,?,?)',
        ['race-1', legacy.email.toUpperCase(), 'x'])
    );
    check('  ...and a case-variant INSERT is now REJECTED by the database',
      dup !== null && /UNIQUE constraint/i.test(dup.message), dup && dup.message);
  }

  // Idempotency on real data.
  const again = await expectFail(() => run(real, INDEX_SQL));
  check('re-running the migration is a no-op (idempotent)', again === null, again && again.message);
  await close(real);

  // ================= PART B: semantics in a fresh database ===============
  console.log('\n=== B. Index semantics (fresh in-memory database) ===');
  const mem = open(':memory:');
  await run(mem, `CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT UNIQUE NOT NULL,
    encrypted_password TEXT NOT NULL, user_code TEXT)`);
  await run(mem, INDEX_SQL);

  // 1. normal registration works
  await run(mem, 'INSERT INTO users (id,email,encrypted_password) VALUES (?,?,?)', ['u1', 'alice@example.com', 'h']);
  await run(mem, 'INSERT INTO users (id,email,encrypted_password) VALUES (?,?,?)', ['u2', 'bob@example.com', 'h']);
  check('1. distinct emails register normally', (await q(mem, 'SELECT * FROM users')).length === 2);

  // 2. case-variant rejected AT THE DATABASE, even bypassing the app check
  console.log('\n--- 2. the concurrent-signup race is closed at the DB layer ---');
  for (const variant of ['ALICE@example.com', 'Alice@Example.com', 'alice@EXAMPLE.COM']) {
    const e = await expectFail(() =>
      run(mem, 'INSERT INTO users (id,email,encrypted_password) VALUES (?,?,?)', ['x' + variant, variant, 'h'])
    );
    check(`direct INSERT of "${variant}" rejected by UNIQUE index`,
      e !== null && /UNIQUE constraint/i.test(e.message), e && e.message);
  }
  check('  ...still exactly 2 accounts', (await q(mem, 'SELECT * FROM users')).length === 2);

  // 3. legacy mixed-case row: insertable, findable, and protected
  console.log('\n--- 3. legacy mixed-case account behaviour ---');
  await run(mem, 'INSERT INTO users (id,email,encrypted_password) VALUES (?,?,?)',
    ['legacy', 'Pranavss@gmail.com', 'h']);
  check('a mixed-case row can exist (legacy data preserved)',
    (await q(mem, "SELECT * FROM users WHERE id='legacy'"))[0].email === 'Pranavss@gmail.com');
  check('login lookup finds it via the normalized form',
    (await q(mem, 'SELECT id FROM users WHERE email = ? COLLATE NOCASE', ['pranavss@gmail.com'])).length === 1);
  const legacyDup = await expectFail(() =>
    run(mem, 'INSERT INTO users (id,email,encrypted_password) VALUES (?,?,?)', ['l2', 'pranavss@gmail.com', 'h'])
  );
  check('a case-variant of the legacy row is rejected',
    legacyDup !== null && /UNIQUE constraint/i.test(legacyDup.message));

  // whitespace is explicitly NOT covered by the index (documented in db.cjs)
  const ws = await expectFail(() =>
    run(mem, 'INSERT INTO users (id,email,encrypted_password) VALUES (?,?,?)', ['ws', ' alice@example.com', 'h'])
  );
  check('index covers case, not whitespace (as documented)', ws === null,
    'whitespace variant unexpectedly rejected');
  await run(mem, "DELETE FROM users WHERE id='ws'");

  await close(mem);

  // 4. fail-closed when duplicates already exist, without touching data
  console.log('\n--- 4. pre-existing duplicates: fail closed, change nothing ---');
  const dirty = open(':memory:');
  await run(dirty, `CREATE TABLE users (id TEXT PRIMARY KEY, email TEXT NOT NULL, encrypted_password TEXT)`);
  await run(dirty, "INSERT INTO users VALUES ('a','dup@x.com','h')");
  await run(dirty, "INSERT INTO users VALUES ('b','DUP@x.com','h')");
  const found = await q(dirty, PRECHECK_SQL);
  check('pre-check DETECTS case-duplicates', found.length === 1 && found[0].c === 2, JSON.stringify(found));
  const wouldFail = await expectFail(() => run(dirty, INDEX_SQL));
  check('  ...and CREATE would indeed fail, which is why the pre-check exists',
    wouldFail !== null && /UNIQUE constraint/i.test(wouldFail.message), wouldFail && wouldFail.message);
  check('  ...both rows still present, unmodified',
    (await q(dirty, 'SELECT * FROM users ORDER BY id')).length === 2);
  await close(dirty);

  try { fs.unlinkSync(COPY); } catch (e) { /* ignore */ }

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
