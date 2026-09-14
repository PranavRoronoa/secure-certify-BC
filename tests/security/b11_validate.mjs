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
 * B11 validation harness.
 *
 * Part A uses a REAL in-memory SQLite database (the driver already in the
 * project) with the grants schema and the new partial index, so the index
 * semantics are proven against SQLite itself rather than a JS fake. The real
 * grants.cjs runs on top of it, so createOrRefreshGrant and
 * syncCertificateAccessGrants are the genuine implementations.
 *
 * Part B rehearses the migration against a COPY of the live database.
 * Part C checks the certificates.status validation via the real authorize.cjs.
 *
 * The live database.sqlite is never opened.
 */
import fs from 'fs';
import path from 'path';
import Module from 'module';
import sqlite3 from 'sqlite3';

const SERVER = path.resolve(__dirname, 'backend');
const SCRATCH = process.env.B11_SCRATCH;

const mem = new sqlite3.Database(':memory:');
const q = (sql, p = []) => new Promise((res, rej) => mem.all(sql, p, (e, r) => (e ? rej(e) : res(r))));
const run = (sql, p = []) =>
  new Promise((res, rej) => mem.run(sql, p, function (e) { e ? rej(e) : res({ changes: this.changes }); }));

function stub(file, exports) {
  const full = path.join(SERVER, file);
  const m = new Module(full);
  m.filename = full;
  m.loaded = true;
  m.exports = exports;
  require.cache[full] = m;
}
stub('db.cjs', { query: q, run, generateUniqueQrToken: async () => 'STUB' });

const grants = await import(path.join(SERVER, 'services', 'grants.js'));

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}
async function expectFail(fn) {
  try { await fn(); return null; } catch (e) { return e; }
}

// Pull the real index SQL out of db.cjs so the test cannot drift from it.
const dbSrc = fs.readFileSync(path.join(SERVER, 'db.js'), 'utf-8');
const INDEX_SQL = (dbSrc.match(/(CREATE UNIQUE INDEX IF NOT EXISTS idx_grants_one_live_per_pair[\s\S]*?revoked_at IS NULL)/) || [])[1];
const PRECHECK_SQL = (dbSrc.match(/(SELECT certificate_id, interviewer_user_id, COUNT\(\*\) AS c[\s\S]*?HAVING c > 1)/) || [])[1];

const live = (row) => ({ ...row, revoked_at: null });

(async () => {
  check('index SQL extracted from db.cjs', !!INDEX_SQL, String(INDEX_SQL));
  check('pre-check SQL extracted from db.cjs', !!PRECHECK_SQL);
  check('index is PARTIAL on revoked_at IS NULL',
    /WHERE\s+revoked_at IS NULL/.test(INDEX_SQL || ''), INDEX_SQL);
  check('index is idempotent (IF NOT EXISTS)', /IF NOT EXISTS/.test(INDEX_SQL || ''));

  await run(`CREATE TABLE certificate_access_grants (
    id TEXT PRIMARY KEY, certificate_id TEXT NOT NULL, owner_user_id TEXT NOT NULL,
    interviewer_user_id TEXT NOT NULL, permissions TEXT NOT NULL DEFAULT '[]',
    access_request_id TEXT, granted_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME, revoked_at DATETIME,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)`);
  await run(`CREATE TABLE access_requests (id TEXT PRIMARY KEY, interviewer_id TEXT, student_id TEXT,
    status TEXT, approved_certificate_ids TEXT)`);
  await run(`CREATE TABLE certificates (id TEXT PRIMARY KEY, student_id TEXT)`);
  await run(`CREATE TABLE users (id TEXT PRIMARY KEY)`);
  await run(INDEX_SQL);

  await run("INSERT INTO users VALUES ('student-1'), ('iv-1'), ('iv-2')");
  await run("INSERT INTO certificates VALUES ('c-1','student-1'), ('c-2','student-1')");

  // ============ A. the constraint itself ================================
  console.log('\n=== B11a. At most ONE live grant per certificate/interviewer pair ===');
  await run("INSERT INTO certificate_access_grants (id,certificate_id,owner_user_id,interviewer_user_id,permissions) VALUES ('g1','c-1','student-1','iv-1','[\"view\"]')");
  let e = await expectFail(() =>
    run("INSERT INTO certificate_access_grants (id,certificate_id,owner_user_id,interviewer_user_id,permissions) VALUES ('g2','c-1','student-1','iv-1','[\"view\"]')")
  );
  check('a second LIVE grant for the same pair is rejected by SQLite',
    e !== null && /UNIQUE constraint/i.test(e.message), e && e.message);

  await run("UPDATE certificate_access_grants SET revoked_at = CURRENT_TIMESTAMP WHERE id='g1'");
  e = await expectFail(() =>
    run("INSERT INTO certificate_access_grants (id,certificate_id,owner_user_id,interviewer_user_id,permissions) VALUES ('g2','c-1','student-1','iv-1','[\"view\"]')")
  );
  check('re-sharing AFTER revocation is allowed (partial index)', e === null, e && e.message);
  check('  ...and revoked history is retained',
    (await q("SELECT COUNT(*) c FROM certificate_access_grants WHERE certificate_id='c-1'"))[0].c === 2);

  e = await expectFail(() =>
    run("INSERT INTO certificate_access_grants (id,certificate_id,owner_user_id,interviewer_user_id,permissions) VALUES ('g3','c-1','student-1','iv-2','[\"view\"]')")
  );
  check('a different interviewer on the same certificate is fine', e === null, e && e.message);
  e = await expectFail(() =>
    run("INSERT INTO certificate_access_grants (id,certificate_id,owner_user_id,interviewer_user_id,permissions) VALUES ('g4','c-2','student-1','iv-1','[\"view\"]')")
  );
  check('the same interviewer on a different certificate is fine', e === null, e && e.message);

  // ============ the reason it matters: revocation completeness ==========
  console.log('\n--- why it matters: revocation must actually withdraw access ---');
  const g = await q("SELECT * FROM certificate_access_grants WHERE certificate_id='c-1' AND interviewer_user_id='iv-1' AND revoked_at IS NULL");
  check('exactly one live grant to revoke', g.length === 1, 'live=' + g.length);
  await grants.revokeGrant({ grantId: g[0].id, ownerUserId: 'student-1' });
  const after = await q("SELECT * FROM certificate_access_grants WHERE certificate_id='c-1' AND interviewer_user_id='iv-1' AND revoked_at IS NULL");
  check('revoking it leaves NO live grant behind', after.length === 0, 'still live=' + after.length);

  // ============ B. the app can no longer create duplicates ==============
  console.log('\n=== B11b. Both write paths refuse to create a duplicate ===');
  await run('DELETE FROM certificate_access_grants');

  await grants.createOrRefreshGrant({
    certificateId: 'c-1', ownerUserId: 'student-1', interviewerUserId: 'iv-1',
    permissions: ['view'], accessRequestId: 'r-1',
  });
  await grants.createOrRefreshGrant({
    certificateId: 'c-1', ownerUserId: 'student-1', interviewerUserId: 'iv-1',
    permissions: ['view', 'download'], accessRequestId: 'r-1',
  });
  let rows = await q("SELECT * FROM certificate_access_grants WHERE revoked_at IS NULL");
  check('sharing twice REFRESHES rather than duplicating', rows.length === 1, 'rows=' + rows.length);
  check('  ...and the newer permissions won', JSON.parse(rows[0].permissions).includes('download'),
    rows[0].permissions);

  console.log('\n--- the expired-grant case the old lookup missed ---');
  await run("UPDATE certificate_access_grants SET expires_at = '2000-01-01T00:00:00.000Z'");
  const id = await grants.createOrRefreshGrant({
    certificateId: 'c-1', ownerUserId: 'student-1', interviewerUserId: 'iv-1',
    permissions: ['view'], expiresAt: '2999-01-01T00:00:00.000Z', accessRequestId: 'r-1',
  });
  rows = await q("SELECT * FROM certificate_access_grants WHERE revoked_at IS NULL");
  check('re-sharing after EXPIRY refreshes the row instead of inserting a second',
    rows.length === 1, 'rows=' + rows.length);
  check('  ...and it is now unexpired again', rows[0].expires_at === '2999-01-01T00:00:00.000Z',
    rows[0].expires_at);
  check('  ...returning the same grant id', id === rows[0].id);

  console.log('\n--- approval must not duplicate a direct share ---');
  await run('DELETE FROM certificate_access_grants');
  // A direct share already created a live grant under its own request id.
  await grants.createOrRefreshGrant({
    certificateId: 'c-1', ownerUserId: 'student-1', interviewerUserId: 'iv-1',
    permissions: ['view', 'download'], accessRequestId: 'r-share',
  });
  // Now an older pending request from the same interviewer gets approved.
  await run("INSERT INTO access_requests VALUES ('r-old','iv-1','student-1','approved',?)",
    [JSON.stringify(['c-1'])]);
  const syncErr = await expectFail(() => grants.syncCertificateAccessGrants('r-old'));
  check('approving it does NOT throw a UNIQUE violation', syncErr === null, syncErr && syncErr.message);
  rows = await q("SELECT * FROM certificate_access_grants WHERE revoked_at IS NULL");
  check('  ...and still exactly one live grant exists', rows.length === 1, 'rows=' + rows.length);
  check('  ...the existing grant was left intact', rows[0].access_request_id === 'r-share',
    rows[0].access_request_id);

  console.log('\n--- normal approval still creates grants ---');
  await run('DELETE FROM certificate_access_grants');
  await run("INSERT INTO access_requests VALUES ('r-2','iv-2','student-1','approved',?)",
    [JSON.stringify(['c-1', 'c-2'])]);
  await grants.syncCertificateAccessGrants('r-2');
  rows = await q("SELECT * FROM certificate_access_grants WHERE revoked_at IS NULL ORDER BY certificate_id");
  check('approval still grants every approved certificate', rows.length === 2, 'rows=' + rows.length);
  check('  ...with the B3 least-privilege permissions',
    JSON.stringify(JSON.parse(rows[0].permissions)) === JSON.stringify(['view', 'verify']),
    rows[0].permissions);
  await grants.syncCertificateAccessGrants('r-2');
  rows = await q("SELECT * FROM certificate_access_grants WHERE revoked_at IS NULL");
  check('re-running sync is idempotent (no duplicates)', rows.length === 2, 'rows=' + rows.length);

  await new Promise((r) => mem.close(r));

  // ============ C. migration rehearsal on a copy of the live DB =========
  console.log('\n=== B11c. Migration rehearsal against a COPY of the live database ===');
  const LIVE = path.join(__dirname, 'database.sqlite');
  const COPY = path.join(SCRATCH, 'b11_rehearsal.sqlite');
  const liveBefore = fs.readFileSync(LIVE);
  fs.copyFileSync(LIVE, COPY);
  const real = new sqlite3.Database(COPY);
  const rq = (sql, p = []) => new Promise((res, rej) => real.all(sql, p, (e, r) => (e ? rej(e) : res(r))));
  const rrun = (sql) => new Promise((res, rej) => real.run(sql, (e) => (e ? rej(e) : res())));

  const before = await rq('SELECT * FROM certificate_access_grants ORDER BY id');
  const dupes = await rq(PRECHECK_SQL);
  check('pre-check finds NO duplicate live grants in real data', dupes.length === 0, JSON.stringify(dupes));
  const idxErr = await expectFail(() => rrun(INDEX_SQL));
  check('index creates cleanly on real data', idxErr === null, idxErr && idxErr.message);
  const after2 = await rq('SELECT * FROM certificate_access_grants ORDER BY id');
  check('NO grant row was modified', JSON.stringify(before) === JSON.stringify(after2));
  const again = await expectFail(() => rrun(INDEX_SQL));
  check('re-running is a no-op (idempotent)', again === null, again && again.message);
  await new Promise((r) => real.close(r));
  check('LIVE database untouched by the rehearsal', fs.readFileSync(LIVE).equals(liveBefore));
  fs.unlinkSync(COPY);

  // ============ D. certificates.status validation ========================
  console.log('\n=== B11d. certificates.status can no longer be an arbitrary string ===');
  for (const k of Object.keys(require.cache)) {
    if (k.startsWith(SERVER)) delete require.cache[k];
  }
  stub('db.cjs', {
    query: async (sql) => {
      if (/FROM profiles/i.test(sql)) return [{ student_uid: 'UID-1' }];
      if (/FROM users/i.test(sql)) return [{ id: 'student-1' }];
      return [];
    },
    run: async () => ({ changes: 1 }),
    generateUniqueQrToken: async () => 'STUB',
  });
  stub('grants.cjs', { userExists: async () => true, getUserRole: async () => 'student' });
  stub('fileAccess.cjs', {
    resolveSafeFilePath: () => __filename, // a file that definitely exists
    computeFileHash: async () => 'a'.repeat(64),
  });
  const { authorizeDataRequest } = await import(path.join(SERVER, 'middleware', 'authorize.js'));

  async function insertCert(status) {
    const body = {
      table: 'certificates', method: 'insert', columns: '*', filters: [],
      data: {
        student_id: 'student-1', student_uid: 'UID-1', certificate_name: 'C',
        file_url: 'http://localhost:3001/uploads/certificates/p/x.pdf', file_type: 'pdf',
        ...(status === undefined ? {} : { status }),
      },
    };
    const req = { body, authUser: { id: 'provider-1', role: 'certificate_provider' } };
    let st = 200, payload = null, allowed = false;
    await authorizeDataRequest(req, {
      status(c) { st = c; return this; }, json(p) { payload = p; return this; },
    }, () => { allowed = true; });
    return { allowed, status: st, payload };
  }

  for (const bad of ['verified', 'VALID', 'issued ', '', 'pending', 'x']) {
    const r = await insertCert(bad);
    check(`status ${JSON.stringify(bad)} rejected`, !r.allowed && r.status === 400,
      'status=' + r.status + ' ' + JSON.stringify(r.payload));
  }
  for (const good of ['issued', 'draft', 'revoked']) {
    const r = await insertCert(good);
    check(`status "${good}" still accepted`, r.allowed, 'status=' + r.status + ' ' + JSON.stringify(r.payload));
  }
  const noStatus = await insertCert(undefined);
  check('omitting status still works (schema default applies)', noStatus.allowed,
    JSON.stringify(noStatus.payload));

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
