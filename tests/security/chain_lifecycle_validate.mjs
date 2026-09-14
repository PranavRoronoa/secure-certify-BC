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
// --- relocation shim ------------------------------------------------------
const __dirname = path.resolve(import.meta.dirname, '..', '..');
// -------------------------------------------------------------------------

/*
 * Phase 4D validation harness — certificate lifecycle <-> chain synchronisation.
 *
 * Runs the REAL certificateChainSync module against a SANDBOX copy of the
 * database, never the live one. server/db.cjs is stubbed into require.cache
 * with an in-memory SQLite before anything under test is loaded, so the module
 * executes its actual SQL without any of it reaching database.sqlite.
 *
 * Part A - local backend is unchanged and nothing is mirrored
 * Part B - DB-first ordering and the no-silent-fallback guarantee
 * Part C - live chain: revoke, supersede, verification, blockchain_status
 * Part D - chain failure after a successful DB update, and retry
 * Part E - reconciliation states
 * Part F - authorization is unchanged
 *
 * Live assertions SKIP loudly when no Hardhat node is reachable.
 */
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import Module from 'module';
import sqlite3 from 'sqlite3';

const PROJECT = __dirname;
const SERVER = path.join(PROJECT, 'backend');

// ---- in-memory database, injected before anything under test loads --------
const memory = new sqlite3.Database(':memory:');
const dbQuery = (sql, params = []) => new Promise((resolve, reject) =>
  memory.all(sql, params, (err, rows) => (err ? reject(err) : resolve(rows))));
const dbRun = (sql, params = []) => new Promise((resolve, reject) =>
  memory.run(sql, params, function (err) { return err ? reject(err) : resolve(this); }));

function stub(file, exports) {
  const resolved = path.join(SERVER, file);
  Module._cache[resolved] = { id: resolved, filename: resolved, loaded: true, exports };
}
stub('db.cjs', { query: dbQuery, run: dbRun, ready: Promise.resolve() });

const chainSync = await import(path.join(SERVER, 'services', 'certificateChainSync.js'));
const ledger = await import(path.join(SERVER, 'services', 'ledger.js'));
const adapter = await import(path.join(SERVER, 'services', 'chainAdapter.js'));

let pass = 0; let fail = 0; let skipped = 0;
function check(label, condition, detail) {
  if (condition) { pass++; console.log('  PASS  ' + label); }
  else { fail++; console.log('  FAIL  ' + label + (detail ? '  ' + detail : '')); }
}
function skip(label, why) { skipped++; console.log('  SKIP  ' + label + '  (' + why + ')'); }
function section(name) { console.log('\n=== ' + name + ' ==='); }

const liveDbPath = path.join(PROJECT, 'database.sqlite');
const sha256File = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const liveDbBefore = fs.existsSync(liveDbPath) ? sha256File(liveDbPath) : null;

let seq = 0;
async function makeCert({ status = 'issued', blockchain_status = null, qr = null } = {}) {
  seq += 1;
  const id = 'cert-' + seq + '-' + crypto.randomBytes(4).toString('hex');
  const token = qr || ('qr_4d_' + crypto.randomBytes(8).toString('hex'));
  await dbRun(
    `INSERT INTO certificates (id, provider_id, student_id, student_uid, certificate_name,
       file_url, file_type, status, sha256_hash, qr_token, blockchain_status)
     VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
    [id, 'prov-1', 'stud-1', 'UID1', 'Example', 'http://x/f.png', 'png', status,
     crypto.randomBytes(32).toString('hex'), token, blockchain_status]
  );
  return (await dbQuery('SELECT * FROM certificates WHERE id = ?', [id]))[0];
}
const reload = async (id) => (await dbQuery('SELECT * FROM certificates WHERE id = ?', [id]))[0];

(async () => {
  await dbRun(`CREATE TABLE certificates (
    id TEXT PRIMARY KEY, provider_id TEXT, student_id TEXT, student_uid TEXT,
    certificate_name TEXT, file_url TEXT, file_type TEXT, status TEXT,
    sha256_hash TEXT, qr_token TEXT, blockchain_status TEXT,
    blockchain_tx_hash TEXT, blockchain_anchored_at DATETIME, blockchain_reference TEXT)`);

  // ---- Part A: local backend unchanged ------------------------------------
  section('A. the default local backend is unchanged');

  delete process.env.SECURECERTIFY_LEDGER_BACKEND;
  check('the default backend is local', ledger.selectedBackend() === 'local');

  const localCert = await makeCert({ status: 'revoked', blockchain_status: 'anchored' });
  const localReport = await chainSync.syncRevocationToChain(localCert);
  check('the local backend attempts no chain write', localReport.attempted === false);
  check('it reports which backend answered', localReport.backend === 'local');
  check('it explains why nothing was mirrored', typeof localReport.reason === 'string');
  check('it does NOT change blockchain_status',
    (await reload(localCert.id)).blockchain_status === 'anchored');

  const localRecon = await chainSync.reconcile(localCert);
  check('local reconciliation reports NOT_SUPPORTED', localRecon.state === 'NOT_SUPPORTED', localRecon.state);
  check('local reconciliation does not claim consistency', localRecon.consistent === null);

  check('supersession is refused on the local backend', await (async () => {
    try {
      await chainSync.supersedeOnChain({ oldCertificate: localCert, newCertificate: localCert, newSha256Hash: 'a'.repeat(64) });
      return false;
    } catch (e) { return e.code === 'CHAIN_BACKEND_REQUIRED'; }
  })());

  // ---- Part B: guards independent of a live chain -------------------------
  section('B. DB-first ordering and no silent fallback');

  process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereum';

  const neverAnchored = await makeCert({ status: 'revoked', blockchain_status: null });
  const naReport = await chainSync.syncRevocationToChain(neverAnchored);
  check('an unanchored certificate is skipped, not failed', naReport.attempted === false);
  check('and says so', /never anchored/i.test(naReport.reason || ''));

  const noToken = await makeCert({ status: 'revoked', blockchain_status: 'anchored' });
  await dbRun('UPDATE certificates SET qr_token = NULL WHERE id = ?', [noToken.id]);
  const ntReport = await chainSync.syncRevocationToChain(await reload(noToken.id));
  check('a certificate with no reference is skipped', ntReport.attempted === false);

  const alreadyRevoked = await makeCert({ status: 'revoked', blockchain_status: 'revoked' });
  const arReport = await chainSync.syncRevocationToChain(alreadyRevoked);
  check('an already-revoked anchor is reported synced without a transaction',
    arReport.synced === true && arReport.attempted === false);

  check('the sync module never requires server/blockchain.cjs',
    !/require\(.\.\/blockchain\.cjs.\)/.test(
      fs.readFileSync(path.join(SERVER, 'services', 'certificateChainSync.js'), 'utf-8')));

  const liveAvailable = adapter.isAvailable();
  let live = false;
  if (liveAvailable) {
    try { await adapter.getContract({ as: 'none' }).totalCertificates(); live = true; }
    catch (_e) { live = false; }
  }

  // ---- Part D (runs without a chain too): failure after a DB update -------
  section('D. chain failure after a successful database update');

  const savedRpc = process.env.SECURECERTIFY_CHAIN_RPC_URL;
  process.env.SECURECERTIFY_CHAIN_RPC_URL = 'http://127.0.0.1:1';
  adapter.resetConnections();

  const failing = await makeCert({ status: 'revoked', blockchain_status: 'anchored' });
  const failReport = await chainSync.syncRevocationToChain(failing);
  check('a chain failure is reported, not thrown', failReport.synced === false && !!failReport.error);
  check('the failure names a code', typeof failReport.error.code === 'string');
  check('the database revocation is NOT rolled back',
    (await reload(failing.id)).status === 'revoked');
  check('blockchain_status records the drift as revoke_pending',
    (await reload(failing.id)).blockchain_status === 'revoke_pending',
    (await reload(failing.id)).blockchain_status);
  check('the report tells an operator what to do',
    /retry/i.test(failReport.remediation || ''));
  check('it never silently claims the local backend answered',
    failReport.backend === 'ethereum');

  if (savedRpc === undefined) delete process.env.SECURECERTIFY_CHAIN_RPC_URL;
  else process.env.SECURECERTIFY_CHAIN_RPC_URL = savedRpc;
  adapter.resetConnections();

  // ---- Part C: live chain --------------------------------------------------
  section('C. live chain lifecycle');

  if (!live) {
    for (const label of ['ethereum revoke', 'blockchain_status after revoke',
      'verification after revoke', 'supersede lifecycle', 'blockchain_status after supersede',
      'verification after supersede', 'retry after failure', 'reconciliation states',
      'unauthorized on-chain revoke']) skip(label, 'no Hardhat node reachable');
  } else {
    const HASH = crypto.randomBytes(32).toString('hex');

    // anchor a real certificate through the adapter, then revoke it through
    // the lifecycle module exactly as data.cjs would.
    const cert = await makeCert({ status: 'issued', blockchain_status: null });
    await adapter.anchorCertificate({
      certificateId: cert.id, certificateReference: cert.qr_token, sha256Hash: HASH });
    await dbRun('UPDATE certificates SET blockchain_status = ? WHERE id = ?', ['anchored', cert.id]);

    const beforeRevoke = await adapter.verifyCertificateOnChain({
      certificateReference: cert.qr_token, currentSha256Hash: HASH });
    check('an anchored certificate verifies as MATCH before revocation',
      beforeRevoke.result === 'MATCH', beforeRevoke.result);

    // DB-first: revoke in SQLite, then mirror.
    await dbRun('UPDATE certificates SET status = ? WHERE id = ?', ['revoked', cert.id]);
    const revokeReport = await chainSync.syncRevocationToChain(await reload(cert.id));
    check('the chain revocation succeeds', revokeReport.synced === true, JSON.stringify(revokeReport.error));
    check('it returns a real transaction hash',
      typeof revokeReport.txHash === 'string' && revokeReport.txHash.startsWith('0x'));
    check('blockchain_status becomes revoked',
      (await reload(cert.id)).blockchain_status === 'revoked');
    check('the database status stays revoked', (await reload(cert.id)).status === 'revoked');

    const afterRevoke = await adapter.verifyCertificateOnChain({
      certificateReference: cert.qr_token, currentSha256Hash: HASH });
    check('verification after revocation reports REVOKED', afterRevoke.result === 'REVOKED', afterRevoke.result);
    check('REVOKED is returned even though the fingerprint still agrees',
      afterRevoke.anchor.anchoredHash.toLowerCase() === '0x' + HASH.toLowerCase());

    const consistent = await chainSync.reconcile(await reload(cert.id));
    check('reconciliation reports CONSISTENT after a successful mirror',
      consistent.state === 'CONSISTENT', consistent.state);

    // ---- supersession ----
    const oldCert = await makeCert({ status: 'issued', blockchain_status: null });
    const newCert = await makeCert({ status: 'issued', blockchain_status: null });
    const OLD_HASH = crypto.randomBytes(32).toString('hex');
    const NEW_HASH = crypto.randomBytes(32).toString('hex');
    await adapter.anchorCertificate({
      certificateReference: oldCert.qr_token, sha256Hash: OLD_HASH });
    await dbRun('UPDATE certificates SET blockchain_status = ? WHERE id = ?', ['anchored', oldCert.id]);

    const sup = await chainSync.supersedeOnChain({
      oldCertificate: oldCert, newCertificate: newCert, newSha256Hash: NEW_HASH });
    check('supersession succeeds and returns a transaction hash',
      sup.superseded === true && typeof sup.txHash === 'string');
    check('the old certificate blockchain_status becomes superseded',
      (await reload(oldCert.id)).blockchain_status === 'superseded',
      (await reload(oldCert.id)).blockchain_status);
    check('the replacement blockchain_status becomes anchored',
      (await reload(newCert.id)).blockchain_status === 'anchored');
    check('the replacement records its own reference',
      (await reload(newCert.id)).blockchain_reference === newCert.qr_token);
    check('neither certificate\'s application status was touched by supersession',
      (await reload(oldCert.id)).status === 'issued'
      && (await reload(newCert.id)).status === 'issued');

    const oldAfter = await adapter.verifyCertificateOnChain({
      certificateReference: oldCert.qr_token, currentSha256Hash: OLD_HASH });
    check('the old certificate verifies as SUPERSEDED', oldAfter.result === 'SUPERSEDED', oldAfter.result);
    check('the old fingerprint remains historically queryable',
      oldAfter.anchor.anchoredHash.toLowerCase() === '0x' + OLD_HASH.toLowerCase());
    check('the old record names its replacement',
      oldAfter.anchor.supersededBy === adapter.referenceFor(newCert.qr_token));

    const newAfter = await adapter.verifyCertificateOnChain({
      certificateReference: newCert.qr_token, currentSha256Hash: NEW_HASH });
    check('the replacement is independently verifiable as MATCH',
      newAfter.result === 'MATCH', newAfter.result);
    check('the replacement links back to the original',
      newAfter.anchor.supersedes === adapter.referenceFor(oldCert.qr_token));

    const supRecon = await chainSync.reconcile(await reload(oldCert.id));
    check('a superseded certificate reconciles as SUPERSEDED_ONCHAIN',
      supRecon.state === 'SUPERSEDED_ONCHAIN', supRecon.state);

    // ---- retry after a real failure ----
    const retryCert = await makeCert({ status: 'issued', blockchain_status: null });
    const RETRY_HASH = crypto.randomBytes(32).toString('hex');
    await adapter.anchorCertificate({
      certificateReference: retryCert.qr_token, sha256Hash: RETRY_HASH });
    await dbRun('UPDATE certificates SET blockchain_status = ?, status = ? WHERE id = ?',
      ['anchored', 'revoked', retryCert.id]);

    process.env.SECURECERTIFY_CHAIN_RPC_URL = 'http://127.0.0.1:1';
    adapter.resetConnections();
    const failed = await chainSync.syncRevocationToChain(await reload(retryCert.id));
    check('the mirror fails while the node is unreachable', failed.synced === false);
    check('drift is recorded as revoke_pending',
      (await reload(retryCert.id)).blockchain_status === 'revoke_pending');

    if (savedRpc === undefined) delete process.env.SECURECERTIFY_CHAIN_RPC_URL;
    else process.env.SECURECERTIFY_CHAIN_RPC_URL = savedRpc;
    adapter.resetConnections();

    const drift = await chainSync.reconcile(await reload(retryCert.id));
    check('reconciliation detects REVOKED_OFFCHAIN_ONLY',
      drift.state === 'REVOKED_OFFCHAIN_ONLY', drift.state);
    check('the drift is flagged inconsistent', drift.consistent === false);

    const retried = await chainSync.retryRevocationSync(await reload(retryCert.id));
    check('the retry succeeds once the node is reachable again',
      retried.synced === true, JSON.stringify(retried.error || retried.reason));
    check('blockchain_status becomes revoked after the retry',
      (await reload(retryCert.id)).blockchain_status === 'revoked');
    const healed = await chainSync.reconcile(await reload(retryCert.id));
    check('reconciliation is CONSISTENT after the retry', healed.state === 'CONSISTENT', healed.state);

    check('retrying an already-consistent certificate is idempotent', await (async () => {
      const again = await chainSync.retryRevocationSync(await reload(retryCert.id));
      return again.synced === true;
    })());

    // ---- REVOKED_ONCHAIN_ONLY ----
    const chainOnly = await makeCert({ status: 'issued', blockchain_status: null });
    const CO_HASH = crypto.randomBytes(32).toString('hex');
    await adapter.anchorCertificate({
      certificateReference: chainOnly.qr_token, sha256Hash: CO_HASH });
    await adapter.revokeCertificate({ certificateReference: chainOnly.qr_token });
    const coRecon = await chainSync.reconcile(await reload(chainOnly.id));
    check('a chain-only revocation is detected as REVOKED_ONCHAIN_ONLY',
      coRecon.state === 'REVOKED_ONCHAIN_ONLY', coRecon.state);
    check('it is flagged inconsistent and names the risk',
      coRecon.consistent === false && /investigate/i.test(coRecon.remediation || ''));

    // ---- NOT_ANCHORED ----
    const unanchored = await makeCert({ status: 'issued', blockchain_status: null });
    const naRecon = await chainSync.reconcile(unanchored);
    check('an unanchored certificate reconciles as NOT_ANCHORED',
      naRecon.state === 'NOT_ANCHORED', naRecon.state);

    // ---- unauthorized on-chain revoke ----
    check('a non-issuer signer cannot revoke on-chain', await (async () => {
      const { ethers } = await import('ethers');
      const provider = new ethers.JsonRpcProvider(adapter.rpcUrl());
      const outsider = ethers.HDNodeWallet.fromPhrase(
        'test test test test test test test test test test test junk',
        undefined, "m/44'/60'/0'/0/7").connect(provider);
      const outsiderCert = await makeCert({ status: 'issued' });
      await adapter.anchorCertificate({
        certificateReference: outsiderCert.qr_token,
        sha256Hash: crypto.randomBytes(32).toString('hex') });
      try {
        await adapter.getContract({ runner: outsider })
          .revoke(adapter.referenceFor(outsiderCert.qr_token));
        return false;
      } catch (_e) { return true; }
    })());

    // ---- verification vocabulary is complete ----
    const seen = new Set();
    for (const [ref, hash] of [
      [cert.qr_token, HASH],
      [oldCert.qr_token, OLD_HASH],
      [newCert.qr_token, NEW_HASH],
      [unanchored.qr_token, CO_HASH],
      [newCert.qr_token, crypto.randomBytes(32).toString('hex')],
    ]) {
      seen.add((await adapter.verifyCertificateOnChain({
        certificateReference: ref, currentSha256Hash: hash })).result);
    }
    for (const state of ['MATCH', 'MISMATCH', 'REVOKED', 'SUPERSEDED', 'NOT_ANCHORED']) {
      check('verification can report ' + state, seen.has(state), [...seen].join(','));
    }
  }

  // ---- Part F: authorization untouched ------------------------------------
  section('F. existing authorization is unchanged');

  const accessSrc = fs.readFileSync(path.join(SERVER, 'routes', 'certificateAccess.js'), 'utf-8');
  check('the supersede route requires authentication',
    /supersede.,\s*requireAuth/s.test(accessSrc) || /blockchain\/supersede', requireAuth/.test(accessSrc));
  check('the reconcile route requires authentication',
    /blockchain\/reconcile', requireAuth/.test(accessSrc));
  check('supersede uses the narrow owner/provider/admin rule, not the verify permission',
    /can supersede this certificate/.test(accessSrc));
  check('reconcile uses the same narrow rule',
    /can reconcile this certificate/.test(accessSrc));
  check('the revocation hook runs after authorizeDataRequest',
    /authorizeDataRequest/.test(fs.readFileSync(path.join(SERVER, 'routes', 'data.js'), 'utf-8')));
  check('authorize.cjs was not modified by this phase',
    !/certificateChainSync|chainAdapter|ledger\.cjs/.test(
      fs.readFileSync(path.join(SERVER, 'middleware', 'authorize.js'), 'utf-8')));

  // ---- nothing persistent was touched -------------------------------------
  section('the suite touched no live state');

  delete process.env.SECURECERTIFY_LEDGER_BACKEND;
  check('the backend is back to local at the end of the run',
    ledger.selectedBackend() === 'local');
  check('the live database.sqlite is byte-for-byte unchanged',
    fs.existsSync(liveDbPath) ? sha256File(liveDbPath) === liveDbBefore : true);

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed' + (skipped ? ', ' + skipped + ' skipped' : ''));
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
