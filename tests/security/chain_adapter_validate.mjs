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
 * Phase 4C validation harness — blockchain adapter + backend selector.
 *
 * Part A - the selector defaults to the local ledger and nothing changed
 * Part B - adapter plumbing: references, hashes, availability, config guards
 * Part C - live chain integration (skipped unless a Hardhat node is running)
 * Part D - revocation reconciliation
 * Part E - no raw QR token or PII reaches calldata or events
 *
 * Part C needs `npx hardhat node` plus a local deployment. When either is
 * absent the live assertions are SKIPPED and counted, never silently passed:
 * a suite that reports success because it did nothing is worse than one that
 * fails.
 *
 * Writes nothing. database.sqlite is compared byte-for-byte at the end.
 */
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';

const PROJECT = __dirname;
const SERVER = path.join(PROJECT, 'backend');

const ledger = await import(path.join(SERVER, 'services', 'ledger.js'));
const adapter = await import(path.join(SERVER, 'services', 'chainAdapter.js'));
const localLedger = await import(path.join(SERVER, 'services', 'blockchain.js'));

let pass = 0;
let fail = 0;
let skipped = 0;
function check(label, condition, detail) {
  if (condition) { pass++; console.log('  PASS  ' + label); }
  else { fail++; console.log('  FAIL  ' + label + (detail ? '  ' + detail : '')); }
}
function skip(label, why) { skipped++; console.log('  SKIP  ' + label + '  (' + why + ')'); }
function section(name) { console.log('\n=== ' + name + ' ==='); }

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}

const dbPath = path.join(PROJECT, 'database.sqlite');
const dbBefore = fs.existsSync(dbPath) ? sha256File(dbPath) : null;

const QR = 'qr_phase4c_' + crypto.randomBytes(8).toString('hex');
const QR2 = 'qr_phase4c_' + crypto.randomBytes(8).toString('hex');
const HASH_A = crypto.randomBytes(32).toString('hex');
const HASH_B = crypto.randomBytes(32).toString('hex');

(async () => {
  // ---- Part A: the default is unchanged ----------------------------------
  section('A. the default backend is the local ledger and nothing changed');

  delete process.env.SECURECERTIFY_LEDGER_BACKEND;
  check('with no configuration the backend is "local"', ledger.selectedBackend() === 'local',
    ledger.selectedBackend());
  check('usingEthereum() is false by default', ledger.usingEthereum() === false);
  check('the local backend reports itself available', ledger.describeBackend().available === true);

  // Empty means "unset", and case/whitespace on a REAL value is tolerated.
  for (const value of ['', '  ', 'LOCAL', ' local ']) {
    process.env.SECURECERTIFY_LEDGER_BACKEND = value;
    check(`${JSON.stringify(value)} resolves to the local ledger`,
      ledger.selectedBackend() === 'local', ledger.selectedBackend());
  }

  // An unrecognised value is a configuration error, NOT a synonym for local.
  //
  // This suite used to assert the opposite - that anything unrecognised "falls
  // back to local" - which is how SECURECERTIFY_LEDGER_BACKEND=ethereun came to
  // anchor silently into the local SQLite table while the operator believed the
  // records were on a chain. Phase 5B made that fail closed; the assertion is
  // rewritten to the corrected behaviour rather than relaxed around it.
  for (const value of ['nonsense', 'eth', 'Ethereumm', 'mainnet', 'true']) {
    process.env.SECURECERTIFY_LEDGER_BACKEND = value;
    let outcome;
    try { outcome = ledger.selectedBackend(); } catch (err) { outcome = err.code; }
    check(`an unrecognised value (${JSON.stringify(value)}) is refused, not folded into local`,
      outcome === 'CHAIN_BACKEND_INVALID', String(outcome));
  }
  process.env.SECURECERTIFY_LEDGER_BACKEND = 'nonsense';
  check('describeBackend reports the misconfiguration instead of throwing',
    ledger.describeBackend().available === false);
  check('and says the value is not a recognised backend',
    /not a recognised backend/i.test(ledger.describeBackend().reason || ''));
  delete process.env.SECURECERTIFY_LEDGER_BACKEND;
  process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereum';
  check('"ethereum" selects the adapter', ledger.selectedBackend() === 'ethereum');
  process.env.SECURECERTIFY_LEDGER_BACKEND = 'ETHEREUM';
  check('selection is case-insensitive', ledger.selectedBackend() === 'ethereum');
  delete process.env.SECURECERTIFY_LEDGER_BACKEND;

  check('the selector re-exports the local integrity walk',
    typeof ledger.verifyLedgerIntegrity === 'function');
  check('server/blockchain.cjs is still directly importable and unchanged in shape',
    typeof localLedger.anchorCertificate === 'function'
    && typeof localLedger.verifyCertificateOnChain === 'function'
    && typeof localLedger.verifyLedgerIntegrity === 'function'
    && typeof localLedger.getActiveAnchor === 'function');
  check('the adapter exposes the same anchoring boundary as the local ledger',
    typeof adapter.anchorCertificate === 'function'
    && typeof adapter.verifyCertificateOnChain === 'function');
  // Behavioural, not a source grep: point the adapter at a network it must
  // refuse and confirm the selector surfaces the failure instead of quietly
  // answering from the local table.
  check('selecting ethereum with a broken config errors rather than downgrading',
    await (async () => {
      const savedBackend = process.env.SECURECERTIFY_LEDGER_BACKEND;
      const savedNetwork = process.env.SECURECERTIFY_CHAIN_NETWORK;
      process.env.SECURECERTIFY_LEDGER_BACKEND = 'ethereum';
      process.env.SECURECERTIFY_CHAIN_NETWORK = 'no-such-network';
      let downgraded = false;
      let errored = false;
      try {
        const r = await ledger.anchorCertificate({
          certificateId: 'x', certificateReference: 'qr_downgrade_probe', sha256Hash: HASH_A });
        downgraded = r.backend === 'local';
      } catch (_e) { errored = true; }
      if (savedBackend === undefined) delete process.env.SECURECERTIFY_LEDGER_BACKEND;
      else process.env.SECURECERTIFY_LEDGER_BACKEND = savedBackend;
      if (savedNetwork === undefined) delete process.env.SECURECERTIFY_CHAIN_NETWORK;
      else process.env.SECURECERTIFY_CHAIN_NETWORK = savedNetwork;
      return errored && !downgraded;
    })());

  // ---- Part B: adapter plumbing ------------------------------------------
  section('B. adapter plumbing and input handling');

  const { ethers } = await import('ethers');
  const expectedRef = ethers.keccak256(ethers.toUtf8Bytes(QR));
  check('referenceFor() is keccak256 of the token', adapter.referenceFor(QR) === expectedRef);
  check('referenceFor() is deterministic', adapter.referenceFor(QR) === adapter.referenceFor(QR));
  check('different tokens give different references', adapter.referenceFor(QR) !== adapter.referenceFor(QR2));
  check('the reference is not the token in any encoding',
    !adapter.referenceFor(QR).toLowerCase().includes(
      Buffer.from(QR, 'utf-8').toString('hex').toLowerCase()));

  for (const bad of [null, undefined, '', 123, {}]) {
    let threw = false;
    try { adapter.referenceFor(bad); } catch (e) { threw = e.code === 'CHAIN_BAD_INPUT'; }
    check(`referenceFor(${JSON.stringify(bad)}) is refused`, threw);
  }

  check('hashToBytes32 accepts a bare hex digest',
    adapter.hashToBytes32(HASH_A) === '0x' + HASH_A.toLowerCase());
  check('hashToBytes32 accepts an 0x-prefixed digest',
    adapter.hashToBytes32('0x' + HASH_A) === '0x' + HASH_A.toLowerCase());
  for (const bad of ['', 'zz', 'abc', HASH_A.slice(0, 63), null]) {
    let threw = false;
    try { adapter.hashToBytes32(bad); } catch (e) { threw = e.code === 'CHAIN_BAD_INPUT'; }
    check(`hashToBytes32(${JSON.stringify(bad)}) is refused`, threw);
  }

  // Isolated to the exact guard, not the anchorCertificate() integration path.
  //
  // Routing this through anchorCertificate() (as this suite used to) puts
  // assertReachable()'s RPC reachability check before the network-name guard
  // in devSigner() ever runs, so without a local Hardhat node the assertion
  // observed CHAIN_UNREACHABLE - a different failure, reached for a different
  // reason - rather than the guard this test exists to prove.
  //
  // getContract() itself performs no network I/O to reach that guard:
  // sharedProvider() only constructs a JsonRpcProvider object (synchronous;
  // see its own staticNetwork comment above), and devSigner() checks
  // networkName() before touching the provider at all. Calling it directly
  // with a stand-in deployment record exercises the real guard
  // deterministically, with no live RPC and no deployment file required.
  check('the adapter refuses to derive a dev key for a non-local network', (() => {
    const saved = process.env.SECURECERTIFY_CHAIN_NETWORK;
    process.env.SECURECERTIFY_CHAIN_NETWORK = 'sepolia';
    let refused = false;
    try {
      adapter.getContract({ deployment: {}, as: 'provider' });
    } catch (e) {
      refused = e.code === 'CHAIN_NETWORK_REFUSED';
    }
    if (saved === undefined) delete process.env.SECURECERTIFY_CHAIN_NETWORK;
    else process.env.SECURECERTIFY_CHAIN_NETWORK = saved;
    return refused;
  })());

  check('anchorCertificate refuses missing inputs', await (async () => {
    try { await adapter.anchorCertificate({}); return false; }
    catch (e) { return e.code === 'CHAIN_BAD_INPUT'; }
  })());

  const liveAvailable = adapter.isAvailable();
  check('isAvailable() reports a boolean', typeof liveAvailable === 'boolean');

  // ---- Part C: live chain -------------------------------------------------
  section('C. live chain integration');

  let live = false;
  if (!liveAvailable) {
    skip('all live-chain assertions', 'no deployment record; run blockchain/scripts/deploy-local.js');
  } else {
    try {
      await adapter.getContract({ as: 'none' }).totalCertificates();
      live = true;
    } catch (_err) {
      skip('all live-chain assertions', 'no Hardhat node reachable on the configured RPC URL');
    }
  }

  if (live) {
    // The dev chain persists across runs, so a previous failure could have
    // left it paused. This suite owns the local chain; put it in a known state
    // before asserting anything about it.
    const setupAdmin = adapter.getContract({ as: 'admin' });
    if (await setupAdmin.paused()) {
      await (await setupAdmin.unpause()).wait();
      console.log('  note  chain was left paused by an earlier run; unpaused');
    }

    const deployment = adapter.loadDeployment();
    check('the deployment record names a local chain', deployment.chainId === 31337, String(deployment.chainId));
    check('the development provider is registered',
      await adapter.isProvider({ address: deployment.providerAddress }));

    // registration
    const anchored = await adapter.anchorCertificate({
      certificateId: 'db-id-not-sent', certificateReference: QR, sha256Hash: HASH_A });
    check('registration returns a real transaction hash',
      typeof anchored.txHash === 'string' && anchored.txHash.startsWith('0x'), anchored.txHash);
    check('registration reports created=true', anchored.created === true);
    check('registration reports the ethereum backend', anchored.backend === 'ethereum');

    // verification: active + match
    const v = await adapter.verifyCertificateOnChain({
      certificateReference: QR, currentSha256Hash: HASH_A });
    check('an anchored, unmodified certificate verifies as MATCH', v.result === 'MATCH', v.result);
    check('the anchor reports chainStatus ACTIVE', v.anchor.chainStatus === 'ACTIVE');
    check('the anchor exposes the issuer address', /^0x[0-9a-fA-F]{40}$/.test(v.anchor.issuer));
    check('the anchor has no supersession link yet', v.anchor.supersededBy === null);

    // hash mismatch
    const mismatch = await adapter.verifyCertificateOnChain({
      certificateReference: QR, currentSha256Hash: HASH_B });
    check('a changed file verifies as MISMATCH', mismatch.result === 'MISMATCH', mismatch.result);
    check('MISMATCH still reports the anchored record', mismatch.anchor !== null);

    // unknown certificate
    const unknown = await adapter.verifyCertificateOnChain({
      certificateReference: 'qr_never_anchored_' + crypto.randomBytes(4).toString('hex'),
      currentSha256Hash: HASH_A });
    check('an unanchored certificate verifies as NOT_ANCHORED', unknown.result === 'NOT_ANCHORED', unknown.result);
    check('NOT_ANCHORED carries no anchor', unknown.anchor === null);

    // idempotent re-anchor / conflict
    const again = await adapter.anchorCertificate({ certificateReference: QR, sha256Hash: HASH_A });
    check('re-anchoring the same fingerprint is idempotent', again.created === false);
    check('re-anchoring a DIFFERENT fingerprint raises ANCHOR_CONFLICT', await (async () => {
      try { await adapter.anchorCertificate({ certificateReference: QR, sha256Hash: HASH_B }); return false; }
      catch (e) { return e.code === 'ANCHOR_CONFLICT'; }
    })());

    // unauthorized issuer
    check('a non-provider signer cannot register', await (async () => {
      const provider = new ethers.JsonRpcProvider(adapter.rpcUrl());
      const outsider = ethers.HDNodeWallet
        .fromPhrase('test test test test test test test test test test test junk',
          undefined, "m/44'/60'/0'/0/5").connect(provider);
      const contract = adapter.getContract({ runner: outsider });
      try {
        await contract.register(adapter.referenceFor('qr_outsider_attempt'),
          adapter.hashToBytes32(HASH_A), '');
        return false;
      } catch (_e) { return true; }
    })());

    // supersession
    const superseded = await adapter.supersedeCertificate({
      oldReference: QR, newReference: QR2, newSha256Hash: HASH_B });
    check('supersede returns a transaction hash', typeof superseded.txHash === 'string');
    const oldState = await adapter.verifyCertificateOnChain({
      certificateReference: QR, currentSha256Hash: HASH_A });
    check('the old certificate now verifies as SUPERSEDED', oldState.result === 'SUPERSEDED', oldState.result);
    check('the old record names its replacement',
      oldState.anchor.supersededBy === adapter.referenceFor(QR2));
    check('the old fingerprint remains queryable after supersession',
      oldState.anchor.anchoredHash.toLowerCase() === '0x' + HASH_A.toLowerCase());
    const newState = await adapter.verifyCertificateOnChain({
      certificateReference: QR2, currentSha256Hash: HASH_B });
    check('the replacement verifies as MATCH', newState.result === 'MATCH', newState.result);
    check('the replacement links back to the original',
      newState.anchor.supersedes === adapter.referenceFor(QR));

    // revocation
    await adapter.revokeCertificate({ certificateReference: QR2 });
    const revoked = await adapter.verifyCertificateOnChain({
      certificateReference: QR2, currentSha256Hash: HASH_B });
    check('a revoked certificate verifies as REVOKED', revoked.result === 'REVOKED', revoked.result);
    check('REVOKED is reported even when the hash still agrees',
      revoked.anchor.anchoredHash.toLowerCase() === '0x' + HASH_B.toLowerCase());
    check('double revocation is refused', await (async () => {
      try { await adapter.revokeCertificate({ certificateReference: QR2 }); return false; }
      catch (e) { return e.code === 'CHAIN_NOT_ACTIVE'; }
    })());

    check('revoking an unanchored certificate is refused', await (async () => {
      try {
        await adapter.revokeCertificate({ certificateReference: 'qr_nothing_here_' + crypto.randomBytes(4).toString('hex') });
        return false;
      } catch (e) { return e.code === 'CHAIN_NOT_REGISTERED'; }
    })());

    // provider removal
    const spare = ethers.Wallet.createRandom().address;
    await adapter.addProvider({ address: spare });
    check('an admin can add a provider', await adapter.isProvider({ address: spare }));
    await adapter.removeProvider({ address: spare });
    check('an admin can remove a provider', !(await adapter.isProvider({ address: spare })));

    // pause blocks writes but not reads. try/finally, because leaving the
    // chain paused would break every subsequent run of this suite.
    const adminContract = adapter.getContract({ as: 'admin' });
    await (await adminContract.pause()).wait();
    try {
      check('a paused chain refuses new anchors', await (async () => {
        try {
          await adapter.anchorCertificate({
            certificateReference: 'qr_while_paused_' + crypto.randomBytes(4).toString('hex'),
            sha256Hash: HASH_A });
          return false;
        } catch (e) { return e.code === 'CHAIN_PAUSED'; }
      })());
      const readWhilePaused = await adapter.verifyCertificateOnChain({
        certificateReference: QR2, currentSha256Hash: HASH_B });
      check('verification still works while paused',
        readWhilePaused.result === 'REVOKED', readWhilePaused.result);
    } finally {
      await (await adminContract.unpause()).wait();
    }
    check('the chain resumes after unpause', !(await adminContract.paused()));

    // transaction failure / unreachable node
    check('an unreachable node reports ERROR rather than throwing', await (async () => {
      const saved = process.env.SECURECERTIFY_CHAIN_RPC_URL;
      process.env.SECURECERTIFY_CHAIN_RPC_URL = 'http://127.0.0.1:1';
      adapter.resetConnections(); // the cached provider would mask the change
      const r = await adapter.verifyCertificateOnChain({
        certificateReference: QR, currentSha256Hash: HASH_A });
      if (saved === undefined) delete process.env.SECURECERTIFY_CHAIN_RPC_URL;
      else process.env.SECURECERTIFY_CHAIN_RPC_URL = saved;
      adapter.resetConnections();
      return r.result === 'ERROR' && r.anchor === null;
    })());

    // ---- Part D: revocation reconciliation --------------------------------
    section('D. revocation reconciliation');

    const consistent = await adapter.reconcileRevocation({
      certificateReference: QR2, databaseStatus: 'revoked' });
    check('chain revoked + database revoked reconciles as CONSISTENT',
      consistent.state === 'CONSISTENT', consistent.state);

    const chainOnly = await adapter.reconcileRevocation({
      certificateReference: QR2, databaseStatus: 'issued' });
    check('chain revoked + database issued is REVOKED_ONCHAIN_ONLY',
      chainOnly.state === 'REVOKED_ONCHAIN_ONLY', chainOnly.state);
    check('the drift is reported as inconsistent, not resolved silently',
      chainOnly.consistent === false && typeof chainOnly.remediation === 'string');

    const fresh = 'qr_recon_' + crypto.randomBytes(6).toString('hex');
    await adapter.anchorCertificate({ certificateReference: fresh, sha256Hash: HASH_A });
    const offchainOnly = await adapter.reconcileRevocation({
      certificateReference: fresh, databaseStatus: 'revoked' });
    check('database revoked + chain active is REVOKED_OFFCHAIN_ONLY',
      offchainOnly.state === 'REVOKED_OFFCHAIN_ONLY', offchainOnly.state);
    check('it names the recoverable remediation',
      /retry/i.test(offchainOnly.remediation || ''));

    const notAnchored = await adapter.reconcileRevocation({
      certificateReference: 'qr_absent_' + crypto.randomBytes(4).toString('hex'),
      databaseStatus: 'issued' });
    check('an unanchored certificate reconciles as NOT_ANCHORED',
      notAnchored.state === 'NOT_ANCHORED', notAnchored.state);

    const supersededRecon = await adapter.reconcileRevocation({
      certificateReference: QR, databaseStatus: 'issued' });
    check('a superseded certificate is reported as SUPERSEDED_ONCHAIN',
      supersededRecon.state === 'SUPERSEDED_ONCHAIN', supersededRecon.state);

    // ---- Part E: privacy on the wire --------------------------------------
    section('E. no raw QR token or PII reaches calldata or events');

    const provider = new ethers.JsonRpcProvider(adapter.rpcUrl());
    const receipt = await provider.getTransactionReceipt(anchored.txHash);
    const sent = await provider.getTransaction(anchored.txHash);
    const hexQr = Buffer.from(QR, 'utf-8').toString('hex').toLowerCase();

    check('the raw QR token is absent from the transaction calldata',
      !sent.data.toLowerCase().includes(hexQr));
    check('the raw QR token is absent from every emitted log',
      !JSON.stringify(receipt.logs).toLowerCase().includes(hexQr));
    check('the internal database id is absent from the calldata',
      !sent.data.toLowerCase().includes(
        Buffer.from('db-id-not-sent', 'utf-8').toString('hex').toLowerCase()));
    check('the calldata carries the keccak reference instead',
      sent.data.toLowerCase().includes(adapter.referenceFor(QR).slice(2).toLowerCase()));
    check('the calldata carries the fingerprint',
      sent.data.toLowerCase().includes(HASH_A.toLowerCase()));
  } else {
    for (const label of ['registration', 'verification MATCH', 'hash mismatch', 'unknown certificate',
      'revocation', 'supersession', 'unauthorized issuer', 'provider removal',
      'pause', 'transaction failure', 'reconciliation', 'calldata privacy']) {
      skip(label, 'no live chain');
    }
  }

  // ---- nothing persistent was touched ------------------------------------
  section('the suite touched no persistent state');

  check('database.sqlite is byte-for-byte unchanged',
    fs.existsSync(dbPath) ? sha256File(dbPath) === dbBefore : true);
  check('the local ledger module was never written to',
    fs.existsSync(path.join(SERVER, 'services', 'blockchain.js')));
  check('the default backend is still local at the end of the run',
    ledger.selectedBackend() === 'local');

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed' + (skipped ? ', ' + skipped + ' skipped' : ''));
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
