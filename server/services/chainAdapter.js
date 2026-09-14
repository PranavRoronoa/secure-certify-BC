// Ethereum adapter for the CertificateRegistry contract (Phase 4C).
//
// A SECOND implementation of the anchoring boundary, deliberately kept beside
// server/blockchain.cjs rather than replacing it. Both expose the same two
// functions the application calls - anchorCertificate() and
// verifyCertificateOnChain() - so `server/ledger.cjs` can select between them
// by configuration and the choice is reversible by changing one variable.
//
// DEFAULT IS THE LOCAL LEDGER. Nothing here runs unless
// SECURECERTIFY_LEDGER_BACKEND=ethereum is set explicitly.
//
// WHAT NEVER LEAVES THIS PROCESS
// ------------------------------
//   * the raw QR token. The contract is keyed on keccak256(qr_token), computed
//     here. Possession of the token authorises public verification, so putting
//     it on a public chain would hand that authority to every reader.
//   * the certificate file, or any byte of it.
//   * student names, UIDs, emails, provider identity beyond an issuer address.
//   * the internal database id.
//
// WHAT THIS IS NOT
// ----------------
// Not the integrity check. SHA-256 is computed server-side from the bytes on
// disk by server/fileAccess.cjs, exactly as before; this adapter only compares
// a hash it is handed against the one an issuer committed to. It never reads a
// file and never re-derives a fingerprint.
//
// Not the authorization layer. Who may view, share or download stays in
// authorize.cjs and grants.cjs. On-chain roles cover issuance only.

import fs from 'fs';
import path from 'path';

const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..');
const DEPLOYMENTS_DIR = path.join(REPO_ROOT, 'blockchain', 'deployments');

// Hardhat Network's published development mnemonic. This is a documented
// constant, not a secret: it controls throwaway accounts on a local chain that
// exists only while `hardhat node` is running, and it is deliberately NOT read
// from .env so nobody can mistake a real key for a development one.
const HARDHAT_TEST_MNEMONIC =
  'test test test test test test test test test test test junk';

const DEFAULT_RPC_URL = 'http://127.0.0.1:8545';
const DEFAULT_NETWORK = 'localhost';

// How long a state-changing transaction may take before the caller is told it
// did not land. Mirrors the bounded-child reasoning in mlInference.cjs: an
// unbounded wait on an unreachable node is a hung request.
const TX_TIMEOUT_MS = 30 * 1000;

// Contract Status enum, mirrored. Keep in lockstep with the .sol file.
const STATUS = { 0: 'NONE', 1: 'ACTIVE', 2: 'REVOKED', 3: 'SUPERSEDED' };

class ChainAdapterError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'ChainAdapterError';
    this.code = code || 'CHAIN_ERROR';
  }
}

// --- configuration ---------------------------------------------------------

function networkName() {
  return process.env.SECURECERTIFY_CHAIN_NETWORK || DEFAULT_NETWORK;
}

function rpcUrl() {
  return process.env.SECURECERTIFY_CHAIN_RPC_URL || DEFAULT_RPC_URL;
}

function deploymentPath() {
  return path.join(DEPLOYMENTS_DIR, `${networkName()}.json`);
}

/** The deployment record written by blockchain/scripts/deploy-local.js. */
function loadDeployment() {
  const file = deploymentPath();
  if (!fs.existsSync(file)) {
    throw new ChainAdapterError(
      `No deployment found at ${path.relative(REPO_ROOT, file)}. `
      + 'Run: cd blockchain && npx hardhat node   (then) npx hardhat run scripts/deploy-local.js --network localhost',
      'CHAIN_NOT_DEPLOYED'
    );
  }
  let record;
  try {
    record = JSON.parse(fs.readFileSync(file, 'utf-8'));
  } catch (err) {
    throw new ChainAdapterError('Deployment record is not valid JSON', 'CHAIN_NOT_DEPLOYED');
  }
  if (!record.address || !Array.isArray(record.abi)) {
    throw new ChainAdapterError('Deployment record is missing an address or ABI', 'CHAIN_NOT_DEPLOYED');
  }
  return record;
}

/** True when the adapter could run: ethers importable and a deployment present. */
async function isAvailable() {
  try {
    await import('ethers');
  } catch (_err) {
    return false;
  }
  return fs.existsSync(deploymentPath());
}

// --- ethers plumbing -------------------------------------------------------

// Lazily imported so the application starts, and the local-ledger path keeps
// working, on an install where ethers is absent.
async function loadEthers() {
  try {
    return await import('ethers');
  } catch (_err) {
    throw new ChainAdapterError(
      'ethers is not installed; the Ethereum adapter cannot run.', 'CHAIN_UNAVAILABLE');
  }
}

// One provider and one signer per (endpoint, account), cached.
//
// Not an optimisation - a correctness fix. Building a fresh JsonRpcProvider and
// wallet on every call gives the SAME Ethereum account several independent
// views of its own nonce, and two transactions sent close together then reuse
// a nonce: "Nonce too low. Expected 17 but got 16". Every send from one
// address has to go through one signer so the nonce advances in a single
// place.
const _providers = new Map();
const _signers = new Map();

async function sharedProvider(chainId) {
  const { ethers } = await loadEthers();
  const url = rpcUrl();
  const key = `${url}#${chainId || 'auto'}`;
  if (!_providers.has(key)) {
    // staticNetwork, and a chain id taken from the deployment record.
    //
    // Without it ethers auto-detects the network on construction, and against
    // an unreachable endpoint that detection retries on a background timer
    // and surfaces as an UNHANDLED REJECTION that terminates the process -
    // a node being down must degrade a request, never kill the API. Pinning
    // the network also removes a round-trip from every call.
    const options = chainId
      ? { staticNetwork: ethers.Network.from(Number(chainId)) }
      : { staticNetwork: true };
    const created = new ethers.JsonRpcProvider(url, undefined, options);
    // A provider emits background errors - a dead endpoint, a dropped socket -
    // and an EventEmitter with no error listener throws them as uncaught
    // exceptions. Every call here already reports failure through its own
    // return value, so background noise is absorbed rather than allowed to
    // terminate the API process.
    created.on('error', () => {});
    _providers.set(key, created);
  }
  return _providers.get(key);
}

/**
 * A signer for one of the local development accounts.
 *
 * Derived from the published Hardhat mnemonic by index. No private key is
 * stored, read from configuration, or logged anywhere. On a real network this
 * function is where a properly managed key would be injected - and it would
 * refuse to fall back to this mnemonic, which is why the network guard below
 * exists.
 */
async function devSigner(index, provider) {
  const { ethers } = await loadEthers();
  const network = networkName();
  if (network !== 'localhost' && network !== 'hardhat') {
    throw new ChainAdapterError(
      `Refusing to derive a development key for network "${network}". `
      + 'Phase 4C is local-only; a real network needs a real key-management path.',
      'CHAIN_NETWORK_REFUSED'
    );
  }
  const key = `${rpcUrl()}#${index}`;
  if (!_signers.has(key)) {
    const wallet = ethers.HDNodeWallet.fromPhrase(
      HARDHAT_TEST_MNEMONIC, undefined, `m/44'/60'/0'/0/${index}`);
    // NonceManager, not the bare wallet. A plain signer resolves its nonce by
    // asking the node on every send, so two transactions submitted before the
    // first is mined both read the same value and the second is rejected with
    // "nonce has already been used". NonceManager keeps the counter locally and
    // hands out each value once, which is what makes back-to-back writes -
    // supersede immediately followed by revoke - work.
    _signers.set(key, new ethers.NonceManager(wallet.connect(provider)));
  }
  return _signers.get(key);
}

/** Drop cached providers/signers - used when the RPC endpoint changes. */
function resetConnections() {
  for (const provider of _providers.values()) {
    // Stops the poller. A discarded-but-still-polling provider keeps hitting a
    // dead endpoint forever and holds the process open.
    try { provider.destroy(); } catch (_err) { /* already gone */ }
  }
  _providers.clear();
  _signers.clear();
  // The queues are keyed by endpoint; a changed endpoint makes them stale.
  _writeQueues.clear();
}

/**
 * @param {object} [options]
 * @param {'admin'|'provider'|'none'} [options.as] which development identity to sign as.
 * @param {object} [options.runner] an explicit ethers signer/provider (used by tests).
 */
async function getContract(options = {}) {
  const { ethers } = await loadEthers();
  const deployment = options.deployment || loadDeployment();

  let runner = options.runner;
  if (!runner) {
    const provider = await sharedProvider(deployment.chainId);
    const as = options.as || 'none';
    if (as === 'admin') runner = await devSigner(deployment.adminAccountIndex ?? 0, provider);
    else if (as === 'provider') runner = await devSigner(deployment.providerAccountIndex ?? 1, provider);
    else runner = provider;
  }

  return new ethers.Contract(deployment.address, deployment.abi, runner);
}

/** keccak256(qr_token). The ONLY form of the token that ever reaches a chain. */
async function referenceFor(qrToken) {
  const { ethers } = await loadEthers();
  if (typeof qrToken !== 'string' || qrToken.length === 0) {
    throw new ChainAdapterError('A certificate reference (qr_token) is required', 'CHAIN_BAD_INPUT');
  }
  return ethers.keccak256(ethers.toUtf8Bytes(qrToken));
}

/** A hex SHA-256 digest as bytes32. */
function hashToBytes32(sha256Hash) {
  if (typeof sha256Hash !== 'string' || !/^[0-9a-fA-F]{64}$/.test(sha256Hash.replace(/^0x/, ''))) {
    throw new ChainAdapterError('A 64-character hex SHA-256 fingerprint is required', 'CHAIN_BAD_INPUT');
  }
  return `0x${sha256Hash.replace(/^0x/, '').toLowerCase()}`;
}

/**
 * Confirm the node answers before handing it a transaction.
 *
 * A cheap round-trip, and it exists for a specific reason: ethers' transaction
 * pipeline (gas estimation, nonce resolution inside NonceManager) fires several
 * internal promises, and against an unreachable endpoint at least one rejects
 * without an observer - which Node reports as an UNHANDLED REJECTION and uses
 * to terminate the process. A blockchain node being down must degrade one
 * request, never kill the API.
 *
 * It also turns a 30-second timeout into an immediate, accurate error.
 */
async function assertReachable(deployment) {
  const provider = await sharedProvider(deployment && deployment.chainId);
  try {
    await provider.getBlockNumber();
  } catch (err) {
    throw new ChainAdapterError(
      `The blockchain node at ${rpcUrl()} is not reachable`, 'CHAIN_UNREACHABLE');
  }
}

// One in-flight transaction at a time per signing account.
//
// NonceManager hands out 253, 254, 255 to three concurrent sends, which is
// correct bookkeeping and still fails here: this node mines each transaction as
// it arrives and will not hold one whose nonce runs ahead of the chain -
// "Nonce too high. Expected nonce to be 253 but got 254. Note that transactions
// can't be queued when automining." Two people anchoring at the same moment is
// ordinary load, and it surfaced as an unattributable 500 for all but one of
// them.
//
// So writes from one account queue behind each other. Reads are untouched and
// stay fully concurrent; only the submit-and-await-receipt window is
// serialised, and only per account, so the admin and provider identities still
// proceed in parallel. This is a correctness constraint of the node, not a
// throughput choice - a transaction that cannot be queued has to wait for its
// predecessor to be mined.
const _writeQueues = new Map();

function serialiseWrite(key, task) {
  const previous = _writeQueues.get(key) || Promise.resolve();
  // Chained on settle, not on success: one failed write must not wedge the
  // queue for every write after it.
  const next = previous.then(task, task);
  _writeQueues.set(key, next.then(() => {}, () => {}));
  return next;
}

/** Which development account signs for a given identity. */
function signerIndexFor(as, deployment) {
  const d = deployment || loadDeployment();
  if (as === 'admin') return d.adminAccountIndex ?? 0;
  return d.providerAccountIndex ?? 1;
}

/**
 * Re-read this signer's nonce from the node.
 *
 * NonceManager counts locally and increments the moment a transaction is
 * SUBMITTED, not when it is mined. A submission the node rejects - a paused
 * registry, a duplicate registration, a caller without the role - therefore
 * leaves the local counter one ahead of the chain forever, and every later
 * write from that identity is refused with "Nonce too high. Expected nonce to
 * be 253 but got 254." One rejected transaction permanently disabled anchoring
 * and revocation for that account until the process restarted, and the second
 * failure looked nothing like the first, so the cause was invisible from the
 * symptom.
 *
 * Resetting on failure costs one nonce lookup on the next write and confines
 * the damage to the transaction that actually failed. Best-effort by design:
 * this runs while another error is already being reported and must not replace
 * it with one of its own.
 */
function resetSignerNonce(as, deployment) {
  try {
    const signer = _signers.get(`${rpcUrl()}#${signerIndexFor(as, deployment)}`);
    if (signer && typeof signer.reset === 'function') signer.reset();
  } catch (_err) { /* the next write will resolve its own nonce */ }
}

/**
 * Submit one transaction and wait for its receipt, bounded and serialised.
 *
 * Takes a FUNCTION rather than a promise: the send must happen inside the queue,
 * because a promise handed in has already claimed its nonce.
 */
async function sendTx(start, label, as, deployment) {
  return serialiseWrite(`${rpcUrl()}#${as || 'provider'}`, async () => {
    let timer;
    const timeout = new Promise((_resolve, reject) => {
      timer = setTimeout(() => {
        reject(new ChainAdapterError(`${label} did not confirm within ${TX_TIMEOUT_MS}ms`, 'CHAIN_TX_TIMEOUT'));
      }, TX_TIMEOUT_MS);
    });
    try {
      const tx = await Promise.race([Promise.resolve().then(start), timeout]);
      const receipt = await Promise.race([tx.wait(), timeout]);
      return {
        txHash: receipt.hash,
        blockNumber: receipt.blockNumber,
        status: receipt.status,
      };
    } catch (err) {
      resetSignerNonce(as, deployment);
      throw err;
    } finally {
      clearTimeout(timer);
    }
  });
}

// Contract custom errors carry names ethers surfaces; map the ones a caller
// can act on so the application never has to string-match a revert reason.
/**
 * Pull a contract custom-error name out of whatever shape the stack produced.
 *
 * ethers decodes a custom error into `errorName`/`revert.name` for read calls,
 * but a write that reverts during gas estimation comes back from Hardhat as
 * "execution reverted (unknown custom error)" with the real name buried in
 * `info.error.message`. Relying on the decoded field alone silently
 * misclassifies every failed transaction as a generic failure, which is how a
 * paused chain and a genuine bug end up looking identical to the caller.
 */
function contractErrorName(err) {
  if (err?.errorName) return err.errorName;
  if (err?.revert?.name) return err.revert.name;
  const haystacks = [
    err?.info?.error?.message,
    err?.info?.error?.data?.message,
    err?.shortMessage,
    err?.message,
  ];
  for (const text of haystacks) {
    if (typeof text !== 'string') continue;
    const match = text.match(/custom error '([A-Za-z0-9_]+)\(/);
    if (match) return match[1];
  }
  return null;
}

function normaliseError(err, fallbackCode) {
  const name = contractErrorName(err);
  const mapped = {
    AlreadyRegistered: 'CHAIN_ALREADY_REGISTERED',
    NotRegistered: 'CHAIN_NOT_REGISTERED',
    NotActive: 'CHAIN_NOT_ACTIVE',
    NotAuthorizedForCertificate: 'CHAIN_NOT_AUTHORIZED',
    AccessControlUnauthorizedAccount: 'CHAIN_NOT_AUTHORIZED',
    EnforcedPause: 'CHAIN_PAUSED',
    ZeroReference: 'CHAIN_BAD_INPUT',
    ZeroHash: 'CHAIN_BAD_INPUT',
    ZeroAddress: 'CHAIN_BAD_INPUT',
    SameReference: 'CHAIN_BAD_INPUT',
  }[name];
  if (err instanceof ChainAdapterError) return err;
  const wrapped = new ChainAdapterError(
    name
      ? `Contract rejected the call: ${name}`
      : (err?.shortMessage || err?.message || 'Chain call failed'),
    mapped || fallbackCode || 'CHAIN_ERROR'
  );
  wrapped.contractError = name || null;
  return wrapped;
}

// --- the anchoring boundary ------------------------------------------------

/**
 * Anchor a certificate's fingerprint on-chain.
 *
 * Signature-compatible with blockchain.cjs#anchorCertificate. `certificateId`
 * is accepted for call-site compatibility and is deliberately NOT sent on-chain
 * - it is an internal database identifier with no business being public.
 *
 * Idempotent in the same way the local ledger is: re-anchoring the same
 * fingerprint returns the existing record rather than reverting, and anchoring
 * a DIFFERENT fingerprint for a reference that already exists surfaces as
 * ANCHOR_CONFLICT so a genuinely suspicious state is never swallowed.
 */
async function anchorCertificate({ certificateId, certificateReference, sha256Hash, cid = '', options = {} } = {}) {
  if (!certificateReference || !sha256Hash) {
    throw new ChainAdapterError(
      'certificateReference and sha256Hash are required to anchor', 'CHAIN_BAD_INPUT');
  }
  const certRef = await referenceFor(certificateReference);
  const hash = hashToBytes32(sha256Hash);

  await assertReachable(options.deployment);
  const readOnly = await getContract({ ...options, as: 'none' });
  const existing = await readOnly.verify(certRef);
  const existingStatus = STATUS[Number(existing.status)];

  if (existingStatus !== 'NONE') {
    if (existing.sha256Hash.toLowerCase() === hash && existingStatus === 'ACTIVE') {
      return {
        txHash: null,
        anchoredAt: new Date(Number(existing.issuedAt) * 1000).toISOString(),
        created: false,
        backend: 'ethereum',
        certRef,
      };
    }
    const err = new ChainAdapterError(
      'This certificate already has a blockchain anchor with a different fingerprint or state',
      'ANCHOR_CONFLICT');
    err.chainStatus = existingStatus;
    throw err;
  }

  await assertReachable(options.deployment);
  const contract = await getContract({ ...options, as: 'provider' });
  let receipt;
  try {
    receipt = await sendTx(
      () => contract.register(certRef, hash, cid || ''), 'register', 'provider', options.deployment);
  } catch (err) {
    throw normaliseError(err, 'CHAIN_TX_FAILED');
  }

  const after = await readOnly.verify(certRef);
  return {
    txHash: receipt.txHash,
    anchoredAt: new Date(Number(after.issuedAt) * 1000).toISOString(),
    created: true,
    backend: 'ethereum',
    certRef,
    blockNumber: receipt.blockNumber,
  };
}

/**
 * Compare a caller-supplied CURRENT fingerprint against the anchored record.
 *
 * Signature-compatible with blockchain.cjs#verifyCertificateOnChain, plus
 * `certificateReference` (the qr_token) which this backend needs and the local
 * one ignores.
 *
 * Result vocabulary is a superset of the local ledger's, because the contract
 * can express states the local ledger cannot:
 *
 *   NOT_ANCHORED  no on-chain record for this reference
 *   MATCH         active, and the fingerprint agrees
 *   MISMATCH      anchored, but the file no longer hashes to what was committed
 *   REVOKED       the issuer or an admin withdrew it on-chain
 *   SUPERSEDED    replaced; `supersededBy` names the replacement
 *   ERROR         the chain could not be reached or the input was unusable
 */
async function verifyCertificateOnChain({ certificateId, certificateReference, currentSha256Hash, options = {} } = {}) {
  let certRef;
  try {
    certRef = await referenceFor(certificateReference);
  } catch (err) {
    return { result: 'ERROR', reason: err.message, anchor: null, backend: 'ethereum' };
  }

  let record;
  try {
    record = await (await getContract({ ...options, as: 'none' })).verify(certRef);
  } catch (err) {
    const wrapped = normaliseError(err, 'CHAIN_UNREACHABLE');
    return { result: 'ERROR', reason: wrapped.message, code: wrapped.code, anchor: null, backend: 'ethereum' };
  }

  const status = STATUS[Number(record.status)];
  if (status === 'NONE') {
    return { result: 'NOT_ANCHORED', anchor: null, backend: 'ethereum' };
  }

  const anchor = {
    txHash: null, // the registration tx is in the event log, not in storage
    anchoredAt: new Date(Number(record.issuedAt) * 1000).toISOString(),
    updatedAt: new Date(Number(record.updatedAt) * 1000).toISOString(),
    anchoredHash: record.sha256Hash,
    issuer: record.issuer,
    cid: record.cid || null,
    chainStatus: status,
    supersededBy: record.supersededBy === `0x${'0'.repeat(64)}` ? null : record.supersededBy,
    supersedes: record.supersedes === `0x${'0'.repeat(64)}` ? null : record.supersedes,
    certRef,
  };

  if (status === 'REVOKED') return { result: 'REVOKED', anchor, backend: 'ethereum' };
  if (status === 'SUPERSEDED') return { result: 'SUPERSEDED', anchor, backend: 'ethereum' };

  if (!currentSha256Hash) {
    return { result: 'ERROR', reason: 'No current certificate fingerprint available to compare', anchor, backend: 'ethereum' };
  }

  const matches = record.sha256Hash.toLowerCase() === hashToBytes32(currentSha256Hash);
  return { result: matches ? 'MATCH' : 'MISMATCH', anchor, backend: 'ethereum' };
}

// --- lifecycle operations --------------------------------------------------

/** Withdraw a certificate on-chain. Issuer or admin only; the contract enforces it. */
async function revokeCertificate({ certificateReference, as = 'provider', options = {} } = {}) {
  const certRef = await referenceFor(certificateReference);
  try {
    await assertReachable(options.deployment);
    const receipt = await sendTx(
      async () => (await getContract({ ...options, as })).revoke(certRef), 'revoke', as, options.deployment);
    return { txHash: receipt.txHash, certRef, backend: 'ethereum', revoked: true };
  } catch (err) {
    throw normaliseError(err, 'CHAIN_TX_FAILED');
  }
}

/** Replace a certificate with a corrected one, atomically. */
async function supersedeCertificate({ oldReference, newReference, newSha256Hash, newCid = '', as = 'provider', options = {} } = {}) {
  const oldRef = await referenceFor(oldReference);
  const newRef = await referenceFor(newReference);
  const hash = hashToBytes32(newSha256Hash);
  try {
    await assertReachable(options.deployment);
    const receipt = await sendTx(
      async () => (await getContract({ ...options, as })).supersede(oldRef, newRef, hash, newCid || ''),
      'supersede', as, options.deployment);
    return { txHash: receipt.txHash, oldRef, newRef, backend: 'ethereum', superseded: true };
  } catch (err) {
    throw normaliseError(err, 'CHAIN_TX_FAILED');
  }
}

// --- provider registry -----------------------------------------------------

async function addProvider({ address, options = {} } = {}) {
  try {
    await assertReachable(options.deployment);
    const receipt = await sendTx(
      async () => (await getContract({ ...options, as: 'admin' })).addProvider(address),
      'addProvider', 'admin', options.deployment);
    return { txHash: receipt.txHash, address, backend: 'ethereum' };
  } catch (err) {
    throw normaliseError(err, 'CHAIN_TX_FAILED');
  }
}

async function removeProvider({ address, options = {} } = {}) {
  try {
    await assertReachable(options.deployment);
    const receipt = await sendTx(
      async () => (await getContract({ ...options, as: 'admin' })).removeProvider(address),
      'removeProvider', 'admin', options.deployment);
    return { txHash: receipt.txHash, address, backend: 'ethereum' };
  } catch (err) {
    throw normaliseError(err, 'CHAIN_TX_FAILED');
  }
}

async function isProvider({ address, options = {} } = {}) {
  return (await getContract({ ...options, as: 'none' })).isProvider(address);
}

// --- revocation reconciliation ---------------------------------------------

/**
 * Compare the application's revocation state with the chain's.
 *
 * ORDERING AND CONSISTENCY STRATEGY
 * ---------------------------------
 * The database is authoritative for application behaviour and is written
 * FIRST; the chain is an external anchor that follows. That ordering is chosen
 * deliberately:
 *
 *   * A revocation that reached the chain but not the database would leave the
 *     app still serving a withdrawn credential - the failure that actually
 *     harms someone.
 *   * A revocation that reached the database but not the chain leaves the app
 *     correct and the anchor stale, which is recoverable by retrying and is
 *     visible here.
 *
 * There is no distributed transaction between SQLite and a blockchain, and
 * pretending otherwise would be the bug. So drift is not prevented - it is
 * DETECTED and reported, never silently resolved in favour of whichever
 * source was read last.
 *
 * Returns one of:
 *   CONSISTENT              both agree
 *   NOT_ANCHORED            no on-chain record to compare against
 *   REVOKED_OFFCHAIN_ONLY   database revoked, chain still active - retry revoke
 *   REVOKED_ONCHAIN_ONLY    chain revoked, database not - investigate; the app
 *                           is still serving something the issuer withdrew
 *   SUPERSEDED_ONCHAIN      the chain has moved on to a replacement
 *   ERROR                   the chain could not be consulted
 */
async function reconcileRevocation({ certificateReference, databaseStatus, options = {} } = {}) {
  const dbRevoked = String(databaseStatus || '').toLowerCase() === 'revoked';

  // Reads the record directly rather than going through
  // verifyCertificateOnChain(). That function compares a fingerprint and
  // rightly treats a missing one as an error - but reconciliation is a
  // question about STATUS alone, and it has no file hash to offer. Routing it
  // through the hash path reported every healthy certificate as ERROR.
  let record;
  try {
    const certRef = await referenceFor(certificateReference);
    record = await (await getContract({ ...options, as: 'none' })).verify(certRef);
  } catch (err) {
    const wrapped = normaliseError(err, 'CHAIN_UNREACHABLE');
    return { state: 'ERROR', reason: wrapped.message, databaseRevoked: dbRevoked, chainStatus: null };
  }

  const chainStatus = STATUS[Number(record.status)];
  if (chainStatus === 'NONE') {
    return { state: 'NOT_ANCHORED', databaseRevoked: dbRevoked, chainStatus: 'NONE', consistent: !dbRevoked };
  }
  if (chainStatus === 'SUPERSEDED') {
    const zero = `0x${'0'.repeat(64)}`;
    return {
      state: 'SUPERSEDED_ONCHAIN', databaseRevoked: dbRevoked, chainStatus,
      supersededBy: record.supersededBy === zero ? null : record.supersededBy,
      consistent: false,
    };
  }

  const chainRevoked = chainStatus === 'REVOKED';
  if (dbRevoked === chainRevoked) {
    return { state: 'CONSISTENT', databaseRevoked: dbRevoked, chainStatus, consistent: true };
  }
  return {
    state: dbRevoked ? 'REVOKED_OFFCHAIN_ONLY' : 'REVOKED_ONCHAIN_ONLY',
    databaseRevoked: dbRevoked,
    chainStatus,
    consistent: false,
    remediation: dbRevoked
      ? 'Retry revokeCertificate(); the database is correct and the anchor is stale.'
      : 'The issuer withdrew this on-chain but the application still serves it. Investigate before relying on it.',
  };
}

export {
  contractErrorName,
  resetConnections,
  serialiseWrite,
  resetSignerNonce,
  assertReachable,
  anchorCertificate,
  verifyCertificateOnChain,
  revokeCertificate,
  supersedeCertificate,
  reconcileRevocation,
  addProvider,
  removeProvider,
  isProvider,
  isAvailable,
  loadDeployment,
  getContract,
  referenceFor,
  hashToBytes32,
  networkName,
  rpcUrl,
  ChainAdapterError,
  STATUS,
  TX_TIMEOUT_MS,
};
