import * as localLedger from './blockchain.js';

const BACKENDS = { LOCAL: 'local', ETHEREUM: 'ethereum' };

class LedgerConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'LedgerConfigError';
    this.code = 'CHAIN_BACKEND_INVALID';
  }
}

function selectedBackend() {
  const raw = String(process.env.SECURECERTIFY_LEDGER_BACKEND || '').trim().toLowerCase();
  if (raw === '') return BACKENDS.LOCAL;
  if (raw === BACKENDS.ETHEREUM) return BACKENDS.ETHEREUM;
  if (raw === BACKENDS.LOCAL) return BACKENDS.LOCAL;
  throw new LedgerConfigError(
    `SECURECERTIFY_LEDGER_BACKEND is set to an unrecognised value. `
    + `Expected "${BACKENDS.LOCAL}" or "${BACKENDS.ETHEREUM}".`);
}

function usingEthereum() {
  return selectedBackend() === BACKENDS.ETHEREUM;
}

function chainAdapter() {
  return import('./chainAdapter.js');
}

async function describeBackend() {
  let backend;
  try {
    backend = selectedBackend();
  } catch (err) {
    return {
      backend: String(process.env.SECURECERTIFY_LEDGER_BACKEND || '').trim().toLowerCase(),
      available: false,
      reason: 'not a recognised backend; expected "local" or "ethereum"',
      code: err.code,
    };
  }
  if (backend === BACKENDS.LOCAL) {
    return { backend, available: true, reason: null };
  }
  let adapter;
  try {
    adapter = await chainAdapter();
  } catch (err) {
    return { backend, available: false, reason: 'chainAdapter could not be loaded' };
  }
  const available = await adapter.isAvailable();
  return {
    backend,
    available,
    network: adapter.networkName(),
    rpcUrl: adapter.rpcUrl(),
    reason: available ? null : 'ethers missing or no deployment record found',
  };
}

async function anchorCertificate(args) {
  if (usingEthereum()) {
    const adapter = await chainAdapter();
    const result = await adapter.anchorCertificate(args);
    return { ...result, backend: BACKENDS.ETHEREUM };
  }
  const result = await localLedger.anchorCertificate(args);
  return { ...result, backend: BACKENDS.LOCAL };
}

async function verifyCertificateOnChain(args) {
  if (usingEthereum()) {
    const adapter = await chainAdapter();
    const result = await adapter.verifyCertificateOnChain(args);
    return { ...result, backend: BACKENDS.ETHEREUM };
  }
  const result = await localLedger.verifyCertificateOnChain(args);
  return { ...result, backend: BACKENDS.LOCAL };
}

async function reconcileRevocation(args) {
  if (usingEthereum()) {
    const adapter = await chainAdapter();
    return { ...(await adapter.reconcileRevocation(args)), backend: BACKENDS.ETHEREUM };
  }
  return {
    state: 'NOT_SUPPORTED',
    backend: BACKENDS.LOCAL,
    consistent: null,
    reason: 'The local hash-linked ledger does not record revocation; '
      + 'certificates.status is the only revocation state in this configuration.',
  };
}

const verifyLedgerIntegrity = localLedger.verifyLedgerIntegrity;
const getActiveAnchor = localLedger.getActiveAnchor;

export {
  BACKENDS,
  LedgerConfigError,
  selectedBackend,
  usingEthereum,
  describeBackend,
  anchorCertificate,
  verifyCertificateOnChain,
  reconcileRevocation,
  verifyLedgerIntegrity,
  getActiveAnchor,
};