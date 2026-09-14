import { Certificate } from '../models/index.js';
import { selectedBackend, usingEthereum, reconcileRevocation } from './ledger.js';
import { supersedeLocal } from './lifecycle.js';

const CHAIN_STATUS = {
  ANCHORED: 'anchored',
  REVOKED: 'revoked',
  SUPERSEDED: 'superseded',
  REVOKE_PENDING: 'revoke_pending',
};

async function syncRevocationToChain(certificate) {
  const base = {
    certificateId: certificate?.id || null,
backend: selectedBackend(),
    attempted: false,
    synced: false,
    txHash: null,
    error: null,
  };

  if (!usingEthereum()) {
    return { ...base, reason: 'local backend records revocation in the database only' };
  }
  if (!certificate?.qr_token) {
    return { ...base, reason: 'certificate has no verification reference to revoke on-chain' };
  }
  if (!certificate.blockchain_status) {
    return { ...base, reason: 'certificate was never anchored on-chain' };
  }
  if (certificate.blockchain_status === CHAIN_STATUS.REVOKED) {
    return { ...base, attempted: false, synced: true, reason: 'already revoked on-chain' };
  }

  const adapter = await import('./chainAdapter.js');
  try {
    const result = await adapter.revokeCertificate({ certificateReference: certificate.qr_token });
    await Certificate.updateOne(
      { id: certificate.id },
      { $set: { blockchain_status: CHAIN_STATUS.REVOKED, blockchain_tx_hash: result.txHash } }
    );
    return { ...base, attempted: true, synced: true, txHash: result.txHash };
  } catch (err) {
    try {
      await Certificate.updateOne(
        { id: certificate.id },
        { $set: { blockchain_status: CHAIN_STATUS.REVOKE_PENDING } }
      );
    } catch (_writeErr) {
      // The database's `status` field still governs access.
    }
    console.error('Chain revocation failed for certificate %s: %s', certificate.id, err.message);
    return {
      ...base,
      attempted: true,
      synced: false,
      error: { code: err.code || 'CHAIN_ERROR', message: err.message },
      remediation: 'The certificate IS revoked in the application. The on-chain '
        + 'anchor is stale; retry the chain revocation.',
    };
  }
}

async function retryRevocationSync(certificate) {
  if (!usingEthereum()) {
    return { synced: false, backend: selectedBackend(), reason: 'local backend' };
  }
  const adapter = await import('./chainAdapter.js');

  const state = await adapter.reconcileRevocation({
    certificateReference: certificate.qr_token,
    databaseStatus: certificate.status,
  });

  if (state.state === 'CONSISTENT' || state.chainStatus === 'REVOKED') {
    await Certificate.updateOne(
      { id: certificate.id },
      { $set: { blockchain_status: CHAIN_STATUS.REVOKED } }
    );
    return { synced: true, alreadyRevoked: true, reconciliation: state };
  }
  if (state.state === 'NOT_ANCHORED') {
    return { synced: false, reason: 'not anchored on-chain', reconciliation: state };
  }

  const result = await syncRevocationToChain({ ...certificate, blockchain_status: CHAIN_STATUS.ANCHORED });
  return { ...result, reconciliation: state };
}

// Supersedes `oldCertificate` with `newCertificate`.
//
// The database is written FIRST and never rolled back — exactly like
// revocation (see syncRevocationToChain above) — so supersession is always
// real in the application, on whatever backend the deployment runs. What
// varies is the mirror:
//
//   * local backend  — nothing to mirror; the linkage + audit trail written by
//                      supersedeLocal IS the supersession.
//   * ethereum       — the chain write is attempted afterwards; if it fails,
//                      the application still reports the supersession while
//                      the blockchain report says the anchor is stale.
//
// This replaced the previous on-chain-only behaviour, which refused to
// supersede at all when the Ethereum backend was not configured
// (CHAIN_BACKEND_REQUIRED) — a limitation that had no justification on the
// default deployment.
async function supersedeCertificate({ oldCertificate, newCertificate, newSha256Hash, actor = null }) {
  const local = await supersedeLocal({ oldCertificate, newCertificate, actor });

  if (!usingEthereum()) {
    return {
      ...local,
      blockchain: {
        backend: selectedBackend(),
        attempted: false,
        synced: false,
        txHash: null,
        error: null,
        reason: 'local backend records supersession in the database only',
      },
    };
  }

  if (!oldCertificate?.qr_token || !newCertificate?.qr_token) {
    return {
      ...local,
      backend: selectedBackend(),
      blockchain: {
        backend: selectedBackend(),
        attempted: false,
        synced: false,
        txHash: null,
        error: null,
        reason: 'a certificate lacks a verification reference, so the chain was not updated',
      },
    };
  }

  const adapter = await import('./chainAdapter.js');
  try {
    const result = await adapter.supersedeCertificate({
      oldReference: oldCertificate.qr_token,
      newReference: newCertificate.qr_token,
      newSha256Hash,
    });

    await Certificate.updateOne(
      { id: oldCertificate.id },
      { $set: { blockchain_status: CHAIN_STATUS.SUPERSEDED, blockchain_tx_hash: result.txHash } }
    );
    await Certificate.updateOne(
      { id: newCertificate.id },
      {
        $set: {
          blockchain_status: CHAIN_STATUS.ANCHORED,
          blockchain_tx_hash: result.txHash,
          blockchain_anchored_at: new Date().toISOString(),
          blockchain_reference: newCertificate.qr_token,
        },
      }
    );

    return {
      ...local,
      backend: 'ethereum',
      txHash: result.txHash,
      blockchain: {
        backend: 'ethereum',
        attempted: true,
        synced: true,
        txHash: result.txHash,
        error: null,
      },
    };
  } catch (err) {
    console.error('Chain supersession failed for certificate %s: %s', oldCertificate.id, err.message);
    return {
      ...local,
      backend: selectedBackend(),
      blockchain: {
        backend: selectedBackend(),
        attempted: true,
        synced: false,
        txHash: null,
        error: { code: err.code || 'CHAIN_ERROR', message: err.message },
        remediation: 'The certificate IS superseded in the application. The on-chain anchor is stale; re-run supersession against the chain once connectivity is restored.',
      },
    };
  }
}

async function reconcile(certificate) {
  return reconcileRevocation({
    certificateReference: certificate?.qr_token,
    databaseStatus: certificate?.status,
  });
}

export { CHAIN_STATUS, syncRevocationToChain, retryRevocationSync, supersedeCertificate, reconcile };