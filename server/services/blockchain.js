import crypto from 'crypto';
import { CertificateBlockchainLedger } from '../models/index.js';

function computeBlockHash({ index, timestamp, certificateId, certificateReference, sha256Hash, previousBlockHash }) {
  const payload = JSON.stringify({
    index,
    timestamp,
    certificateId,
    certificateReference,
    sha256Hash,
    previousBlockHash: previousBlockHash || null,
  });
  return crypto.createHash('sha256').update(payload).digest('hex');
}

async function getLatestBlock() {
  const rows = await CertificateBlockchainLedger.find()
    .sort({ block_index: -1 })
    .limit(1)
    .lean();
  return rows[0] || null;
}

async function getActiveAnchor(certificateId) {
  const rows = await CertificateBlockchainLedger.find({ certificate_id: certificateId, active: 1 })
    .sort({ block_index: -1 })
    .limit(1)
    .lean();
  return rows[0] || null;
}

async function verifyLedgerIntegrity() {
  const rows = await CertificateBlockchainLedger.find().sort({ block_index: 1 }).lean();
  let previousBlockHash = null;
  for (const row of rows) {
    const expectedHash = computeBlockHash({
      index: row.block_index,
      timestamp: row.anchored_at,
      certificateId: row.certificate_id,
      certificateReference: row.certificate_reference,
      sha256Hash: row.sha256_hash,
      previousBlockHash: row.previous_block_hash,
    });
    if (expectedHash !== row.block_hash) {
      return { valid: false, brokenAtIndex: row.block_index, reason: 'block_hash_mismatch' };
    }
    if ((row.previous_block_hash || null) !== (previousBlockHash || null)) {
      return { valid: false, brokenAtIndex: row.block_index, reason: 'chain_link_broken' };
    }
    previousBlockHash = row.block_hash;
  }
  return { valid: true };
}

async function anchorCertificateSerialized({ certificateId, certificateReference, sha256Hash }) {
  if (!certificateId || !certificateReference || !sha256Hash) {
    throw new Error('certificateId, certificateReference, and sha256Hash are all required to anchor');
  }

  const existing = await getActiveAnchor(certificateId);
  if (existing) {
    if (existing.sha256_hash === sha256Hash) {
      return { txHash: existing.block_hash, anchoredAt: existing.anchored_at, created: false };
    }
    const err = new Error('This certificate already has a blockchain anchor with a different fingerprint');
    err.code = 'ANCHOR_CONFLICT';
    throw err;
  }

  const latest = await getLatestBlock();
  const nextIndex = (latest?.block_index || 0) + 1;
  const timestamp = new Date().toISOString();
  const previousBlockHash = latest?.block_hash || null;

  const blockHash = computeBlockHash({
    index: nextIndex,
    timestamp,
    certificateId,
    certificateReference,
    sha256Hash,
    previousBlockHash,
  });

  await CertificateBlockchainLedger.create({
    block_index: nextIndex,
    certificate_id: certificateId,
    certificate_reference: certificateReference,
    sha256_hash: sha256Hash,
    anchored_at: timestamp,
    previous_block_hash: previousBlockHash,
    block_hash: blockHash,
    active: 1,
  });

  return { txHash: blockHash, anchoredAt: timestamp, created: true };
}

let anchorQueue = Promise.resolve();
function anchorCertificate(args) {
  const result = anchorQueue.then(() => anchorCertificateSerialized(args));
  anchorQueue = result.then(
    () => undefined,
    () => undefined
  );
  return result;
}

async function verifyCertificateOnChain({ certificateId, currentSha256Hash }) {
  const integrity = await verifyLedgerIntegrity();
  if (!integrity.valid) {
    return { result: 'ERROR', reason: 'Blockchain ledger integrity check failed', anchor: null };
  }

  const anchor = await getActiveAnchor(certificateId);
  if (!anchor) {
    return { result: 'NOT_ANCHORED', anchor: null };
  }

  if (!currentSha256Hash) {
    return { result: 'ERROR', reason: 'No current certificate fingerprint available to compare', anchor: null };
  }

  const result = anchor.sha256_hash.toLowerCase() === currentSha256Hash.toLowerCase() ? 'MATCH' : 'MISMATCH';
  return {
    result,
    anchor: {
      txHash: anchor.block_hash,
      anchoredAt: anchor.anchored_at,
      anchoredHash: anchor.sha256_hash,
      certificateReference: anchor.certificate_reference,
    },
  };
}

export { anchorCertificate, verifyCertificateOnChain, verifyLedgerIntegrity, getActiveAnchor };