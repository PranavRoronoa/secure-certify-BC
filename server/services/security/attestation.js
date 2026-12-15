/*
 * The unified workflow: hash → sign → register on chain → verify.
 */
import crypto from 'crypto';
import fs from 'fs';
import { Certificate, DocumentAttestation, IssuerKey, Profile, UserRole } from '../../models/index.js';
import { computeFileHash, computeIntegrityResult, resolveSafeFilePath } from '../../utils/fileAccess.js';
import { runOcr } from '../ocr.js';
import { analyzeCertificate } from '../certificateAnalysis.js';
import { computeValidity } from '../lifecycle.js';
import * as pqc from './pqc.js';
import * as chain from './chain.js';
import { DEMO_ISSUER_ID, getActiveKey, withSeed } from './issuers.js';
import { recordAudit, raiseAlert } from './audit.js';

const STALE_LOCK_MS = 60 * 1000;

class WorkflowError extends Error {
  constructor(message, status, code) {
    super(message);
    this.name = 'WorkflowError';
    this.status = status;
    this.code = code;
  }
}

const newDocumentRef = (prefix = 'SCD') => `${prefix}-${crypto.randomBytes(10).toString('hex').toUpperCase()}`;
const signatureDigest = (signatureBase64) => pqc.sha256Hex(Buffer.from(signatureBase64, 'base64'));

const auditBase = (att, actor) => ({
  actor,
  documentRef: att.document_ref,
  certificateId: att.certificate_id || null,
  isDemo: att.is_demo,
});

// ── Signing ────────────────────────────────────────────────────────────────

/** Sign a file hash with an issuer's active key and store the attestation. */
async function signDocument({ key, sha256, documentRef, actor, extra }) {
  const signedAt = new Date();
  const payload = pqc.buildPayload({
    documentRef,
    sha256,
    issuerId: key.issuer_user_id,
    keyFingerprint: key.fingerprint,
    signedAt: signedAt.toISOString(),
  });
  const signature = withSeed(key, (seed) => pqc.signPayload(payload, seed));
  // Never store a signature that does not verify against the registered key.
  if (!pqc.verifyPayload(payload, signature, Buffer.from(key.public_key, 'base64'))) {
    throw new WorkflowError('The new signature failed self-verification', 500, 'SIGN_SELF_CHECK_FAILED');
  }
  const doc = await DocumentAttestation.create({
    id: crypto.randomUUID(),
    document_ref: documentRef,
    issuer_user_id: key.issuer_user_id,
    issuer_name: key.issuer_name,
    key_id: key.id,
    key_version: key.key_version,
    key_fingerprint: key.fingerprint,
    algorithm: key.algorithm,
    sha256,
    signed_payload: payload,
    signature: signature.toString('base64'),
    signed_at: signedAt,
    signed_by: { id: actor.id, code: actor.userCode || null, role: actor.role },
    ...extra,
  });
  const att = doc.toObject();
  await recordAudit({
    ...auditBase(att, actor),
    action: 'document.signed',
    result: 'SIGNED',
    detail: { algorithm: att.algorithm, keyVersion: att.key_version, issuer: att.issuer_name, sha256 },
  });
  return att;
}

/** OCR and the existing rule checks. Advisory: recorded, never blocking. */
async function reviewContent(certificate, filePath) {
  if (certificate.certificate_ocr_status) return certificate.certificate_ocr_status;
  try {
    const ocr = await runOcr(filePath, certificate.file_type);
    const profile = certificate.student_id
      ? await Profile.findOne({ id: certificate.student_id }).select('full_name').lean()
      : null;
    const analysis = analyzeCertificate({
      ocrStatus: ocr.status,
      ocrData: ocr.data,
      certificate,
      ownerFullName: profile?.full_name || null,
    });
    return `${ocr.status} (rule check: ${analysis.riskLevel})`;
  } catch (err) {
    console.error('Content review failed for certificate %s: %s', certificate.id, err.message);
    return 'unavailable';
  }
}

/**
 * Sign an issued, unaltered certificate as its issuer, then register it.
 * Safe to repeat: the second call finds the first attestation.
 */
async function secureCertificate(certificate, actor) {
  const allowed = actor.role === 'student_admin'
    || (actor.role === 'certificate_provider' && certificate.provider_id === actor.id);
  if (!allowed) {
    throw new WorkflowError('Only the issuing provider or an administrator can sign this certificate', 403, 'NOT_AUTHORIZED');
  }

  let att = await DocumentAttestation.findOne({ certificate_id: certificate.id }).lean();
  if (!att) {
    const validity = await computeValidity(certificate);
    if (certificate.status !== 'issued' || validity.validity !== 'VALID') {
      throw new WorkflowError(
        `Only an issued, currently valid certificate can be signed (this one is ${validity.validity})`, 409, 'NOT_SIGNABLE');
    }
    const issuerRole = await UserRole.findOne({ user_id: certificate.provider_id }).select('role').lean();
    const key = issuerRole?.role === 'certificate_provider' ? await getActiveKey(certificate.provider_id) : null;
    if (!key) {
      throw new WorkflowError(
        'The issuing provider is not an approved issuer. The coordinator must approve them first.', 409, 'ISSUER_NOT_TRUSTED');
    }
    const integrity = await computeIntegrityResult(certificate);
    if (integrity.result !== 'MATCH') {
      await recordAudit({
        actor,
        certificateId: certificate.id,
        action: 'integrity.mismatch',
        result: integrity.result,
        success: false,
        detail: { stage: 'signing' },
      });
      await raiseAlert({
        type: 'INTEGRITY_MISMATCH',
        message: `Signing refused: the stored file of "${certificate.certificate_name}" does not match its issuance fingerprint.`,
        documentRef: certificate.id,
        certificateId: certificate.id,
      });
      throw new WorkflowError(
        'The stored file does not match the fingerprint taken at issuance, so it will not be signed', 409, 'INTEGRITY_FAILED');
    }
    const ocrStatus = await reviewContent(certificate, resolveSafeFilePath(certificate.file_url));
    try {
      att = await signDocument({
        key,
        sha256: integrity.computedHash,
        documentRef: newDocumentRef(),
        actor,
        extra: {
          certificate_id: certificate.id,
          title: certificate.certificate_name,
          file_type: certificate.file_type,
          ocr_status: ocrStatus,
        },
      });
    } catch (err) {
      if (err.code !== 11000) throw err;
      att = await DocumentAttestation.findOne({ certificate_id: certificate.id }).lean();
    }
  }
  return submitAttestation(att.id, actor);
}

// ── Blockchain registration ────────────────────────────────────────────────

const reload = (id) => DocumentAttestation.findOne({ id }).lean();

async function markConfirmed(att, block, actor) {
  const updated = await DocumentAttestation.findOneAndUpdate(
    { id: att.id, 'chain.status': { $ne: 'CONFIRMED' } },
    {
      $set: {
        'chain.status': 'CONFIRMED',
        'chain.tx_hash': block.txHash,
        'chain.block_number': block.blockNumber,
        'chain.block_hash': block.blockHash,
        'chain.block_timestamp': block.blockTimestamp,
        'chain.confirmed_at': new Date(),
        'chain.error': null,
        'chain.locked_at': null,
      },
    },
    { new: true }
  ).lean();
  if (updated) {
    await recordAudit({
      ...auditBase(att, actor),
      action: 'chain.confirmed',
      result: 'CONFIRMED',
      txHash: block.txHash,
      detail: { blockNumber: block.blockNumber },
    });
  }
}

async function markFailed(att, message, actor) {
  await DocumentAttestation.updateOne(
    { id: att.id, 'chain.status': { $ne: 'CONFIRMED' } },
    { $set: { 'chain.status': 'FAILED', 'chain.error': message, 'chain.locked_at': null } }
  );
  await recordAudit({
    ...auditBase(att, actor),
    action: 'chain.failed',
    result: 'FAILED',
    success: false,
    detail: { error: message },
  });
}

async function refreshPendingOne(att, actor) {
  try {
    const receipt = await chain.receiptFor(att.chain.tx_hash);
    if (receipt) {
      if (receipt.status === 1) await markConfirmed(att, receipt, actor);
      else await markFailed(att, 'The transaction was reverted', actor);
    } else if (!(await chain.transactionKnown(att.chain.tx_hash))) {
      await markFailed(att, 'The network no longer knows this transaction', actor);
    }
  } catch (err) {
    if (!(err instanceof chain.ChainError)) throw err;
  }
}

/**
 * Register one attestation. Idempotent: a claim lock stops concurrent sends,
 * the chain is consulted before sending, and the contract refuses a second
 * record for the same document.
 */
async function submitAttestation(id, actor) {
  let att = await reload(id);
  if (!att) throw new WorkflowError('Attestation not found', 404, 'NOT_FOUND');
  if (att.chain.status === 'CONFIRMED') return att;
  if (att.chain.status === 'PENDING') {
    await refreshPendingOne(att, actor);
    return reload(id);
  }

  const claimed = await DocumentAttestation.findOneAndUpdate(
    {
      id,
      $or: [
        { 'chain.status': { $in: ['NOT_SUBMITTED', 'FAILED'] } },
        { 'chain.status': 'SUBMITTING', 'chain.locked_at': { $lt: new Date(Date.now() - STALE_LOCK_MS) } },
      ],
    },
    { $set: { 'chain.status': 'SUBMITTING', 'chain.locked_at': new Date() }, $inc: { 'chain.attempts': 1 } },
    { new: true }
  ).lean();
  if (!claimed) return reload(id);
  att = claimed;

  const expected = {
    documentRef: att.document_ref,
    sha256: att.sha256,
    signatureDigest: signatureDigest(att.signature),
    keyFingerprint: att.key_fingerprint,
  };
  try {
    const existing = await chain.lookup(att.document_ref);
    if (existing) {
      const same = existing.documentHash === expected.sha256
        && existing.signatureDigest === expected.signatureDigest
        && existing.keyFingerprint === expected.keyFingerprint;
      if (!same) {
        await raiseAlert({
          type: 'RECORD_CONFLICT',
          message: 'The blockchain already holds a different record for this document reference.',
          documentRef: att.document_ref,
          certificateId: att.certificate_id || null,
          isDemo: att.is_demo,
        });
        await markFailed(att, 'A different record already exists on the blockchain', actor);
        return reload(id);
      }
      await markConfirmed(att, await chain.findRegistration(att.document_ref), actor);
      return reload(id);
    }

    const block = await chain.register(expected, async (sent) => {
      await DocumentAttestation.updateOne(
        { id },
        {
          $set: {
            'chain.status': 'PENDING',
            'chain.tx_hash': sent.txHash,
            'chain.contract_address': sent.contractAddress,
            'chain.chain_id': sent.chainId,
            'chain.submitted_at': new Date(),
            'chain.error': null,
            'chain.locked_at': null,
          },
        }
      );
      await recordAudit({
        ...auditBase(att, actor),
        action: 'chain.submitted',
        result: 'PENDING',
        txHash: sent.txHash,
      });
    });
    await markConfirmed(att, block, actor);
  } catch (err) {
    // Sent but unconfirmed stays PENDING and is re-checked later.
    if (err.code !== 'CHAIN_TX_TIMEOUT') {
      if (!(err instanceof chain.ChainError)) console.error('Blockchain registration error:', err);
      await markFailed(att, err instanceof chain.ChainError ? err.message : 'Registration failed', actor);
    }
  }
  return reload(id);
}

/**
 * Register again a document the chain no longer holds (a reset development
 * network). The earlier transaction is kept in the history.
 */
async function reRegister(id, actor) {
  const att = await reload(id);
  if (!att) throw new WorkflowError('Attestation not found', 404, 'NOT_FOUND');
  if (att.chain.status !== 'CONFIRMED') return submitAttestation(id, actor);
  const onChain = await chain.lookup(att.document_ref);
  if (onChain) return att;
  const { history, ...previous } = att.chain;
  await DocumentAttestation.updateOne(
    { id },
    {
      $set: { 'chain.status': 'NOT_SUBMITTED', 'chain.tx_hash': null, 'chain.block_number': null },
      $push: { 'chain.history': previous },
    }
  );
  await recordAudit({
    ...auditBase(att, actor),
    action: 'chain.reregistration',
    result: 'REQUESTED',
    txHash: previous.tx_hash,
    detail: { reason: 'record missing on the current chain' },
  });
  return submitAttestation(id, actor);
}

async function refreshPending(actor) {
  const rows = await DocumentAttestation.find({ 'chain.status': { $in: ['PENDING', 'SUBMITTING'] } })
    .limit(50).lean();
  for (const att of rows) {
    if (att.chain.status === 'PENDING') {
      await refreshPendingOne(att, actor);
    } else if (att.chain.locked_at < new Date(Date.now() - STALE_LOCK_MS)) {
      await markFailed(att, 'Submission was interrupted before reaching the network', actor);
    }
  }
}

// ── Verification ───────────────────────────────────────────────────────────

const step = (key, label, status, explanation, data = {}) => ({ key, label, status, explanation, data });

/**
 * Evaluate a file hash against an attestation. Pure with respect to storage:
 * callers decide what to record. `presentedSignature` replaces the stored one
 * (used to test rejection of altered or foreign signatures).
 */
async function evaluate(att, { fileHash, certificate = null, presentedSignature = null }) {
  const steps = [];
  const signature = presentedSignature || Buffer.from(att.signature, 'base64');

  // 1 ─ integrity
  const hashMatches = fileHash === att.sha256;
  const issuanceConflict = Boolean(certificate?.sha256_hash) && certificate.sha256_hash !== att.sha256;
  steps.push(step('hash', 'Document fingerprint (SHA-256)', hashMatches ? 'pass' : 'fail',
    hashMatches
      ? 'The file produces exactly the fingerprint that was signed. Not one byte has changed.'
      : 'The file produces a different fingerprint from the one that was signed. It has been modified, or it is a different document.',
    { computed: fileHash, signed: att.sha256 }));

  // 2 ─ signature
  const key = await IssuerKey.findOne({ id: att.key_id }).lean();
  const publicKey = key ? Buffer.from(key.public_key, 'base64') : null;
  const fields = {
    documentRef: att.document_ref,
    sha256: att.sha256,
    issuerId: att.issuer_user_id,
    keyFingerprint: att.key_fingerprint,
    signedAt: new Date(att.signed_at).toISOString(),
  };
  const recordIntact = pqc.buildPayload(fields) === att.signed_payload;
  const recordSignatureValid = Boolean(publicKey) && recordIntact
    && pqc.verifyPayload(att.signed_payload, signature, publicKey);
  const fileSignatureValid = Boolean(publicKey) && recordIntact
    && pqc.verifyPayload(pqc.buildPayload({ ...fields, sha256: fileHash }), signature, publicKey);
  const signatureState = !recordSignatureValid ? 'INVALID' : fileSignatureValid ? 'VALID' : 'NOT_FOR_THIS_FILE';
  steps.push(step('signature', `Quantum-resistant signature (${att.algorithm})`, signatureState === 'VALID' ? 'pass' : 'fail', {
    VALID: 'The issuer’s public key confirms this signature was made over exactly this document.',
    NOT_FOR_THIS_FILE: 'The stored signature is genuine, but it does not verify for this file. It was made over the original content.',
    INVALID: !key
      ? 'The signing key is not in the trust registry, so the signature cannot be checked.'
      : !recordIntact
        ? 'The stored signing record has been altered: its fields no longer match what was signed.'
        : 'The signature does not verify with the issuer’s public key. It was altered, or made with a different key.',
  }[signatureState], { state: signatureState, keyVersion: att.key_version, signatureDigest: pqc.sha256Hex(signature) }));

  // 3 ─ issuer trust (separate from the mathematics above)
  let untrusted = null;
  if (!key) untrusted = 'The signing key is not registered.';
  else if (key.issuer_user_id !== att.issuer_user_id || pqc.sha256Hex(publicKey) !== att.key_fingerprint) {
    untrusted = 'The registered key does not match the one recorded at signing.';
  } else if (key.status === 'revoked') untrusted = `The coordinator revoked this key: ${key.revoked_reason || 'no reason given'}.`;
  else if (key.issuer_user_id !== DEMO_ISSUER_ID) {
    const role = await UserRole.findOne({ user_id: key.issuer_user_id }).select('role').lean();
    if (role?.role !== 'certificate_provider') untrusted = 'The issuer account is no longer a certificate provider.';
    else if (certificate && certificate.provider_id !== key.issuer_user_id) untrusted = 'The signer is not the provider who issued this certificate.';
  }
  steps.push(step('issuer', 'Issuer trust', untrusted ? 'fail' : 'pass',
    untrusted || `${att.issuer_name} is an approved issuer and this key is ${key.status === 'retired' ? 'a previous version that was valid at signing' : 'their current key'}.`,
    { issuer: att.issuer_name, keyStatus: key?.status || null, keyFingerprint: att.key_fingerprint }));

  // 4 ─ blockchain
  let blockchain = 'UNAVAILABLE';
  let record = null;
  let chainError = null;
  try {
    record = await chain.lookup(att.document_ref);
    if (!record) {
      blockchain = att.chain.status === 'CONFIRMED' ? 'RECORD_MISSING'
        : att.chain.status === 'PENDING' ? 'PENDING' : 'NOT_REGISTERED';
    } else if (record.documentHash !== att.sha256
      || record.signatureDigest !== pqc.sha256Hex(signature)
      || record.keyFingerprint !== att.key_fingerprint) {
      blockchain = 'RECORD_CONFLICT';
    } else {
      blockchain = record.documentHash === fileHash ? 'MATCH' : 'HASH_MISMATCH';
    }
  } catch (err) {
    if (!(err instanceof chain.ChainError)) throw err;
    chainError = err.message;
  }
  steps.push(step('blockchain', 'Blockchain record',
    blockchain === 'MATCH' ? 'pass' : ['HASH_MISMATCH', 'RECORD_CONFLICT'].includes(blockchain) ? 'fail' : 'warn', {
      MATCH: 'The blockchain holds the same fingerprint, signature and key recorded at registration.',
      HASH_MISMATCH: 'The blockchain holds the original fingerprint. This file does not match it.',
      RECORD_CONFLICT: 'The blockchain record disagrees with the signature being checked or with the application database.',
      PENDING: 'The registration is waiting for the network to confirm it.',
      NOT_REGISTERED: 'This document has not been registered on the blockchain yet.',
      RECORD_MISSING: 'The database says this was registered, but the current chain has no record (for example after a development chain restart).',
      UNAVAILABLE: chainError,
    }[blockchain], {
      state: blockchain,
      txHash: att.chain.tx_hash,
      blockNumber: record?.blockNumber ?? att.chain.block_number,
      registeredAt: record?.registeredAt ?? null,
      chainHash: record?.documentHash ?? null,
    }));

  // 5 ─ lifecycle (real certificates only)
  let lifecycle = null;
  if (certificate) {
    lifecycle = (await computeValidity(certificate)).validity;
    steps.push(step('lifecycle', 'Certificate status', lifecycle === 'VALID' ? 'pass' : 'fail',
      lifecycle === 'VALID' ? 'The issuer has not revoked or replaced it, and it has not expired.' : `The certificate is ${lifecycle.toLowerCase()}.`,
      { state: lifecycle }));
  }

  let verdict = 'AUTHENTIC';
  if (signatureState === 'INVALID') verdict = 'INVALID_SIGNATURE';
  else if (!hashMatches) verdict = 'TAMPERED';
  else if (blockchain === 'RECORD_CONFLICT' || issuanceConflict) verdict = 'RECORD_CONFLICT';
  else if (untrusted) verdict = 'UNTRUSTED_ISSUER';
  else if (lifecycle && lifecycle !== 'VALID') verdict = lifecycle;
  else if (blockchain !== 'MATCH') verdict = 'UNCONFIRMED';

  return {
    verdict,
    signature: signatureState,
    blockchain,
    hashMatches,
    issuerTrusted: !untrusted,
    lifecycle,
    steps,
    documentRef: att.document_ref,
    checkedAt: new Date().toISOString(),
  };
}

const ALERTS = {
  INVALID_SIGNATURE: ['SIGNATURE_INVALID', 'A signature failed verification'],
  TAMPERED: ['INTEGRITY_MISMATCH', 'A modified document was detected'],
  RECORD_CONFLICT: ['RECORD_CONFLICT', 'Stored records disagree with the blockchain'],
  UNTRUSTED_ISSUER: ['UNTRUSTED_ISSUER', 'A document signed by an untrusted key was presented'],
};

/** Write the verification to the audit trail and raise any alert. */
async function recordVerification(att, result, actor, context = {}) {
  const base = auditBase(att, actor);
  await recordAudit({
    ...base,
    action: 'document.verified',
    result: result.verdict,
    success: result.verdict === 'AUTHENTIC',
    txHash: att.chain.tx_hash,
    detail: { signature: result.signature, blockchain: result.blockchain, ...context },
  });
  if (result.signature !== 'VALID') {
    await recordAudit({
      ...base, action: 'signature.failed', result: result.signature, success: false,
      detail: context,
    });
  }
  if (!result.hashMatches) {
    await recordAudit({
      ...base, action: 'integrity.mismatch', result: 'MISMATCH', success: false,
      detail: context,
    });
  }
  const alert = ALERTS[result.verdict]
    || (result.blockchain === 'RECORD_MISSING' ? ['CHAIN_RECORD_MISSING', 'A registered document is missing from the chain'] : null);
  if (alert) {
    await raiseAlert({
      type: alert[0],
      message: `${alert[1]}: "${att.title || att.document_ref}".`,
      documentRef: att.document_ref,
      certificateId: att.certificate_id || null,
      isDemo: att.is_demo,
    });
  }
  // Only a check of the document itself updates its standing, not a test of a
  // forged signature or of some other uploaded file.
  if (!context.source || context.source === 'stored file') {
    await DocumentAttestation.updateOne(
      { id: att.id }, { $set: { last_verification: { at: new Date(), verdict: result.verdict } } });
  }
}

/** Verify a real certificate: its stored file, or an uploaded copy. */
async function verifyCertificate(certificate, actor, { upload = null } = {}) {
  const att = await DocumentAttestation.findOne({ certificate_id: certificate.id }).lean();
  if (!att) throw new WorkflowError('This certificate has not been signed yet', 409, 'NOT_SIGNED');
  let fileHash;
  if (upload) {
    fileHash = pqc.sha256Hex(upload);
  } else {
    const filePath = resolveSafeFilePath(certificate.file_url);
    if (!filePath || !fs.existsSync(filePath)) {
      await recordAudit({ ...auditBase(att, actor), action: 'document.verified', result: 'FILE_MISSING', success: false });
      throw new WorkflowError('The stored certificate file is missing', 409, 'FILE_MISSING');
    }
    fileHash = await computeFileHash(filePath);
  }
  const result = await evaluate(att, { fileHash, certificate });
  await recordVerification(att, result, actor, { source: upload ? 'uploaded file' : 'stored file' });
  return result;
}

/**
 * A short, hash-free summary for the existing verification pages. Read-only:
 * it writes no audit rows, because the public route is anonymous.
 */
async function summariseCertificate(certificateId, fileHash) {
  try {
    const att = await DocumentAttestation.findOne({ certificate_id: certificateId }).lean();
    if (!att) return { signed: false };
    const certificate = await Certificate.findOne({ id: certificateId }).lean();
    const result = await evaluate(att, { fileHash: fileHash || '', certificate });
    return {
      signed: true,
      verdict: result.verdict,
      algorithm: att.algorithm,
      signature: result.signature,
      issuerTrusted: result.issuerTrusted,
      blockchain: result.blockchain,
    };
  } catch (err) {
    console.error('Security summary failed for certificate %s: %s', certificateId, err.message);
    return { signed: null };
  }
}

export {
  WorkflowError,
  newDocumentRef,
  signDocument,
  secureCertificate,
  submitAttestation,
  reRegister,
  refreshPending,
  evaluate,
  recordVerification,
  verifyCertificate,
  summariseCertificate,
};
