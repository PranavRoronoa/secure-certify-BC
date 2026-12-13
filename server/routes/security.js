/*
 * Security Intelligence & Verification Center API, mounted at /api/security.
 *
 * Coordinator (student_admin) only, except that a certificate provider may
 * sign, register and read the status of certificates they issued themselves.
 */
import express from 'express';
import multer from 'multer';
import { requireAuth, ADMIN_ROLE } from '../middleware/authorize.js';
import { rateLimit } from '../utils/rateLimit.js';
import {
  Certificate, DocumentAttestation, IssuerKey, SecurityAuditEvent, SecurityAlert,
} from '../models/index.js';
import { computeIntegrityResult } from '../utils/fileAccess.js';
import { computeValidity } from '../services/lifecycle.js';
import * as pqc from '../services/security/pqc.js';
import * as chain from '../services/security/chain.js';
import * as issuers from '../services/security/issuers.js';
import * as workflow from '../services/security/attestation.js';
import * as demo from '../services/security/demo.js';
import { recordAudit, verifyAuditChain } from '../services/security/audit.js';
import { KeyVaultError, vaultStatus } from '../services/security/keyVault.js';

const router = express.Router();

const userKey = (req) => req.authUser?.id || req.ip;
const readLimiter = rateLimit({ windowMs: 60 * 1000, max: 240, keyFn: userKey });
const operationLimiter = rateLimit({ windowMs: 5 * 60 * 1000, max: 100, keyFn: userKey });

router.use('/security', requireAuth, readLimiter);

async function refuse(req, res) {
  await recordAudit({
    actor: req.authUser,
    action: 'access.denied',
    result: 'DENIED',
    success: false,
    detail: { method: req.method, path: req.path.slice(0, 200) },
  });
  return res.status(403).json({ error: 'You do not have access to the Security Center' });
}

const coordinator = (req, res, next) => (req.authUser.role === ADMIN_ROLE ? next() : refuse(req, res));

const wrap = (handler) => async (req, res) => {
  try {
    await handler(req, res);
  } catch (err) {
    const known = err instanceof workflow.WorkflowError || err instanceof issuers.IssuerError;
    if (known) return res.status(err.status).json({ error: err.message, code: err.code });
    if (err instanceof chain.ChainError || err instanceof KeyVaultError) {
      return res.status(503).json({ error: err.message, code: err.code });
    }
    console.error('Security API error:', err);
    res.status(500).json({ error: 'The security operation could not be completed' });
  }
};

const text = (value, max = 200) => (typeof value === 'string' ? value.trim().slice(0, max) : '');
const positiveInt = (value, fallback, max) => {
  const n = Number.parseInt(value, 10);
  return Number.isInteger(n) && n > 0 ? Math.min(n, max) : fallback;
};
const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const demoFilter = (req) => (req.query.includeDemo === 'true' ? {} : { is_demo: false });

// ── File uploads are verified in memory and never written to disk ──────────
const MAGIC = [Buffer.from('%PDF'), Buffer.from([0x89, 0x50, 0x4e, 0x47]), Buffer.from([0xff, 0xd8, 0xff])];
const receive = multer({ storage: multer.memoryStorage(), limits: { fileSize: 10 * 1024 * 1024, files: 1 } });

function upload({ required }) {
  return (req, res, next) => {
    receive.single('file')(req, res, (err) => {
      if (err) {
        const tooLarge = err.code === 'LIMIT_FILE_SIZE';
        return res.status(tooLarge ? 413 : 400)
          .json({ error: tooLarge ? 'The file is larger than 10 MB' : 'The file could not be uploaded' });
      }
      if (!req.file) return required ? res.status(400).json({ error: 'Choose a file to verify' }) : next();
      if (!MAGIC.some((m) => req.file.buffer.subarray(0, m.length).equals(m))) {
        return res.status(400).json({ error: 'Only PDF, PNG and JPG documents can be verified' });
      }
      next();
    });
  };
}

// ── Views ──────────────────────────────────────────────────────────────────
const attestationView = (att) => att && ({
  documentRef: att.document_ref,
  certificateId: att.certificate_id || null,
  isDemo: att.is_demo,
  title: att.title,
  issuer: att.issuer_name,
  keyVersion: att.key_version,
  keyFingerprint: att.key_fingerprint,
  algorithm: att.algorithm,
  sha256: att.sha256,
  signatureDigest: pqc.sha256Hex(Buffer.from(att.signature, 'base64')),
  signatureBytes: Buffer.from(att.signature, 'base64').length,
  signedAt: att.signed_at,
  signedBy: att.signed_by?.code || null,
  contentReview: att.ocr_status,
  chain: {
    status: att.chain.status,
    txHash: att.chain.tx_hash,
    blockNumber: att.chain.block_number,
    blockHash: att.chain.block_hash,
    blockTimestamp: att.chain.block_timestamp,
    contractAddress: att.chain.contract_address,
    chainId: att.chain.chain_id,
    submittedAt: att.chain.submitted_at,
    confirmedAt: att.chain.confirmed_at,
    error: att.chain.error,
    previousRegistrations: att.chain.history?.length || 0,
  },
  lastVerification: att.last_verification?.at ? att.last_verification : null,
});

const eventView = (e) => ({
  seq: e.seq,
  at: e.at,
  actor: e.actor_code,
  actorRole: e.actor_role,
  action: e.action,
  documentRef: e.document_ref,
  certificateId: e.certificate_id,
  result: e.result,
  success: e.success,
  txHash: e.tx_hash,
  detail: e.detail ? JSON.parse(e.detail) : null,
  isDemo: e.is_demo,
});

const alertView = (a) => ({
  id: a.id,
  type: a.type,
  severity: a.severity,
  message: a.message,
  documentRef: a.document_ref,
  certificateId: a.certificate_id,
  isDemo: a.is_demo,
  status: a.status,
  occurrences: a.occurrences,
  firstSeen: a.at,
  lastSeen: a.last_seen_at,
  acknowledgedBy: a.acknowledged_by,
});

// ── A. Overview ────────────────────────────────────────────────────────────
router.get('/security/overview', coordinator, wrap(async (req, res) => {
  await workflow.refreshPending(req.authUser);
  const scope = demoFilter(req);
  const [signed, registered, pending, failed, verified, signatureFailures, integrityMismatches, openAlerts,
    alerts, recent, issued, signedIds, network] = await Promise.all([
    DocumentAttestation.countDocuments(scope),
    DocumentAttestation.countDocuments({ ...scope, 'chain.status': 'CONFIRMED' }),
    DocumentAttestation.countDocuments({ ...scope, 'chain.status': { $in: ['PENDING', 'SUBMITTING'] } }),
    DocumentAttestation.countDocuments({ ...scope, 'chain.status': 'FAILED' }),
    SecurityAuditEvent.distinct('document_ref', { ...scope, action: 'document.verified', result: 'AUTHENTIC' }),
    SecurityAuditEvent.countDocuments({ ...scope, action: 'signature.failed' }),
    SecurityAuditEvent.countDocuments({ ...scope, action: 'integrity.mismatch' }),
    SecurityAlert.countDocuments({ ...scope, status: 'open' }),
    SecurityAlert.find({ ...scope, status: 'open' }).sort({ last_seen_at: -1 }).limit(10).lean(),
    SecurityAuditEvent.find(scope).sort({ seq: -1 }).limit(8).lean(),
    Certificate.distinct('id', { status: 'issued' }),
    DocumentAttestation.distinct('certificate_id', { certificate_id: { $exists: true } }),
    chain.status(),
  ]);
  const have = new Set(signedIds);
  res.json({
    data: {
      stats: {
        signed,
        registered,
        verified: verified.length,
        signatureFailures,
        integrityMismatches,
        pending,
        failedSubmissions: failed,
        openAlerts,
        issuedUnsigned: issued.filter((id) => !have.has(id)).length,
      },
      alerts: alerts.map(alertView),
      recentEvents: recent.map(eventView),
      network,
      keyVault: vaultStatus(),
    },
  });
}));

// ── B. Post-quantum ────────────────────────────────────────────────────────
router.get('/security/pqc', coordinator, wrap(async (req, res) => {
  const [list, history] = await Promise.all([
    issuers.listIssuers(),
    SecurityAuditEvent.find({ ...demoFilter(req), action: { $in: ['document.signed', 'signature.verified', 'signature.failed'] } })
      .sort({ seq: -1 }).limit(50).lean(),
  ]);
  res.json({
    data: {
      algorithms: {
        signature: { name: pqc.ALGORITHM, standard: 'NIST FIPS 204', purpose: 'Proves who signed a document' },
        keyEstablishment: { name: 'ML-KEM-768', standard: 'NIST FIPS 203', purpose: 'Seals an offline recovery copy of signing keys' },
        hash: { name: pqc.HASH_ALGORITHM, standard: 'NIST FIPS 180-4', purpose: 'Detects any change to a document' },
        atRest: { name: 'AES-256-GCM', standard: 'NIST SP 800-38D', purpose: 'Encrypts signing keys in the database' },
        library: pqc.LIBRARY,
      },
      keyVault: vaultStatus(),
      issuers: list,
      signatureHistory: history.map(eventView),
    },
  });
}));

router.post('/security/issuers/:userId/approve', coordinator, operationLimiter, wrap(async (req, res) => {
  const key = await issuers.approveIssuer(req.params.userId, req.authUser);
  await recordAudit({
    actor: req.authUser, action: 'issuer.approved', result: 'TRUSTED',
    detail: { issuer: key.issuer_name, keyVersion: key.key_version, fingerprint: key.fingerprint },
  });
  res.status(201).json({ data: issuers.publicKeyView(key) });
}));

router.post('/security/issuers/:userId/rotate', coordinator, operationLimiter, wrap(async (req, res) => {
  const key = await issuers.rotateKey(req.params.userId, req.authUser);
  await recordAudit({
    actor: req.authUser, action: 'issuer.key_rotated', result: 'ROTATED',
    detail: { issuer: key.issuer_name, keyVersion: key.key_version, fingerprint: key.fingerprint },
  });
  res.status(201).json({ data: issuers.publicKeyView(key) });
}));

router.post('/security/keys/:keyId/revoke', coordinator, operationLimiter, wrap(async (req, res) => {
  const reason = text(req.body?.reason, 300);
  if (reason.length < 3) return res.status(400).json({ error: 'Give a reason for revoking this key' });
  const key = await issuers.revokeKey(req.params.keyId, reason);
  await recordAudit({
    actor: req.authUser, action: 'issuer.key_revoked', result: 'REVOKED', isDemo: key.is_demo,
    detail: { issuer: key.issuer_name, keyVersion: key.key_version, reason },
  });
  res.json({ data: issuers.publicKeyView(key) });
}));

// ── C. Blockchain explorer ─────────────────────────────────────────────────
router.get('/security/blockchain', coordinator, wrap(async (req, res) => {
  await workflow.refreshPending(req.authUser);
  const [network, rows] = await Promise.all([
    chain.status(),
    DocumentAttestation.find({ ...demoFilter(req), 'chain.status': { $ne: 'NOT_SUBMITTED' } })
      .sort({ 'chain.submitted_at': -1, signed_at: -1 }).limit(50).lean(),
  ]);
  res.json({ data: { network, transactions: rows.map(attestationView) } });
}));

/** Read one record straight from the chain and set it beside the database. */
router.get('/security/blockchain/records/:documentRef', coordinator, wrap(async (req, res) => {
  const att = await DocumentAttestation.findOne({ document_ref: text(req.params.documentRef, 80) }).lean();
  if (!att) return res.status(404).json({ error: 'No such document reference' });
  const record = await chain.lookup(att.document_ref);
  res.json({
    data: {
      documentKey: chain.documentKey(att.document_ref),
      onChain: record,
      expected: attestationView(att),
      matches: record ? {
        documentHash: record.documentHash === att.sha256,
        signature: record.signatureDigest === pqc.sha256Hex(Buffer.from(att.signature, 'base64')),
        issuerKey: record.keyFingerprint === att.key_fingerprint,
      } : null,
    },
  });
}));

// ── D. Documents ───────────────────────────────────────────────────────────
router.get('/security/documents', coordinator, wrap(async (req, res) => {
  const page = positiveInt(req.query.page, 1, 100000);
  const perPage = positiveInt(req.query.perPage, 20, 100);
  const q = text(req.query.q);
  const filter = { status: { $ne: 'draft' } };
  if (q) {
    const rx = new RegExp(escapeRegExp(q), 'i');
    filter.$or = [{ certificate_name: rx }, { registration_number: rx }, { student_uid: rx }];
  }
  const [rows, total] = await Promise.all([
    Certificate.find(filter).sort({ created_at: -1 }).skip((page - 1) * perPage).limit(perPage).lean(),
    Certificate.countDocuments(filter),
  ]);
  const atts = await DocumentAttestation.find({ certificate_id: { $in: rows.map((r) => r.id) } }).lean();
  const byCert = new Map(atts.map((a) => [a.certificate_id, a]));
  res.json({
    data: {
      page,
      perPage,
      total,
      rows: rows.map((c) => ({
        id: c.id,
        name: c.certificate_name,
        registrationNumber: c.registration_number,
        status: c.status,
        issuedAt: c.issued_at,
        attestation: attestationView(byCert.get(c.id)) || null,
      })),
    },
  });
}));

async function loadCertificate(id) {
  const certificate = await Certificate.findOne({ id: String(id) }).lean();
  if (!certificate) throw new workflow.WorkflowError('Certificate not found', 404, 'NOT_FOUND');
  return certificate;
}

/** Coordinator, or the provider who issued it. */
async function loadOwnCertificate(req) {
  const certificate = await loadCertificate(req.params.id);
  const user = req.authUser;
  const issued = user.role === 'certificate_provider' && certificate.provider_id === user.id;
  if (user.role !== ADMIN_ROLE && !issued) return null;
  return certificate;
}

const issuerOrCoordinator = (handler) => wrap(async (req, res) => {
  const certificate = await loadOwnCertificate(req);
  if (!certificate) return refuse(req, res);
  await handler(req, res, certificate);
});

router.get('/security/documents/:id', issuerOrCoordinator(async (req, res, certificate) => {
  const att = await DocumentAttestation.findOne({ certificate_id: certificate.id }).lean();
  const [validity, key, history] = await Promise.all([
    computeValidity(certificate),
    IssuerKey.exists({ issuer_user_id: certificate.provider_id, status: 'active' }),
    SecurityAuditEvent.find({ certificate_id: certificate.id }).sort({ seq: -1 }).limit(50).lean(),
  ]);
  res.json({
    data: {
      certificate: {
        id: certificate.id,
        name: certificate.certificate_name,
        registrationNumber: certificate.registration_number,
        status: certificate.status,
        validity: validity.validity,
        issuedAt: certificate.issued_at,
      },
      issuerApproved: Boolean(key),
      attestation: attestationView(att),
      history: history.map(eventView),
    },
  });
}));

router.post('/security/documents/:id/hash', coordinator, operationLimiter, wrap(async (req, res) => {
  const certificate = await loadCertificate(req.params.id);
  const integrity = await computeIntegrityResult(certificate);
  await recordAudit({
    actor: req.authUser, certificateId: certificate.id, action: 'document.hashed',
    result: integrity.result, success: integrity.result === 'MATCH',
  });
  res.json({ data: { algorithm: pqc.HASH_ALGORITHM, ...integrity } });
}));

router.post('/security/documents/:id/sign', operationLimiter, issuerOrCoordinator(async (req, res, certificate) => {
  const att = await workflow.secureCertificate(certificate, req.authUser);
  res.json({ data: attestationView(att) });
}));

router.post('/security/documents/:id/register', operationLimiter, issuerOrCoordinator(async (req, res, certificate) => {
  const att = await DocumentAttestation.findOne({ certificate_id: certificate.id }).lean();
  if (!att) return res.status(409).json({ error: 'Sign the certificate before registering it', code: 'NOT_SIGNED' });
  res.json({ data: attestationView(await workflow.reRegister(att.id, req.authUser)) });
}));

router.post('/security/documents/:id/verify-signature', coordinator, operationLimiter, wrap(async (req, res) => {
  const certificate = await loadCertificate(req.params.id);
  const att = await DocumentAttestation.findOne({ certificate_id: certificate.id }).lean();
  if (!att) return res.status(409).json({ error: 'This certificate has not been signed yet', code: 'NOT_SIGNED' });
  const integrity = await computeIntegrityResult(certificate);
  const result = await workflow.evaluate(att, { fileHash: integrity.computedHash || '', certificate });
  await recordAudit({
    actor: req.authUser, certificateId: certificate.id, documentRef: att.document_ref,
    action: 'signature.verified', result: result.signature, success: result.signature === 'VALID',
  });
  res.json({ data: { signature: result.signature, issuerTrusted: result.issuerTrusted, steps: result.steps.slice(0, 3) } });
}));

router.post('/security/documents/:id/verify', coordinator, operationLimiter, upload({ required: false }),
  wrap(async (req, res) => {
    const certificate = await loadCertificate(req.params.id);
    res.json({ data: await workflow.verifyCertificate(certificate, req.authUser, { upload: req.file?.buffer || null }) });
  }));

// ── E. Audit trail and alerts ──────────────────────────────────────────────
router.get('/security/audit', coordinator, wrap(async (req, res) => {
  const page = positiveInt(req.query.page, 1, 100000);
  const perPage = positiveInt(req.query.perPage, 25, 100);
  const filter = demoFilter(req);
  if (text(req.query.action)) filter.action = text(req.query.action, 60);
  if (req.query.failedOnly === 'true') filter.success = false;
  const q = text(req.query.q, 80);
  if (q) {
    const rx = new RegExp(escapeRegExp(q), 'i');
    filter.$or = [{ document_ref: rx }, { certificate_id: rx }, { actor_code: rx }, { tx_hash: rx }];
  }
  const [rows, total] = await Promise.all([
    SecurityAuditEvent.find(filter).sort({ seq: -1 }).skip((page - 1) * perPage).limit(perPage).lean(),
    SecurityAuditEvent.countDocuments(filter),
  ]);
  res.json({ data: { page, perPage, total, events: rows.map(eventView) } });
}));

router.get('/security/audit/integrity', coordinator, operationLimiter, wrap(async (_req, res) => {
  res.json({ data: await verifyAuditChain() });
}));

router.get('/security/alerts', coordinator, wrap(async (req, res) => {
  const rows = await SecurityAlert.find(demoFilter(req)).sort({ status: -1, last_seen_at: -1 }).limit(100).lean();
  res.json({ data: rows.map(alertView) });
}));

router.post('/security/alerts/:id/acknowledge', coordinator, wrap(async (req, res) => {
  const alert = await SecurityAlert.findOneAndUpdate(
    { id: req.params.id, status: 'open' },
    { $set: { status: 'acknowledged', acknowledged_by: req.authUser.userCode, acknowledged_at: new Date() } },
    { new: true }
  ).lean();
  if (!alert) return res.status(404).json({ error: 'No open alert with that id' });
  await recordAudit({
    actor: req.authUser, action: 'alert.acknowledged', result: 'ACKNOWLEDGED', isDemo: alert.is_demo,
    documentRef: alert.document_ref, certificateId: alert.certificate_id, detail: { type: alert.type },
  });
  res.json({ data: alertView(alert) });
}));

// ── F. Live demonstration ──────────────────────────────────────────────────
router.get('/security/demo/documents', coordinator, wrap(async (_req, res) => {
  const rows = await DocumentAttestation.find({ is_demo: true }).sort({ signed_at: -1 }).limit(10).lean();
  res.json({ data: rows.map(attestationView) });
}));

router.post('/security/demo/documents', coordinator, operationLimiter, wrap(async (req, res) => {
  res.status(201).json({ data: attestationView(await demo.createDemoDocument(req.authUser)) });
}));

router.get('/security/demo/documents/:ref/file', coordinator, wrap(async (req, res) => {
  const att = await demo.findDemo(text(req.params.ref, 80));
  const variant = req.query.variant === 'tampered' ? 'tampered' : 'original';
  res.setHeader('Content-Type', 'application/pdf');
  res.setHeader('Content-Disposition', `attachment; filename="${att.document_ref}-${variant}.pdf"`);
  res.send(demo.demoFile(att, variant));
}));

router.post('/security/demo/documents/:ref/verify', coordinator, operationLimiter, upload({ required: true }),
  wrap(async (req, res) => {
    res.json({ data: await demo.verifyDemoUpload(text(req.params.ref, 80), req.file.buffer, req.authUser) });
  }));

router.post('/security/demo/documents/:ref/invalid-signature', coordinator, operationLimiter, wrap(async (req, res) => {
  const method = req.body?.method === 'foreign-key' ? 'foreign-key' : 'altered';
  res.json({ data: await demo.testInvalidSignature(text(req.params.ref, 80), method, req.authUser) });
}));

export default router;
