import express from 'express';
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { requireAuth } from '../middleware/authorize.js';
import { rateLimit } from '../utils/rateLimit.js';
import { User, Profile, UserRole, Certificate, AccessRequest, CertificateAccessGrant } from '../models/index.js';
import { resolveSafeFilePath, computeIntegrityResult } from '../utils/fileAccess.js';
import { runOcr } from '../services/ocr.js';
import { analyzeCertificate } from '../services/certificateAnalysis.js';
import { analyzeWithModel } from '../services/mlInference.js';
import { supersedeCertificate, retryRevocationSync, reconcile, syncRevocationToChain } from '../services/certificateChainSync.js';
import * as ipfs from '../services/ipfsStorage.js';
import { summariseCertificate } from '../services/security/attestation.js';
import { anchorCertificate, verifyCertificateOnChain, getActiveAnchor } from '../services/ledger.js';
import { resolveUserByCode, getUserRole, hasPermission, canVerifyCertificate, createOrRefreshGrant, revokeGrant, listGrantsForOwner } from '../services/grants.js';
import { computeValidity } from '../services/lifecycle.js';
import {
  recordTrackingEvent,
  recordHit,
  listCertificateEvents,
  resolveTrackingAudience,
} from '../services/tracking.js';
import { CertificateTrackingEvent } from '../models/index.js';
import { redactTimelineForAudience } from '../utils/trackingState.js';
import { publishTrackingEvent } from '../services/realtime.js';

const router = express.Router();

const publicVerifyLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  keyFn: (req) => req.ip,
});

const certificateRouteLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  keyFn: (req) => req.ip,
});
router.use(certificateRouteLimiter);

const analysisLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 20,
  keyFn: (req) => (req.authUser && req.authUser.id) || req.ip,
});

// Student UID lookup by a provider is the same class of capability as the
// generic student_uid lookup on the data route, which is why it shares its
// stricter rate budget (30/min/IP) instead of the 120/min certificate budget.
const studentLookupLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  keyFn: (req) => req.ip,
});

// --- Provider-panel helpers --------------------------------------------------
//
// Small, shared pieces for the Certificate Provider Panel routes below. None of
// them re-implement the lifecycle/integrity/ledger authorities — they reuse the
// existing services and only shape their output for paged or aggregate reads.

const iso = (value) => {
  if (!value) return null;
  const d = value instanceof Date ? value : new Date(value);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
};

const parsePositiveInt = (value, fallback, max) => {
  const n = Number.parseInt(value, 10);
  if (!Number.isInteger(n) || n <= 0) return fallback;
  return Math.min(n, max);
};

const escapeRegExp = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// The provider's ledger status for a row, computed WITHOUT replaying the whole
// ledger: the active anchor is looked up by certificate id and compared against
// the freshly-computed fingerprint. The existing /blockchain/verify route still
// performs the full ledger-integrity walk for a single certificate; list and
// aggregate reads need the same MATCH/MISMATCH answer per row without an
// O(rows × blocks) cost.
const buildLedgerResult = async (certificateId, computedHash) => {
  const anchor = await getActiveAnchor(certificateId);
  if (!anchor) {
    return { result: 'NOT_ANCHORED', txHash: null, anchoredAt: null };
  }
  const match = typeof computedHash === 'string'
    && computedHash.toLowerCase() === String(anchor.sha256_hash || '').toLowerCase();
  return {
    result: match ? 'MATCH' : 'MISMATCH',
    txHash: anchor.block_hash || null,
    anchoredAt: anchor.anchored_at ? iso(anchor.anchored_at) : null,
  };
};

// Re-derivable plumbing shared by the dashboard and the certificates table.
const PROVIDER_ATOMIC_FIELDS =
  'id certificate_name student_uid file_type file_url status issued_at valid_until '
  + 'created_at blockchain_status superseded_by_certificate_id sha256_hash qr_token';

// Which "requires attention" bucket a certificate belongs in, if any. Only
// live records are considered: superseded and revoked certificates are locked
// history and therefore not actionable.
const PROVIDER_ATTENTION_REASONS = [
  'integrity_mismatch', 'file_missing', 'expired', 'revoke_pending', 'not_protected',
];
const attentionReason = (cert, validity, integrity) => {
  if (validity === 'SUPERSEDED' || validity === 'REVOKED') return null;
  if (integrity === 'MISMATCH') return 'integrity_mismatch';
  if (integrity === 'FILE_MISSING') return 'file_missing';
  if (validity === 'EXPIRED') return 'expired';
  if (cert.blockchain_status === 'revoke_pending') return 'revoke_pending';
  if (cert.status === 'issued' && cert.blockchain_status !== 'anchored') return 'not_protected';
  return null;
};

// --- Student-initiated sharing by the interviewer's User ID -------------
router.post('/certificates/share', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    if (user.role !== 'student') {
      return res.status(403).json({ error: 'Only students can share their own certificates' });
    }

    const { certificateIds, interviewerUserCode, expiresAt, permissions } = req.body || {};
    if (!Array.isArray(certificateIds) || certificateIds.length === 0) {
      return res.status(400).json({ error: 'At least one certificate must be selected' });
    }

    const interviewer = await resolveUserByCode(interviewerUserCode);
    if (!interviewer) {
      return res.status(400).json({ error: 'No user was found with that User ID' });
    }
    if (interviewer.id === user.id) {
      return res.status(400).json({ error: 'You cannot share a certificate with yourself' });
    }
    const interviewerRole = await getUserRole(interviewer.id);
    if (interviewerRole !== 'interviewer') {
      return res.status(400).json({ error: 'That User ID does not belong to an interviewer account' });
    }

    let expiresAtValue = null;
    if (expiresAt) {
      const parsed = new Date(expiresAt);
      if (Number.isNaN(parsed.getTime()) || parsed.getTime() <= Date.now()) {
        return res.status(400).json({ error: 'Expiry must be a valid date in the future' });
      }
      expiresAtValue = parsed.toISOString();
    }

    const owned = await Certificate.find({
      id: { $in: certificateIds },
      student_id: user.id,
    })
      .select('id')
      .lean();
    if (owned.length !== certificateIds.length) {
      return res.status(403).json({ error: 'You can only share certificates that belong to you' });
    }

    const requestId = crypto.randomUUID();
    const profile = await Profile.findOne({ id: user.id }).lean();
    await AccessRequest.create({
      id: requestId,
      interviewer_id: interviewer.id,
      student_id: user.id,
      student_uid: profile?.student_uid || '',
      status: 'approved',
      requested_at: new Date(),
      responded_at: new Date(),
      approved_certificate_ids: certificateIds,
    });

    const grantIds = [];
    for (const certId of certificateIds) {
      const grantId = await createOrRefreshGrant({
        certificateId: certId,
        ownerUserId: user.id,
        interviewerUserId: interviewer.id,
        permissions,
        expiresAt: expiresAtValue,
        accessRequestId: requestId,
      });
      grantIds.push(grantId);

      // Sharing is a change to who can see the certificate, so it belongs on
      // the certificate's own trail. Private by default: the interviewer is
      // named in the detail, and a granted reader's timeline deliberately
      // shows public events plus their own, not who else holds a grant.
      await recordTrackingEvent(
        certId,
        'access_granted',
        user,
        {
          interviewerUserCode: interviewer.user_code || null,
          permissions: Array.isArray(permissions) ? permissions : null,
          expiresAt: expiresAtValue,
        }
      );
      publishTrackingEvent('certificate', certId, {
        action: 'access_granted',
        at: new Date().toISOString(),
        actor_user_code: user.userCode || null,
      });
    }

    res.json({ data: { accessRequestId: requestId, grantIds } });
  } catch (err) {
    console.error('Share error:', err);
    res.status(500).json({ error: 'Failed to share certificate' });
  }
});

// --- Owner-initiated revocation of a single grant ------------------------
router.post('/certificates/revoke-access', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    if (user.role !== 'student') {
      return res.status(403).json({ error: 'Only the certificate owner can revoke access' });
    }
    const { grantId } = req.body || {};
    if (!grantId) return res.status(400).json({ error: 'grantId is required' });

    const revoked = await revokeGrant({ grantId, ownerUserId: user.id });
    if (!revoked) {
      return res.status(404).json({ error: 'No active grant with that id belongs to your account' });
    }

    // Resolving the interviewer's code for the trail. A missing user row must
    // not fail the revocation — access is already withdrawn by this point, so
    // the record is written with whatever is known.
    const interviewer = await User.findOne({ id: revoked.interviewer_user_id })
      .select('user_code')
      .lean();
    await recordTrackingEvent(revoked.certificate_id, 'access_revoked', user, {
      interviewerUserCode: interviewer?.user_code || null,
    });
    publishTrackingEvent('certificate', revoked.certificate_id, {
      action: 'access_revoked',
      at: new Date().toISOString(),
      actor_user_code: user.userCode || null,
    });

    res.json({ data: { revoked: true } });
  } catch (err) {
    console.error('Revoke error:', err);
    res.status(500).json({ error: 'Failed to revoke access' });
  }
});

// --- Owner view of their own outstanding/past shares ----------------------
router.get('/certificates/my-shares', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    if (user.role !== 'student') {
      return res.status(403).json({ error: 'Only students can view their certificate shares' });
    }

    const grants = await listGrantsForOwner(user.id);
    const now = Date.now();
    const rows = grants.map((g) => ({
      id: g.id,
      certificateId: g.certificate_id,
      certificateName: g.certificate_name,
      interviewerName: g.interviewer_name,
      interviewerEmail: g.interviewer_email,
      interviewerUserCode: g.interviewer_user_code,
      permissions: (() => {
        try { return JSON.parse(g.permissions || '[]'); } catch (e) { return []; }
      })(),
      grantedAt: g.granted_at,
      expiresAt: g.expires_at,
      revokedAt: g.revoked_at,
      active: !g.revoked_at && (!g.expires_at || new Date(g.expires_at).getTime() > now),
    }));

    let filtered = rows;
    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    if (q) {
      filtered = filtered.filter((r) =>
        [r.certificateName, r.interviewerName, r.interviewerEmail, r.interviewerUserCode]
          .some((v) => typeof v === 'string' && v.toLowerCase().includes(q))
      );
    }
    const permissionFilter = typeof req.query.permission === 'string' ? req.query.permission : null;
    if (permissionFilter) {
      filtered = filtered.filter((r) => r.permissions.includes(permissionFilter));
    }
    if (req.query.active === 'true') filtered = filtered.filter((r) => r.active);
    if (req.query.active === 'false') filtered = filtered.filter((r) => !r.active);

    const timeOf = (v) => (v ? new Date(v).getTime() : 0);
    const sortDir = req.query.sort === 'oldest' ? 1 : -1;
    filtered.sort((a, b) => (timeOf(b.grantedAt) - timeOf(a.grantedAt)) * sortDir);

    const page = parsePositiveInt(req.query.page, 1, 100000);
    const perPage = parsePositiveInt(req.query.perPage, 25, 100);
    const total = filtered.length;
    const start = (page - 1) * perPage;

    res.json({ data: filtered.slice(start, start + perPage), page, perPage, total });
  } catch (err) {
    console.error('List shares error:', err);
    res.status(500).json({ error: 'Failed to load certificate shares' });
  }
});

// --- Interviewer view of their own active grants --------------------------
router.get('/certificates/my-access', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    if (user.role !== 'interviewer') {
      return res.json({ data: [] });
    }

    const grants = await CertificateAccessGrant.find({
      interviewer_user_id: user.id,
      revoked_at: null,
      $or: [{ expires_at: null }, { expires_at: { $gt: new Date() } }],
    })
      .select('certificate_id permissions')
      .lean();

    const byCertificate = new Map();
    const certIds = new Set();
    for (const g of grants) {
      certIds.add(g.certificate_id);
      const perms = Array.isArray(g.permissions) ? g.permissions : [];
      const existing = byCertificate.get(g.certificate_id) || [];
      byCertificate.set(g.certificate_id, Array.from(new Set([...existing, ...perms])));
    }

    // Enrich with certificate metadata so the interviewer's own list is useful.
    const certs = certIds.size > 0
      ? await Certificate.find({ id: { $in: Array.from(certIds) } })
          .select('certificate_name student_uid status issued_at')
          .lean()
      : [];
    const certMeta = new Map(certs.map((c) => [c.id, c]));

    let rows = Array.from(byCertificate, ([certificateId, permissions]) => {
      const meta = certMeta.get(certificateId) || {};
      return {
        certificateId,
        certificateName: meta.certificate_name || null,
        studentUid: meta.student_uid || null,
        status: meta.status || null,
        issuedAt: meta.issued_at ? new Date(meta.issued_at).toISOString() : null,
        permissions,
      };
    });

    const q = typeof req.query.q === 'string' ? req.query.q.trim().toLowerCase() : '';
    if (q) {
      rows = rows.filter((r) =>
        [r.certificateName, r.studentUid, r.certificateId]
          .some((v) => typeof v === 'string' && v.toLowerCase().includes(q))
      );
    }
    const timeOf = (v) => (v ? new Date(v).getTime() : 0);
    const sortDir = req.query.sort === 'newest' ? -1 : 1;
    rows.sort((a, b) => (timeOf(a.issuedAt) - timeOf(b.issuedAt)) * sortDir);

    const page = parsePositiveInt(req.query.page, 1, 100000);
    const perPage = parsePositiveInt(req.query.perPage, 25, 100);
    const total = rows.length;
    const start = (page - 1) * perPage;

    res.json({ data: rows.slice(start, start + perPage), page, perPage, total });
  } catch (err) {
    console.error('My-access error:', err);
    res.status(500).json({ error: 'Failed to load your certificate access' });
  }
});

// --- Authenticated, authorized certificate file access --------------------
router.get('/certificates/:id/download', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const certId = req.params.id;
    const wantsInline = req.query.disposition === 'inline';

    const cert = await Certificate.findOne({ id: certId }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    let authorized = false;
    let blockedByRevocation = false;

    if (user.role === 'student_admin') authorized = true;
    else if (cert.student_id === user.id) authorized = true;
    else if (cert.provider_id === user.id) authorized = true;
    else if (user.role === 'interviewer') {
      const grants = await CertificateAccessGrant.find({
        certificate_id: certId,
        interviewer_user_id: user.id,
        revoked_at: null,
        $or: [{ expires_at: null }, { expires_at: { $gt: new Date() } }],
      }).lean();

      const canView = grants.some(
        (g) => hasPermission(g, 'view') || hasPermission(g, 'download')
      );
      const canDownload = grants.some((g) => hasPermission(g, 'download'));

      if (wantsInline) {
        authorized = canView;
      } else {
        const isRevoked = cert.status === 'revoked';
        authorized = canDownload && !isRevoked;
        blockedByRevocation = canDownload && isRevoked;
      }
    }

    if (!authorized) {
      if (blockedByRevocation) {
        return res.status(403).json({
          error:
            'This certificate has been revoked, so it can no longer be downloaded. You can still open it to view, and verification will report it as revoked.',
        });
      }
      return res.status(403).json({
        error: wantsInline
          ? 'You do not have permission to view this certificate'
          : 'You do not have permission to download this certificate',
      });
    }

    const filePath = resolveSafeFilePath(cert.file_url);
    if (!filePath || !fs.existsSync(filePath)) {
      return res.status(404).json({ error: 'Certificate file not found' });
    }

    const safeName = (cert.certificate_name || 'certificate').replace(/[^a-z0-9 _.-]/gi, '_');
    const fileName = `${safeName}.${cert.file_type || 'pdf'}`;

    // Record the access before streaming, so the trail reflects the attempt
    // even if the socket dies mid-transfer. Inline opens are a view; a real
    // download is a download. Identity and action only — no IP, no user agent.
    await recordHit(cert.id, wantsInline ? 'view' : 'download', user, { certificateHint: cert });
    publishTrackingEvent('certificate', cert.id, {
      action: wantsInline ? 'viewed' : 'downloaded',
      at: new Date().toISOString(),
      actor_user_code: user.userCode || null,
    });

    if (wantsInline) {
      res.setHeader('Content-Disposition', `inline; filename="${fileName}"`);
      return res.sendFile(filePath);
    }

    res.download(filePath, fileName);
  } catch (err) {
    console.error('Download error:', err);
    res.status(500).json({ error: 'Failed to download certificate' });
  }
});

// --- SHA-256 integrity verification ---------------------------------------
router.get('/certificates/:id/verify-integrity', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const certId = req.params.id;

    const cert = await Certificate.findOne({ id: certId }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    if (!(await canVerifyCertificate(user, cert))) {
      return res.status(403).json({ error: 'You do not have permission to verify this certificate' });
    }

    const integrity = await computeIntegrityResult(cert);
    await recordTrackingEvent(cert.id, 'integrity_verified', user, { result: integrity.result });
    const lifecycle = await computeValidity(cert);
    res.json({
      data: {
        ...integrity,
        validity: { result: lifecycle.validity, validUntil: lifecycle.validUntil, supersededBy: lifecycle.supersededBy },
      },
    });
  } catch (err) {
    console.error('Verify-integrity error:', err);
    res.status(500).json({ error: 'Failed to verify certificate integrity' });
  }
});

// --- OCR extraction + AI-assisted advisory analysis ------------------------
router.get('/certificates/:id/analysis', requireAuth, analysisLimiter, async (req, res) => {
  try {
    const user = req.authUser;
    const certId = req.params.id;

    const cert = await Certificate.findOne({ id: certId }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    if (!(await canVerifyCertificate(user, cert))) {
      return res.status(403).json({ error: 'You do not have permission to view this certificate\'s analysis' });
    }

    const canReanalyze = user.role === 'student_admin' || cert.student_id === user.id || cert.provider_id === user.id;
    const forceReanalyze = req.query.reanalyze === 'true' && canReanalyze;

    let ocrStatus = cert.certificate_ocr_status;
    let ocrDataRaw = cert.certificate_ocr_data;
    let aiAnalysisRaw = cert.certificate_ai_analysis;
    let processedAt = cert.certificate_ocr_processed_at;

    if (forceReanalyze || !ocrStatus) {
      const filePath = resolveSafeFilePath(cert.file_url);
      const ocrResult = await runOcr(filePath, cert.file_type);

      let ownerFullName = null;
      if (cert.student_id) {
        const profile = await Profile.findOne({ id: cert.student_id }).lean();
        ownerFullName = profile?.full_name || null;
      }

      const aiEnvelope = await analyzeWithModel({
        certificate: cert,
        filePath,
        ocrStatus: ocrResult.status,
        ocrData: ocrResult.data,
        ownerFullName,
        requestId: certId,
      });

      const analysis = analyzeCertificate({
        ocrStatus: ocrResult.status,
        ocrData: ocrResult.data,
        certificate: cert,
        ownerFullName,
        aiEnvelope,
      });

      const ocrDataToStore = JSON.stringify({ ...(ocrResult.data || {}), error: ocrResult.error || null });
      const aiDataToStore = JSON.stringify(analysis);
      const now = new Date().toISOString();

      await Certificate.updateOne(
        { id: certId },
        {
          $set: {
            certificate_ocr_status: ocrResult.status,
            certificate_ocr_data: ocrDataToStore,
            certificate_ocr_processed_at: now,
            certificate_ai_status: 'completed',
            certificate_ai_analysis: aiDataToStore,
            certificate_ai_analyzed_at: now,
          },
        }
      );

      ocrStatus = ocrResult.status;
      ocrDataRaw = ocrDataToStore;
      aiAnalysisRaw = aiDataToStore;
      processedAt = now;
    }

    res.json({
      data: {
        ocrStatus,
        ocrData: ocrDataRaw ? JSON.parse(ocrDataRaw) : null,
        aiAnalysis: aiAnalysisRaw ? JSON.parse(aiAnalysisRaw) : null,
        processedAt: processedAt || null,
      },
    });
  } catch (err) {
    console.error('Analysis error:', err);
    res.status(500).json({ error: 'Failed to analyze certificate' });
  }
});

// --- Blockchain anchoring --------------------------------------------------
router.post('/certificates/:id/blockchain/anchor', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const certId = req.params.id;

    const cert = await Certificate.findOne({ id: certId }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    const authorized = user.role === 'student_admin' || cert.student_id === user.id || cert.provider_id === user.id;
    if (!authorized) {
      return res.status(403).json({ error: 'Only the certificate owner, issuing provider, or an admin can anchor this certificate' });
    }

    const integrity = await computeIntegrityResult(cert);
    if (integrity.result !== 'MATCH') {
      return res.status(400).json({
        error: 'Certificate cannot be anchored: its current file does not verifiably match its recorded fingerprint',
        integrityResult: integrity.result,
      });
    }

    if (!cert.qr_token) {
      return res.status(400).json({ error: 'Certificate has no verification reference to anchor (missing qr_token)' });
    }

    let anchorResult;
    try {
      anchorResult = await anchorCertificate({
        certificateId: cert.id,
        certificateReference: cert.qr_token,
        sha256Hash: integrity.storedHash,
      });
    } catch (err) {
      if (err.code === 'ANCHOR_CONFLICT') {
        return res.status(409).json({ error: err.message });
      }
      throw err;
    }

    await Certificate.updateOne(
      { id: cert.id },
      {
        $set: {
          blockchain_status: 'anchored',
          blockchain_tx_hash: anchorResult.txHash,
          blockchain_anchored_at: anchorResult.anchoredAt,
          blockchain_reference: cert.qr_token,
        },
      }
    );
    await recordTrackingEvent(cert.id, 'anchored', user, {
      txHash: anchorResult.txHash,
      alreadyAnchored: !anchorResult.created,
    });
    publishTrackingEvent('certificate', cert.id, { action: 'anchored', at: new Date().toISOString() });

    res.json({
      data: {
        status: 'anchored',
        txHash: anchorResult.txHash,
        anchoredAt: anchorResult.anchoredAt,
        certificateReference: cert.qr_token,
        alreadyAnchored: !anchorResult.created,
      },
    });
  } catch (err) {
    console.error('Blockchain anchor error:', err);
    res.status(500).json({ error: 'Failed to anchor certificate on the blockchain' });
  }
});

// --- Blockchain verification ----------------------------------------------
router.get('/certificates/:id/blockchain/verify', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const certId = req.params.id;

    const cert = await Certificate.findOne({ id: certId }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    if (!(await canVerifyCertificate(user, cert))) {
      return res.status(403).json({ error: 'You do not have permission to verify this certificate on the blockchain' });
    }

    const integrity = await computeIntegrityResult(cert);
    const chainResult = await verifyCertificateOnChain({
      certificateId: cert.id,
      certificateReference: cert.qr_token,
      currentSha256Hash: integrity.computedHash,
    });

    res.json({
      data: {
        ...chainResult,
        fileIntegrity: integrity.result,
        certificateRevoked: cert.status === 'revoked',
      },
    });
  } catch (err) {
    console.error('Blockchain verify error:', err);
    res.status(500).json({ error: 'Failed to verify certificate against the blockchain' });
  }
});

// --- Certificate revocation ------------------------------------------------
async function reloadCertificate(certId) {
  return Certificate.findOne({ id: certId }).lean();
}

router.post('/certificates/:id/revoke', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const certId = req.params.id;

    const cert = await Certificate.findOne({ id: certId }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    const authorized = user.role === 'student_admin' || cert.student_id === user.id || cert.provider_id === user.id;
    if (!authorized) {
      return res.status(403).json({ error: 'Only the certificate owner, issuing provider, or an admin can revoke this certificate' });
    }

    if (cert.status === 'revoked') {
      // Idempotent revocation must still fix an interrupted on-chain mirror:
      // the first sync may have failed after the DB write, and a retry should
      // re-attempt it rather than returning a stale "already revoked".
      let blockchain = null;
      try {
        blockchain = await retryRevocationSync(cert);
      } catch (syncErr) {
        console.error('Revocation re-sync failed:', syncErr);
        blockchain = {
          retried: true,
          attempted: true,
          synced: false,
          txHash: null,
          error: { code: 'CHAIN_SYNC_RETRY', message: 'Could not re-sync the revocation to the chain' },
        };
      }
      return res.json({ data: { status: 'revoked', revokedAt: cert.revoked_at, alreadyRevoked: true }, blockchain });
    }

    const revokedAt = new Date().toISOString();
    await Certificate.updateOne(
      { id: certId },
      { $set: { status: 'revoked', revoked_at: revokedAt } }
    );
    await recordTrackingEvent(certId, 'revoked', user, { revokedByRole: user.role });
    publishTrackingEvent('certificate', certId, { action: 'revoked', at: revokedAt });

    const blockchain = await syncRevocationToChain(await reloadCertificate(certId));

    res.json({ data: { status: 'revoked', revokedAt, alreadyRevoked: false }, blockchain });
  } catch (err) {
    console.error('Revoke error:', err);
    res.status(500).json({ error: 'Failed to revoke certificate' });
  }
});

// --- Editable metadata (Certificate lifecycle 2.0) --------------------------
//
// The ONLY path that changes a certificate's editable metadata. The generic
// query API remains fail-closed on certificates: authorizeCertificates
// accepts select and insert and denies everything else, and this route does
// not grow that surface — it is a separate, allowlisted endpoint that owns the
// validation the generic API must not be asked to replicate.
//
// `certificate_name` and `valid_until` are the sole editable fields; every
// fingerprint, reference, identifier and lifecycle state is write-protected
// here AND rejected if it appears in the request body.
const EDITABLE_CERTIFICATE_FIELDS = new Set(['certificate_name', 'valid_until']);

router.patch('/certificates/:id', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const certId = req.params.id;
    const body = req.body || {};

    const cert = await Certificate.findOne({ id: certId }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    const authorized = user.role === 'student_admin'
      || cert.student_id === user.id || cert.provider_id === user.id;
    if (!authorized) {
      return res.status(403).json({ error: 'Only the certificate owner, issuing provider, or an admin can edit this certificate' });
    }

    const keys = Object.keys(body);
    const rejected = keys.filter((k) => !EDITABLE_CERTIFICATE_FIELDS.has(k));
    if (rejected.length > 0) {
      return res.status(400).json({
        error: `Field${rejected.length === 1 ? '' : 's'} "${rejected.join('", "')}" cannot be edited. Certificate metadata is limited to: certificate_name, valid_until.`,
      });
    }
    if (keys.length === 0) {
      return res.status(400).json({ error: 'No editable fields were provided' });
    }

    const setters = {};
    if (Object.prototype.hasOwnProperty.call(body, 'certificate_name')) {
      if (typeof body.certificate_name !== 'string' || body.certificate_name.trim() === '' || body.certificate_name.trim().length > 200) {
        return res.status(400).json({ error: 'certificate_name must be a non-empty string of at most 200 characters' });
      }
      setters.certificate_name = body.certificate_name.trim();
    }

    if (Object.prototype.hasOwnProperty.call(body, 'valid_until')) {
      if (body.valid_until === null) {
        setters.valid_until = null;
      } else if (typeof body.valid_until !== 'string' || Number.isNaN(new Date(body.valid_until).getTime())) {
        return res.status(400).json({ error: 'valid_until must be an ISO date string or null' });
      } else {
        setters.valid_until = new Date(body.valid_until);
      }
    }

    const stringifyMeta = (value) => {
      if (value === null || value === undefined) return null;
      if (value instanceof Date) return value.toISOString();
      return String(value).trim();
    };
    const edited = keys.filter((k) => stringifyMeta(body[k]) !== stringifyMeta(cert[k]));

    await Certificate.updateOne({ id: certId }, { $set: setters });
    await recordTrackingEvent(certId, 'metadata_updated', user, { fields: edited });
    publishTrackingEvent('certificate', certId, { action: 'metadata_updated', at: new Date().toISOString() });

    const updated = await Certificate.findOne({ id: certId }).lean();
    res.json({
      data: {
        id: updated.id,
        certificate_name: updated.certificate_name,
        valid_until: updated.valid_until ? new Date(updated.valid_until).toISOString() : null,
        updatedFields: edited,
      },
    });
  } catch (err) {
    console.error('Certificate metadata update error:', err);
    res.status(500).json({ error: 'Failed to update certificate metadata' });
  }
});

// --- Audit trail (Certificate lifecycle 2.0) --------------------------------
//
// Activity is deliberately NOT in the readable column allowlist
// (middleware/authorize.js pins the columns the generic query API may return),
// so the trail is readable where it matters and absent where it could decorate
// a public listing.
//
// This reads the indexed `certificate_tracking_events` collection now rather
// than the certificate's embedded `events[]` array. The response shape is
// unchanged — `{ data: { events: [...] } }`, entries carrying `action`, `at`,
// `by` and `detail` — so the existing clients keep working. `by` is the actor's
// user code, matching what the array used to hold.
//
// Access widened: a granted interviewer with a `view` or `verify` grant can now
// read this, seeing public events plus their own. See routes/certificateTracking.js
// for the full tracker, which additionally derives step state and hit counts.
router.get('/certificates/:id/events', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const cert = await Certificate.findOne({ id: req.params.id }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    const { allowed, audience } = await resolveTrackingAudience(user, cert);
    if (!allowed) {
      return res.status(403).json({
        error: audience === 'granted'
          ? 'You do not have access to this certificate\'s activity'
          : 'Only the certificate owner, issuing provider, an admin, or a student who shared it with you can view this certificate\'s activity',
      });
    }

    const events = await listCertificateEvents(cert.id);
    const redacted = redactTimelineForAudience(events, audience, {
      id: user.id,
      userCode: user.userCode,
    });

    res.json({
      data: {
        events: redacted.map((e) => ({
          id: e.id,
          action: e.action,
          at: e.at,
          by: e.actor_user_code,
          detail: e.detail ?? null,
        })),
      },
    });
  } catch (err) {
    console.error('Certificate events error:', err);
    res.status(500).json({ error: 'Failed to load certificate activity' });
  }
});

// --- Public QR verification ------------------------------------------------
router.get('/verify/:token', publicVerifyLimiter, async (req, res) => {
  try {
    const token = req.params.token;
    if (typeof token !== 'string' || token.length === 0 || token.length > 200) {
      return res.status(400).json({ data: { result: 'INVALID' } });
    }

    const cert = await Certificate.findOne({ qr_token: token }).lean();
    if (!cert) {
      return res.status(404).json({ data: { result: 'NOT_FOUND' } });
    }

    const integrity = await computeIntegrityResult(cert);

    const chainResult = await verifyCertificateOnChain({
      certificateId: cert.id,
      certificateReference: cert.qr_token,
      currentSha256Hash: integrity.computedHash,
    });
    const blockchain = {
      result: chainResult.result,
      txHash: chainResult.anchor?.txHash || null,
      anchoredAt: chainResult.anchor?.anchoredAt || null,
    };

    const publicIntegrity = { result: integrity.result };

    // The lifecycle verdict, computed by the single shared authority rather
    // than re-derived here — see services/lifecycle.js for the precedence.
    const validity = await computeValidity(cert);
    // Passed through as computed: substituting VALID for a state not listed
    // here is how a draft once verified as genuine.
    // A stored file that was altered or cannot be read overrides VALID and
    // EXPIRED, which both vouch for the file. Withdrawal states outrank it, in
    // the same order as upload verification (decideVerdict).
    const fileProblem = {
      MISMATCH: 'FILE_INTEGRITY_MISMATCH',
      FILE_MISSING: 'FILE_MISSING',
    }[integrity.result];
    const result = fileProblem && ['VALID', 'EXPIRED'].includes(validity.validity)
      ? fileProblem
      : validity.validity;

    // A null actor is what marks this row as an anonymous QR scan; the
    // `public` role and `public` visibility are assigned from the action.
    await recordTrackingEvent(cert.id, 'public_verified', null, { reference: token });
    publishTrackingEvent('certificate', cert.id, { action: 'public_verified', at: new Date().toISOString() });

    res.json({
      data: {
        result,
        reference: token,
        certificateName: cert.certificate_name,
        studentUid: cert.student_uid,
        certificateStatus: cert.status,
        issuedAt: cert.issued_at,
        validUntil: validity.validUntil,
        fileType: cert.file_type,
        integrity: publicIntegrity,
        blockchain,
        validity: { result: validity.validity, validUntil: validity.validUntil, supersededBy: validity.supersededBy },
        // Post-quantum signature and on-chain attestation, when the
        // certificate has been signed. Carries no hashes or identifiers.
        security: await summariseCertificate(cert.id, integrity.computedHash),
      },
    });
  } catch (err) {
    console.error('QR verify error:', err);
    res.status(500).json({ data: { result: 'ERROR' } });
  }
});

// --- Blockchain supersession -----------------------------------------------
router.post('/certificates/:id/blockchain/supersede', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const oldId = req.params.id;
    const newId = req.body && req.body.replacementCertificateId;

    if (!newId || typeof newId !== 'string') {
      return res.status(400).json({ error: 'replacementCertificateId is required' });
    }
    if (newId === oldId) {
      return res.status(400).json({ error: 'A certificate cannot supersede itself' });
    }

    const certs = await Certificate.find({ id: { $in: [oldId, newId] } }).lean();
    const oldCert = certs.find((r) => r.id === oldId);
    const newCert = certs.find((r) => r.id === newId);
    if (!oldCert || !newCert) return res.status(404).json({ error: 'Certificate not found' });

    const mayAct = (cert) => user.role === 'student_admin'
      || cert.student_id === user.id || cert.provider_id === user.id;
    if (!mayAct(oldCert) || !mayAct(newCert)) {
      return res.status(403).json({
        error: 'Only the certificate owner, issuing provider, or an admin can supersede this certificate',
      });
    }

    const integrity = await computeIntegrityResult(newCert);
    if (integrity.result !== 'MATCH') {
      return res.status(400).json({
        error: 'The replacement certificate does not verifiably match its recorded fingerprint',
        integrityResult: integrity.result,
      });
    }

    const result = await supersedeCertificate({
      oldCertificate: oldCert,
      newCertificate: newCert,
      newSha256Hash: integrity.storedHash,
      actor: user.userCode || user.id,
    });

    res.json({ data: result, blockchain: result.blockchain });
  } catch (err) {
    console.error('Blockchain supersede error:', err);
    res.status(500).json({ error: 'Failed to supersede certificate on the blockchain' });
  }
});

// --- Revocation reconciliation ---------------------------------------------
router.post('/certificates/:id/blockchain/reconcile', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const cert = await Certificate.findOne({ id: req.params.id }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    const authorized = user.role === 'student_admin'
      || cert.student_id === user.id || cert.provider_id === user.id;
    if (!authorized) {
      return res.status(403).json({ error: 'Only the certificate owner, issuing provider, or an admin can reconcile this certificate' });
    }

    const state = await reconcile(cert);

    let retry = null;
    if (req.body && req.body.retry === true && state.state === 'REVOKED_OFFCHAIN_ONLY') {
      retry = await retryRevocationSync(cert);
    }

    res.json({ data: { reconciliation: state, retry } });
  } catch (err) {
    console.error('Blockchain reconcile error:', err);
    res.status(500).json({ error: 'Failed to reconcile certificate blockchain state' });
  }
});

// --- IPFS publication ------------------------------------------------------
router.post('/certificates/:id/ipfs/publish', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const cert = await Certificate.findOne({ id: req.params.id }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    const authorized = user.role === 'student_admin'
      || cert.student_id === user.id || cert.provider_id === user.id;
    if (!authorized) {
      return res.status(403).json({
        error: 'Only the certificate owner, issuing provider, or an admin can publish this certificate to IPFS',
      });
    }

    if (!ipfs.isEnabled()) {
      return res.status(503).json({
        error: 'IPFS publication is not enabled in this environment.',
        code: 'IPFS_DISABLED',
        backend: ipfs.describeBackend(),
      });
    }

    const consent = req.body && req.body.consentToPublicDisclosure === true;
    if (!consent) {
      return res.status(400).json({
        error: 'Publishing to IPFS makes this certificate permanently public.',
        code: 'IPFS_CONSENT_REQUIRED',
        consequences: [
          'Anyone holding the CID can fetch the file from any IPFS gateway, without a grant.',
          'This cannot be undone. Unpinning removes only this node\'s copy.',
          'A revoked certificate would remain fetchable.',
          'The content is published in PLAINTEXT; encryption is not implemented.',
        ],
        howToConfirm: 'Repeat this request with { "consentToPublicDisclosure": true }.',
      });
    }

    const filePath = resolveSafeFilePath(cert.file_url);
    if (!filePath) {
      return res.status(400).json({ error: 'Certificate has no resolvable file to publish' });
    }

    let result;
    try {
      result = await ipfs.publishCertificate({
        filePath,
        certificate: cert,
        authorized: true,
        consentToPublicDisclosure: true,
      });
    } catch (err) {
      console.error('IPFS publish failed:', err);
      const code = err.code || 'IPFS_ERROR';
      const messages = {
        IPFS_UNAVAILABLE: 'The IPFS node is not reachable. Nothing was published.',
        IPFS_TIMEOUT: 'The IPFS node did not respond in time. Nothing was published.',
        IPFS_API_ERROR: 'The IPFS node rejected the upload. Nothing was published.',
        IPFS_NO_CID: 'The IPFS node returned no content identifier. Nothing was published.',
        IPFS_INVALID_CID: 'The IPFS node returned an unusable content identifier. Nothing was published.',
        IPFS_TOO_LARGE: 'This certificate is larger than the publication size limit.',
        IPFS_FILE_MISSING: 'The certificate file could not be found on disk.',
        IPFS_PATH_REJECTED: 'The certificate file is outside the permitted uploads directory.',
        IPFS_BAD_INPUT: 'The certificate could not be prepared for publication.',
        IPFS_DISABLED: 'IPFS publication is not enabled in this environment.',
      };
      const status = code === 'IPFS_UNAVAILABLE' || code === 'IPFS_TIMEOUT' ? 503 : 400;
      return res.status(status).json({
        error: messages[code] || 'The certificate could not be published to IPFS.',
        code,
      });
    }

    await Certificate.updateOne(
      { id: cert.id },
      { $set: { ipfs_cid: result.cid, ipfs_published_at: result.publishedAt } }
    );
    await recordTrackingEvent(cert.id, 'published_ipfs', user, { cid: result.cid });
    publishTrackingEvent('certificate', cert.id, { action: 'published_ipfs', at: new Date().toISOString() });

    res.json({ data: result });
  } catch (err) {
    console.error('IPFS publish error:', err);
    res.status(500).json({ error: 'Failed to publish certificate to IPFS' });
  }
});

// --- IPFS status -----------------------------------------------------------
router.get('/ipfs/status', requireAuth, async (req, res) => {
  try {
    if (req.authUser.role !== 'student_admin') {
      return res.status(403).json({ error: 'Only an administrator can read the IPFS backend status' });
    }
    res.json({ data: { ...ipfs.describeBackend(), node: await ipfs.status() } });
  } catch (err) {
    console.error('IPFS status error:', err);
    res.status(500).json({ error: 'Failed to read IPFS status' });
  }
});

// --- Provider-panel: student lookup for the issue flow ----------------------
//
// The provider never sends a student id or name — only a Student UID. The
// server resolves the account, confirms the student role and returns the
// minimal safe fields the issue form's preview needs. No email, no user id for
// arbitrary reuse, and the same UID rate budget as the generic lookup.
router.get('/providers/students/:studentUid', requireAuth, studentLookupLimiter, async (req, res) => {
  try {
    const user = req.authUser;
    if (user.role !== 'certificate_provider') {
      return res.status(403).json({ error: 'Only certificate providers can look up students by Student UID' });
    }

    const uid = String(req.params.studentUid || '').trim();
    if (uid.length === 0 || uid.length > 200) {
      return res.status(400).json({ error: 'A valid Student UID is required', code: 'STUDENT_UID_INVALID' });
    }

    const profile = await Profile.findOne({ student_uid: uid })
      .select('id full_name student_uid')
      .lean();
    if (!profile) {
      return res.status(404).json({ error: 'No student was found with that Student UID', code: 'STUDENT_NOT_FOUND' });
    }

    const role = await getUserRole(profile.id);
    if (role !== 'student') {
      return res.status(422).json({
        error: 'That Student UID belongs to an account that is not a student',
        code: 'NOT_A_STUDENT',
      });
    }

    res.json({ data: { id: profile.id, fullName: profile.full_name, studentUid: profile.student_uid, role } });
  } catch (err) {
    console.error('Provider student lookup error:', err);
    res.status(500).json({ error: 'Failed to look up the student' });
  }
});

// --- Provider-panel: dashboard aggregate ------------------------------------
//
// One provider-scoped read that answers the dashboard in a single request:
// lifecycle counts, file-integrity mismatches, ledger coverage, the most recent
// certificates (with server-computed statuses), an activity feed across the
// provider's certificates, and a bounded "needs attention" list.
//
// The provider id is taken from the session. File hashing is the only
// expensive step, so it is capped: beyond INTEGRITY_CHECK_CAP certificates the
// non-hash counts stay complete, the hash counts report what was actually
// checked, and integrityCheckComplete drops to false instead of pretending.
const INTEGRITY_CHECK_CAP = 200;
const RECENT_CERTIFICATES_LIMIT = 10;
const ATTENTION_LIMIT = 8;
const ACTIVITY_FEED_LIMIT = 12;

router.get('/providers/dashboard', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    if (user.role !== 'certificate_provider' && user.role !== 'student_admin') {
      return res.status(403).json({ error: 'Only certificate providers can access the provider dashboard' });
    }

    const certs = await Certificate.find({ provider_id: user.id })
      .select(PROVIDER_ATOMIC_FIELDS)
      .sort({ issued_at: -1 })
      .lean();

    const counts = {
      total: certs.length,
      issued: 0,
      valid: 0,
      expired: 0,
      revoked: 0,
      superseded: 0,
      notAnchored: 0,
      integrityMismatches: 0,
      integrityChecked: 0,
      integrityCheckComplete: true,
    };

    const recentCertificates = [];
    const attention = [];
    const activity = [];

    for (let i = 0; i < certs.length; i += 1) {
      const cert = certs[i];
      const lifecycle = await computeValidity(cert);
      // Hashes the file on disk; bounded so a page never streams hundreds of
      // files in one request. Rows beyond the cap still contribute to every
      // count that does not need the current bytes.
      const integrity = i < INTEGRITY_CHECK_CAP ? await computeIntegrityResult(cert) : null;

      if (cert.status === 'issued') counts.issued += 1;
      const countKey = LifecycleCountKey(lifecycle.validity);
      if (countKey) counts[countKey] += 1;
      if (cert.status === 'issued' && cert.blockchain_status !== 'anchored') counts.notAnchored += 1;
      if (integrity) {
        counts.integrityChecked += 1;
        if (integrity.result === 'MISMATCH') counts.integrityMismatches += 1;
      } else {
        counts.integrityCheckComplete = false;
      }

      if (recentCertificates.length < RECENT_CERTIFICATES_LIMIT) {
        recentCertificates.push({
          id: cert.id,
          certificateName: cert.certificate_name,
          studentUid: cert.student_uid,
          issuedAt: iso(cert.issued_at),
          fileType: cert.file_type,
          status: cert.status,
          validity: {
            result: lifecycle.validity,
            validUntil: lifecycle.validUntil,
            supersededBy: lifecycle.supersededBy,
          },
          integrity: integrity ? { result: integrity.result } : null,
          ledger: integrity ? await buildLedgerResult(cert.id, integrity.computedHash) : null,
        });
      }

      if (attention.length < ATTENTION_LIMIT) {
        const reason = attentionReason(cert, lifecycle.validity, integrity ? integrity.result : null);
        if (reason) {
          attention.push({
            id: cert.id,
            certificateName: cert.certificate_name,
            studentUid: cert.student_uid,
            issuedAt: iso(cert.issued_at),
            reason,
            validity: lifecycle.validity,
            integrity: integrity ? integrity.result : null,
          });
        }
      }

    }

    // The activity feed reads the indexed tracking collection rather than each
    // certificate's embedded `events[]` array. One query against the
    // provider's scope, bounded by the feed limit before any certificate
    // metadata is joined, instead of flattening every provider certificate's
    // whole history and discarding all but the newest dozen.
    const recentActivity = await CertificateTrackingEvent.find({ provider_user_id: user.id })
      .sort({ at: -1, id: -1 })
      .limit(ACTIVITY_FEED_LIMIT)
      .lean();
    if (recentActivity.length > 0) {
      const activityCertIds = [...new Set(recentActivity.map((e) => e.certificate_id))];
      const activityCerts = await Certificate.find({ id: { $in: activityCertIds } })
        .select('id certificate_name student_uid')
        .lean();
      const activityCertById = new Map(activityCerts.map((c) => [c.id, c]));
      for (const ev of recentActivity) {
        const cert = activityCertById.get(ev.certificate_id);
        activity.push({
          certificateId: ev.certificate_id,
          certificateName: cert?.certificate_name || null,
          studentUid: cert?.student_uid || null,
          action: ev.action,
          at: ev.at ? new Date(ev.at).toISOString() : null,
          by: ev.actor_user_code,
          detail: ev.detail ?? null,
        });
      }
    }

    attention.sort((a, b) =>
      PROVIDER_ATTENTION_REASONS.indexOf(a.reason) - PROVIDER_ATTENTION_REASONS.indexOf(b.reason));
    // Already ordered by the query. (The previous in-memory sort compared
    // timestamp *strings*, which is only accidentally correct for ISO-8601.)

    res.json({
      data: {
        counts,
        recentCertificates,
        activity,
        attention: attention.slice(0, ATTENTION_LIMIT),
      },
    });
  } catch (err) {
    console.error('Provider dashboard error:', err);
    res.status(500).json({ error: 'Failed to load the provider dashboard' });
  }
});

// Tally helper for the dashboard counts. Lifecycle is always one of the four
// verdicts the shared authority produces; 'UNKNOWN' (e.g. no cert) contributes
// nothing.
function LifecycleCountKey(verdict) {
  return { SUPERSEDED: 'superseded', REVOKED: 'revoked', EXPIRED: 'expired', VALID: 'valid' }[verdict] || null;
}

// --- Provider-panel: certificate list ---------------------------------------
//
// Every row is scoped to the session provider, and every row carries the three
// statuses the table needs (validity / file integrity / ledger), all computed
// server-side: the generic query API cannot expose those — sha256_hash is not a
// readable column and file hashing only happens on the server. Filtering on any
// of the three statuses requires computing them over the scoped set first, so
// the work is bounded by STATUS_CAP rows and a `truncated` flag is returned
// rather than a silent partial answer.
const STATUS_CAP = 500;

router.get('/providers/certificates', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    if (user.role !== 'certificate_provider') {
      return res.status(403).json({ error: 'Only certificate providers can list their issued certificates' });
    }

    const page = parsePositiveInt(req.query.page, 1, 100000);
    const perPage = parsePositiveInt(req.query.perPage, 25, 100);
    const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';
    const validityFilter = typeof req.query.validity === 'string' ? req.query.validity.toUpperCase() : null;
    const integrityFilter = typeof req.query.integrity === 'string' ? req.query.integrity.toUpperCase() : null;
    const ledgerFilter = typeof req.query.ledger === 'string' ? req.query.ledger.toUpperCase() : null;
    const sort = req.query.sort === 'oldest' ? 'oldest' : 'newest';
    const from = typeof req.query.from === 'string' ? new Date(req.query.from) : null;
    const to = typeof req.query.to === 'string' ? new Date(req.query.to) : null;

const isValidity = ['VALID', 'EXPIRED', 'REVOKED', 'SUPERSEDED', 'DRAFT'].includes(validityFilter || '');
const isIntegrity = ['MATCH', 'MISMATCH', 'NO_FINGERPRINT', 'FILE_MISSING'].includes(integrityFilter || '');
const isLedger = ['MATCH', 'MISMATCH', 'NOT_ANCHORED', 'ERROR'].includes(ledgerFilter || '');

// A `to` bound is end-of-day-inclusive for date-only values but an exact
// instant when the caller supplies a time, so a date range is never silently
// stretched a full day past the requested end.
const toBound = (raw, parsed) => {
  const hasTime = typeof raw === 'string' && raw.includes('T');
  if (hasTime) return { op: '$lte', value: parsed };
  const end = new Date(parsed);
  end.setHours(23, 59, 59, 999);
  return { op: '$lte', value: end };
};

const query = { provider_id: user.id };
if (q.length > 0) {
  const rx = new RegExp(escapeRegExp(q.slice(0, 200)), 'i');
  query.$or = [{ certificate_name: rx }, { student_uid: rx }];
}
if (from && !Number.isNaN(from.getTime())) {
  query.issued_at = { ...(query.issued_at || {}), $gte: from };
}
if (to && !Number.isNaN(to.getTime())) {
  const bound = toBound(req.query.to, to);
  query.issued_at = { ...(query.issued_at || {}), [bound.op]: bound.value };
}

const certs = await Certificate.find(query)
  .select(PROVIDER_ATOMIC_FIELDS)
  .sort({ issued_at: sort === 'oldest' ? 1 : -1 })
  .lean();

// Validity / integrity / ledger are computed over the ENTIRE matched set
// before filtering and pagination, so `total` is exact and status-filtered
// rows are reachable on any page — not just the first STATUS_CAP rows.
const filtered = [];
for (const cert of certs) {
  const integrity = await computeIntegrityResult(cert);
  const ledger = await buildLedgerResult(cert.id, integrity.computedHash);
  const validity = await computeValidity(cert);

  if (isValidity && validity.validity !== validityFilter) continue;
  if (isIntegrity && integrity.result !== integrityFilter) continue;
  if (isLedger && ledger.result !== ledgerFilter) continue;

  filtered.push({ cert, integrity, ledger, validity });
}

const total = filtered.length;
const start = (page - 1) * perPage;
const pageRows = filtered.slice(start, start + perPage);

res.json({
  data: {
    rows: pageRows.map(({ cert, integrity, ledger, validity }) => ({
      id: cert.id,
      certificateName: cert.certificate_name,
      studentUid: cert.student_uid,
      fileType: cert.file_type,
      status: cert.status,
      issuedAt: iso(cert.issued_at),
      validity: {
        result: validity.validity,
        validUntil: validity.validUntil,
        supersededBy: validity.supersededBy,
      },
      integrity: { result: integrity.result },
      ledger,
    })),
    page,
    perPage,
    total,
    truncated: false,
  },
});
  } catch (err) {
    console.error('Provider certificates error:', err);
    res.status(500).json({ error: 'Failed to list certificates' });
  }
});

// --- Provider-panel: audit history ------------------------------------------
//
// A flat, paged event feed across the provider's certificates. Every event is
// joined to a certificate that resolves to the session provider, so a foreign
// certificate id yields 403 — never the events. The `at` timestamps are the
// authoritative sort key even when they point into the same certificate.
//
// Rewritten on top of `certificate_tracking_events`. The previous version
// loaded every certificate the provider had ever issued, flattened their
// embedded `events[]` arrays into one JavaScript array, and filtered and sorted
// that in memory — so the cost of page 1 grew with the provider's entire
// history. The scope, the action filter, the date range and the count are now
// indexed queries, and only the page's own rows are joined to certificates.
//
// `actorRole` is a direct field on each row, so the old UserRole → User →
// identity-set resolution is gone. The response shape is unchanged.
router.get('/providers/audit', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    if (user.role !== 'certificate_provider' && user.role !== 'student_admin') {
      return res.status(403).json({ error: 'Only certificate providers can view provider audit history' });
    }

    const page = parsePositiveInt(req.query.page, 1, 100000);
    const perPage = parsePositiveInt(req.query.perPage, 25, 100);
    const certificateId = typeof req.query.certificateId === 'string' ? req.query.certificateId : null;
    const action = typeof req.query.action === 'string' ? req.query.action : null;
    const actorRole = typeof req.query.actorRole === 'string' ? req.query.actorRole : null;
    const actor = typeof req.query.actor === 'string' ? req.query.actor.trim() : '';
    const from = typeof req.query.from === 'string' ? new Date(req.query.from) : null;
    const to = typeof req.query.to === 'string' ? new Date(req.query.to) : null;

    // Scope to the session provider (an admin sees the whole system, which is
    // the only way this endpoint was ever used outside a provider panel).
    const conditions = {};
    if (user.role !== 'student_admin') conditions.provider_user_id = user.id;

    if (certificateId) {
      const owned = await Certificate.findOne({
        id: certificateId,
        ...(user.role === 'student_admin' ? {} : { provider_id: user.id }),
      })
        .select('id')
        .lean();
      if (!owned) {
        return res.status(403).json({ error: 'You can only view activity for certificates you issued' });
      }
      conditions.certificate_id = certificateId;
    }

    if (action) conditions.action = action;
    // `public` matches the anonymous QR verifications, which carry no actor.
    if (actorRole) conditions.actor_role = actorRole;
    if (actor) conditions.actor_user_code = { $regex: escapeRegExp(actor), $options: 'i' };

    if (from || to) {
      const range = {};
      if (from && !Number.isNaN(from.getTime())) range.$gte = from;
      if (to && !Number.isNaN(to.getTime())) {
        // A bare date means "through the end of that day"; a full timestamp is
        // taken literally. Matches what the in-memory filter used to do.
        const hasTime = req.query.to.includes('T');
        range[hasTime ? '$lte' : '$lt'] = hasTime ? to : new Date(new Date(to).setHours(23, 59, 59, 999));
      }
      if (Object.keys(range).length > 0) conditions.at = range;
    }

    const total = await CertificateTrackingEvent.countDocuments(conditions);

    // Sort on the timestamp, not on a string comparison: month names must never
    // be ordered alphabetically (February before January).
    const sortDir = req.query.sort === 'asc' ? 1 : -1;
    const rows = await CertificateTrackingEvent.find(conditions)
      .sort({ at: sortDir, id: sortDir })
      .skip((page - 1) * perPage)
      .limit(perPage)
      .lean();

    // Join certificate metadata for just this page.
    const certIds = [...new Set(rows.map((r) => r.certificate_id))];
    const certs = certIds.length > 0
      ? await Certificate.find({ id: { $in: certIds } })
          .select('id certificate_name student_uid status')
          .lean()
      : [];
    const certById = new Map(certs.map((c) => [c.id, c]));

    const events = rows.map((row) => {
      const cert = certById.get(row.certificate_id);
      return {
        certificateId: row.certificate_id,
        certificateName: cert?.certificate_name || null,
        studentUid: cert?.student_uid || null,
        certificateStatus: cert?.status || null,
        action: row.action,
        at: row.at ? new Date(row.at).toISOString() : null,
        by: row.actor_user_code,
        detail: row.detail ?? null,
      };
    });

    res.json({ data: { events, total, page, perPage } });
  } catch (err) {
    console.error('Provider audit error:', err);
    res.status(500).json({ error: 'Failed to load audit history' });
  }
});

// --- Provider-panel: single-certificate details -----------------------------
//
// The one place a provider (or the owning student, or an admin) reads a
// certificate's full state and file info in a single request. Everything that
// requires the bytes on disk — file size, the recomputed fingerprint, the
// ledger comparison — lives server-side. The qr_token is returned to this
// same owner/provider/admin gate only; it never appears in list responses.
router.get('/certificates/:id/details', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;

    const cert = await Certificate.findOne({ id: req.params.id }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    const authorized = user.role === 'student_admin'
      || cert.student_id === user.id || cert.provider_id === user.id;
    if (!authorized) {
      return res.status(403).json({ error: 'Only the certificate owner, issuing provider, or an admin can view these details' });
    }

    const integrity = await computeIntegrityResult(cert);
    const ledger = await buildLedgerResult(cert.id, integrity.computedHash);
    const validity = await computeValidity(cert);

    const file = { fileName: null, fileSize: null, missing: false };
    const filePath = resolveSafeFilePath(cert.file_url);
    if (!filePath || !fs.existsSync(filePath)) {
      file.missing = true;
    } else {
      file.fileName = path.basename(filePath);
      try {
        file.fileSize = fs.statSync(filePath).size;
      } catch (err) {
        file.missing = true;
      }
    }

    let providerName = null;
    if (cert.provider_id) {
      const providerProfile = await Profile.findOne({ id: cert.provider_id }).select('full_name').lean();
      providerName = providerProfile?.full_name || null;
    }

    let lastIntegrityVerified = null;
    for (const ev of [...(cert.events || [])].reverse()) {
      if (ev.action === 'integrity_verified' || ev.action === 'public_verified') {
        lastIntegrityVerified = {
          action: ev.action,
          at: ev.at || null,
          result: (ev.detail && ev.detail.result) || null,
        };
        break;
      }
    }

    let supersedes = null;
    if (cert.supersedes_certificate_id) {
      const predecessor = await Certificate.findOne({ id: cert.supersedes_certificate_id })
        .select('id certificate_name issued_at')
        .lean();
      supersedes = predecessor
        ? { certificateId: predecessor.id, certificateName: predecessor.certificate_name || null, issuedAt: iso(predecessor.issued_at) }
        : null;
    }

    res.json({
      data: {
        id: cert.id,
        certificateName: cert.certificate_name,
        studentUid: cert.student_uid,
        fileType: cert.file_type,
        status: cert.status,
        issuedAt: iso(cert.issued_at),
        createdAt: iso(cert.created_at),
        updatedAt: iso(cert.updated_at),
        validity: { result: validity.validity, validUntil: validity.validUntil, supersededBy: validity.supersededBy },
        integrity,
        ledger,
        file,
        providerName,
        supersedes,
        // Already surfaced by computeValidity for superseded certificates.
        supersededBy: validity.supersededBy,
        lastIntegrityVerified,
        qrToken: cert.qr_token || null,
      },
    });
  } catch (err) {
    console.error('Certificate details error:', err);
    res.status(500).json({ error: 'Failed to load certificate details' });
  }
});

export default router;