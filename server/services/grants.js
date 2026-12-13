import crypto from 'crypto';
import { User, UserRole, Profile, Certificate, AccessRequest, CertificateAccessGrant } from '../models/index.js';

const DEFAULT_PERMISSIONS = ['view', 'verify', 'download'];
const REQUEST_APPROVAL_PERMISSIONS = ['view', 'verify'];
const VALID_PERMISSIONS = new Set(['view', 'verify', 'download']);

function generateId() {
  return crypto.randomUUID();
}

async function userExists(userId) {
  if (!userId) return false;
  const user = await User.findOne({ id: userId }).lean();
  return Boolean(user);
}

const USER_CODE_PATTERN = /^USR-[A-Z0-9]{8}$/;

async function resolveUserByCode(userCode) {
  if (typeof userCode !== 'string') return null;
  const normalized = userCode.trim().toUpperCase();
  if (!USER_CODE_PATTERN.test(normalized)) return null;
  return User.findOne({ user_code: normalized }).lean();
}

async function getUserRole(userId) {
  const role = await UserRole.findOne({ user_id: userId }).lean();
  return role?.role || null;
}

function isActive(grant, now = Date.now()) {
  if (!grant) return false;
  if (grant.revoked_at) return false;
  if (grant.expires_at && new Date(grant.expires_at).getTime() <= now) return false;
  return true;
}

function hasPermission(grant, permission) {
  if (!isActive(grant)) return false;
  const perms = Array.isArray(grant.permissions) ? grant.permissions : [];
  if (typeof grant.permissions === 'string') {
    try {
      const parsed = JSON.parse(grant.permissions);
      if (Array.isArray(parsed)) return parsed.includes(permission);
    } catch (e) {
      return false;
    }
  }
  return perms.includes(permission);
}

async function canVerifyCertificate(user, cert) {
  if (user.role === 'student_admin') return true;
  if (cert.student_id === user.id) return true;
  if (cert.provider_id === user.id) return true;
  if (user.role === 'interviewer') {
    const grants = await CertificateAccessGrant.find({
      certificate_id: cert.id,
      interviewer_user_id: user.id,
      revoked_at: null,
      $or: [{ expires_at: null }, { expires_at: { $gt: new Date() } }],
    }).lean();
    return grants.some((g) => hasPermission(g, 'verify'));
  }
  return false;
}

/**
 * Reconciles the grants minted from one access request, and reports what it
 * changed as `{ granted, revoked }` certificate ids.
 *
 * The return value exists so the caller can put the reconciliation on each
 * certificate's tracking trail — a grant that is silently created or withdrawn
 * is exactly the kind of change the trail exists to make visible. Returning
 * early means returning an empty report, never `undefined`, so a caller can
 * destructure without guarding.
 */
async function syncCertificateAccessGrants(requestId) {
  const noChange = { granted: [], revoked: [] };
  const request = await AccessRequest.findOne({ id: requestId }).lean();
  if (!request) return noChange;

  if (request.status === 'denied') {
    const result = await CertificateAccessGrant.find({ access_request_id: requestId, revoked_at: null })
      .select('certificate_id')
      .lean();
    await CertificateAccessGrant.updateMany(
      { access_request_id: requestId, revoked_at: null },
      { $set: { revoked_at: new Date() } }
    );
    return { granted: [], revoked: [...new Set(result.map((g) => g.certificate_id))] };
  }

  if (request.status !== 'approved') return noChange;

  const [ownerExists, interviewerExists] = await Promise.all([
    userExists(request.student_id),
    userExists(request.interviewer_id),
  ]);
  if (!ownerExists || !interviewerExists) {
    // A deleted account must not leave active grants behind: revoke everything
    // that was minted from this request so no access survives the account it
    // belonged to.
    const live = await CertificateAccessGrant.find({ access_request_id: requestId, revoked_at: null })
      .select('certificate_id')
      .lean();
    await CertificateAccessGrant.updateMany(
      { access_request_id: requestId, revoked_at: null },
      { $set: { revoked_at: new Date() } }
    );
    return { granted: [], revoked: [...new Set(live.map((g) => g.certificate_id))] };
  }

  let approvedIds = [];
  if (Array.isArray(request.approved_certificate_ids)) {
    approvedIds = request.approved_certificate_ids;
  } else if (typeof request.approved_certificate_ids === 'string') {
    try {
      approvedIds = JSON.parse(request.approved_certificate_ids || '[]');
    } catch (e) {
      approvedIds = [];
    }
  }
  if (!Array.isArray(approvedIds)) approvedIds = [];

  let ownedIds = [];
  if (approvedIds.length > 0) {
    const owned = await Certificate.find({
      id: { $in: approvedIds },
      student_id: request.student_id,
    })
      .select('id')
      .lean();
    ownedIds = owned.map((r) => r.id);
  }

  const existingGrants = await CertificateAccessGrant.find({
    access_request_id: requestId,
    revoked_at: null,
  }).lean();

  const revoked = [];
  for (const grant of existingGrants) {
    if (!ownedIds.includes(grant.certificate_id)) {
      await CertificateAccessGrant.updateOne(
        { id: grant.id },
        { $set: { revoked_at: new Date() } }
      );
      revoked.push(grant.certificate_id);
    }
  }

  const permissions = request.allow_download
    ? [...REQUEST_APPROVAL_PERMISSIONS, 'download']
    : REQUEST_APPROVAL_PERMISSIONS;
  // A certificate already shared with this interviewer keeps its grant, so the
  // student's "allow download" has to be added to it. Never removes a permission.
  if (request.allow_download) {
    await CertificateAccessGrant.updateMany(
      { certificate_id: { $in: ownedIds }, interviewer_user_id: request.interviewer_id, revoked_at: null },
      { $addToSet: { permissions: 'download' } }
    );
  }

  const granted = [];
  const activeCertIds = new Set(existingGrants.map((g) => g.certificate_id));
  for (const certId of ownedIds) {
    if (activeCertIds.has(certId)) continue;

    const alreadyGranted = await CertificateAccessGrant.findOne({
      certificate_id: certId,
      interviewer_user_id: request.interviewer_id,
      revoked_at: null,
    }).lean();
    if (alreadyGranted) continue;

    await CertificateAccessGrant.create({
      id: generateId(),
      certificate_id: certId,
      owner_user_id: request.student_id,
      interviewer_user_id: request.interviewer_id,
      permissions,
      access_request_id: requestId,
      granted_at: new Date(),
    });
    granted.push(certId);
  }

  return { granted, revoked: [...new Set(revoked)] };
}

function normalizeExpiry(expiresAt) {
  if (expiresAt === undefined || expiresAt === null) return null;
  const d = new Date(expiresAt);
  if (Number.isNaN(d.getTime())) {
    throw new Error('Grant expiry must be a valid date');
  }
  if (d.getTime() <= Date.now()) {
    throw new Error('Grant expiry must be in the future');
  }
  return d;
}

async function createOrRefreshGrant({ certificateId, ownerUserId, interviewerUserId, permissions, expiresAt, accessRequestId }) {
  // Fail closed: an explicitly supplied, empty or wholly-invalid permission
  // list is an error — never a silent grant of the widest defaults.
  let perms;
  if (permissions === undefined || permissions === null) {
    perms = DEFAULT_PERMISSIONS;
  } else if (Array.isArray(permissions)) {
    perms = permissions.filter((p) => VALID_PERMISSIONS.has(p));
    if (perms.length === 0) {
      throw new Error('At least one valid permission (view, verify, download) is required');
    }
  } else {
    throw new Error('Permissions must be a list of "view", "verify" and/or "download"');
  }
  const normalizedExpiry = normalizeExpiry(expiresAt);

  const existing = await CertificateAccessGrant.findOne({
    certificate_id: certificateId,
    interviewer_user_id: interviewerUserId,
    revoked_at: null,
  }).lean();

  if (existing) {
    const grantId = existing.id;
    await CertificateAccessGrant.updateOne(
      { id: grantId },
      {
        $set: {
          permissions: perms,
          expires_at: normalizedExpiry,
          access_request_id: accessRequestId || existing.access_request_id,
        },
      }
    );
    return grantId;
  }

  const id = generateId();
  await CertificateAccessGrant.create({
    id,
    certificate_id: certificateId,
    owner_user_id: ownerUserId,
    interviewer_user_id: interviewerUserId,
    permissions: perms,
    access_request_id: accessRequestId || null,
    granted_at: new Date(),
    expires_at: normalizedExpiry,
  });
  return id;
}

/**
 * Revokes a live grant, returning the revoked row (or null if there was nothing
 * live to revoke).
 *
 * Returns the document rather than a boolean because the caller has to record
 * the revocation on the certificate's trail, and it needs to know *which*
 * certificate and *which* interviewer the grant belonged to. `findOneAndUpdate`
 * gives that atomically with the write; looking the grant up first and then
 * updating would leave a window where the row could be revoked by someone else
 * in between and the trail would attribute the wrong interviewer.
 */
async function revokeGrant({ grantId, ownerUserId }) {
  const revoked = await CertificateAccessGrant.findOneAndUpdate(
    { id: grantId, owner_user_id: ownerUserId, revoked_at: null },
    { $set: { revoked_at: new Date() } },
    { new: true }
  ).lean();
  return revoked || null;
}

async function listGrantsForOwner(ownerUserId) {
  const grants = await CertificateAccessGrant.find({ owner_user_id: ownerUserId })
    .sort({ created_at: -1 })
    .lean();

  const certIds = grants.map((g) => g.certificate_id);
  const interviewerIds = grants.map((g) => g.interviewer_user_id);

  const [certs, profiles, users] = await Promise.all([
    Certificate.find({ id: { $in: certIds } }).select('certificate_name student_uid').lean(),
    Profile.find({ id: { $in: interviewerIds } }).select('full_name email').lean(),
    User.find({ id: { $in: interviewerIds } }).select('user_code').lean(),
  ]);

  const certMap = new Map(certs.map((c) => [c.id, c]));
  const profileMap = new Map(profiles.map((p) => [p.id, p]));
  const userMap = new Map(users.map((u) => [u.id, u]));

  return grants.map((g) => {
    const cert = certMap.get(g.certificate_id) || {};
    const profile = profileMap.get(g.interviewer_user_id) || {};
    const user = userMap.get(g.interviewer_user_id) || {};
    return {
      ...g,
      certificate_name: cert.certificate_name || null,
      certificate_uid: cert.student_uid || null,
      interviewer_name: profile.full_name || null,
      interviewer_email: profile.email || null,
      interviewer_user_code: user.user_code || null,
      permissions: Array.isArray(g.permissions) ? JSON.stringify(g.permissions) : g.permissions,
    };
  });
}

export {
  syncCertificateAccessGrants,
  isActive,
  hasPermission,
  canVerifyCertificate,
  userExists,
  resolveUserByCode,
  getUserRole,
  createOrRefreshGrant,
  revokeGrant,
  listGrantsForOwner,
  generateId,
  VALID_PERMISSIONS,
  DEFAULT_PERMISSIONS,
  REQUEST_APPROVAL_PERMISSIONS,
};