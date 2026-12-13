/*
 * Issuer trust registry.
 *
 * A certificate provider can sign only after the coordinator approves them,
 * which creates their first ML-DSA key. A mathematically valid signature from
 * a key that is not listed here, or has been revoked, is not trusted.
 */
import crypto from 'crypto';
import { IssuerKey, User, UserRole, Profile } from '../../models/index.js';
import { ALGORITHM, sha256Hex, generateKeyPair } from './pqc.js';
import { wrapSeed, unwrapSeed, sealForRecovery } from './keyVault.js';

const DEMO_ISSUER_ID = 'demo-issuer';

class IssuerError extends Error {
  constructor(message, status, code) {
    super(message);
    this.name = 'IssuerError';
    this.status = status;
    this.code = code;
  }
}

async function providerIdentity(userId) {
  const [user, role, profile] = await Promise.all([
    User.findOne({ id: userId }).select('id user_code email').lean(),
    UserRole.findOne({ user_id: userId }).select('role').lean(),
    Profile.findOne({ id: userId }).select('full_name').lean(),
  ]);
  if (!user || role?.role !== 'certificate_provider') return null;
  return { id: user.id, name: profile?.full_name || user.email, code: user.user_code || null };
}

async function createKey(issuer, { approvedBy, isDemo = false }) {
  const latest = await IssuerKey.findOne({ issuer_user_id: issuer.id }).sort({ key_version: -1 }).lean();
  const version = (latest?.key_version || 0) + 1;
  const { seed, publicKey } = generateKeyPair();
  try {
    const doc = await IssuerKey.create({
      id: crypto.randomUUID(),
      issuer_user_id: issuer.id,
      issuer_name: issuer.name,
      issuer_code: issuer.code,
      key_version: version,
      algorithm: ALGORITHM,
      public_key: publicKey.toString('base64'),
      fingerprint: sha256Hex(publicKey),
      wrapped_seed: wrapSeed(seed, issuer.id, version),
      recovery: sealForRecovery(seed, issuer.id, version),
      status: 'active',
      is_demo: isDemo,
      approved_by: approvedBy || null,
    });
    return doc.toObject();
  } catch (err) {
    if (err.code === 11000) throw new IssuerError('This issuer already has an active key', 409, 'KEY_EXISTS');
    throw err;
  } finally {
    seed.fill(0);
  }
}

async function getActiveKey(issuerUserId) {
  return IssuerKey.findOne({ issuer_user_id: issuerUserId, status: 'active' }).lean();
}

/** Run one operation with the unlocked seed, then wipe it. */
function withSeed(key, operation) {
  const seed = unwrapSeed(key.wrapped_seed, key.issuer_user_id, key.key_version);
  try {
    return operation(seed);
  } finally {
    seed.fill(0);
  }
}

async function approveIssuer(userId, actor) {
  const issuer = await providerIdentity(userId);
  if (!issuer) throw new IssuerError('Only certificate provider accounts can be approved as issuers', 400, 'NOT_A_PROVIDER');
  if (await getActiveKey(userId)) throw new IssuerError('This issuer is already approved', 409, 'ALREADY_APPROVED');
  return createKey(issuer, { approvedBy: actor.userCode || actor.id });
}

async function rotateKey(userId, actor) {
  const issuer = await providerIdentity(userId);
  if (!issuer) throw new IssuerError('Issuer not found', 404, 'NOT_A_PROVIDER');
  const current = await getActiveKey(userId);
  if (!current) throw new IssuerError('Approve the issuer before rotating their key', 409, 'NOT_APPROVED');
  await IssuerKey.updateOne({ id: current.id }, { $set: { status: 'retired', retired_at: new Date() } });
  return createKey(issuer, { approvedBy: actor.userCode || actor.id });
}

async function revokeKey(keyId, reason) {
  const key = await IssuerKey.findOneAndUpdate(
    { id: keyId, status: { $ne: 'revoked' } },
    { $set: { status: 'revoked', revoked_at: new Date(), revoked_reason: reason } },
    { new: true }
  ).lean();
  if (!key) throw new IssuerError('Key not found or already revoked', 404, 'KEY_NOT_FOUND');
  return key;
}

/** The demonstration issuer is separate so demo signatures never use a real key. */
async function ensureDemoKey(actor) {
  const existing = await getActiveKey(DEMO_ISSUER_ID);
  if (existing) return existing;
  try {
    return await createKey(
      { id: DEMO_ISSUER_ID, name: 'Demonstration Issuer (test only)', code: 'DEMO' },
      { approvedBy: actor.userCode || actor.id, isDemo: true }
    );
  } catch (err) {
    if (err.code === 'KEY_EXISTS') return getActiveKey(DEMO_ISSUER_ID);
    throw err;
  }
}

const publicKeyView = (key) => ({
  id: key.id,
  version: key.key_version,
  algorithm: key.algorithm,
  fingerprint: key.fingerprint,
  publicKey: key.public_key,
  status: key.status,
  isDemo: key.is_demo,
  recoverySealed: Boolean(key.recovery),
  createdAt: key.created_at,
  approvedBy: key.approved_by,
  retiredAt: key.retired_at,
  revokedAt: key.revoked_at,
  revokedReason: key.revoked_reason,
});

/** Every provider account with its trust state and key history. */
async function listIssuers() {
  const roles = await UserRole.find({ role: 'certificate_provider' }).select('user_id').lean();
  const ids = roles.map((r) => r.user_id);
  const [users, profiles, keys] = await Promise.all([
    User.find({ id: { $in: ids } }).select('id user_code email').lean(),
    Profile.find({ id: { $in: ids } }).select('id full_name').lean(),
    IssuerKey.find({ issuer_user_id: { $in: [...ids, DEMO_ISSUER_ID] } }).sort({ key_version: -1 }).lean(),
  ]);
  const names = new Map(profiles.map((p) => [p.id, p.full_name]));
  const describe = (id, name, code, isDemo) => {
    const own = keys.filter((k) => k.issuer_user_id === id);
    const active = own.find((k) => k.status === 'active');
    return {
      userId: id,
      name,
      userCode: code,
      isDemo,
      trust: active ? 'trusted' : own.length ? 'revoked' : 'not_approved',
      activeKeyVersion: active?.key_version || null,
      keys: own.map(publicKeyView),
    };
  };
  const rows = users.map((u) => describe(u.id, names.get(u.id) || u.email, u.user_code, false));
  if (keys.some((k) => k.issuer_user_id === DEMO_ISSUER_ID)) {
    rows.push(describe(DEMO_ISSUER_ID, 'Demonstration Issuer (test only)', 'DEMO', true));
  }
  return rows;
}

export {
  DEMO_ISSUER_ID,
  IssuerError,
  providerIdentity,
  approveIssuer,
  rotateKey,
  revokeKey,
  ensureDemoKey,
  getActiveKey,
  withSeed,
  listIssuers,
  publicKeyView,
};
