/*
 * Custody of issuer signing keys.
 *
 * What is protected: the 32-byte ML-DSA seed, from which the private key is
 * re-derived for one signing operation and then overwritten.
 *
 * At rest:  AES-256-GCM under a 256-bit master key that is NOT in MongoDB
 *           (environment variable or a 0600 file). A database dump alone
 *           cannot sign anything.
 * Recovery: optionally, a second copy is sealed to an ML-KEM-768 public key
 *           whose secret key is kept offline. This is the one place the
 *           application needs key establishment: the server can seal to a key
 *           it can never open.
 */
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { loadEnvFile } from '../../utils/env.js';

loadEnvFile();

const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..', '..');
const DEFAULT_KEY_FILE = path.join(REPO_ROOT, 'secrets', 'pqc-master.key');

class KeyVaultError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'KeyVaultError';
    this.code = code;
  }
}

function keyFilePath() {
  return process.env.PQC_MASTER_KEY_FILE || DEFAULT_KEY_FILE;
}

function decodeMasterKey(text) {
  const key = Buffer.from(String(text).trim(), 'base64');
  if (key.length !== 32) {
    throw new KeyVaultError('The PQC master key must be 32 bytes, base64 encoded', 'MASTER_KEY_INVALID');
  }
  return key;
}

function loadMasterKey() {
  if (process.env.PQC_MASTER_KEY) return decodeMasterKey(process.env.PQC_MASTER_KEY);
  const file = keyFilePath();
  if (!fs.existsSync(file)) {
    throw new KeyVaultError(
      'No PQC master key is configured. Run `npm run security:init`, or set PQC_MASTER_KEY.',
      'MASTER_KEY_MISSING'
    );
  }
  return decodeMasterKey(fs.readFileSync(file, 'utf-8'));
}

function gcmEncrypt(key, plaintext, aad) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return { iv: iv.toString('base64'), tag: cipher.getAuthTag().toString('base64'), ct: ct.toString('base64') };
}

function gcmDecrypt(key, box, aad) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(box.iv, 'base64'));
  decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(Buffer.from(box.tag, 'base64'));
  return Buffer.concat([decipher.update(Buffer.from(box.ct, 'base64')), decipher.final()]);
}

// Binds a ciphertext to one issuer and key version, so a wrapped seed copied
// onto another row will not decrypt.
function seedContext(issuerUserId, keyVersion) {
  return `securecertify/issuer-seed/v1|${issuerUserId}|${keyVersion}`;
}

function wrapSeed(seed, issuerUserId, keyVersion) {
  return { v: 1, ...gcmEncrypt(loadMasterKey(), seed, seedContext(issuerUserId, keyVersion)) };
}

function unwrapSeed(box, issuerUserId, keyVersion) {
  try {
    return gcmDecrypt(loadMasterKey(), box, seedContext(issuerUserId, keyVersion));
  } catch (err) {
    if (err instanceof KeyVaultError) throw err;
    throw new KeyVaultError(
      'The signing key could not be unlocked: wrong master key or altered record', 'KEY_UNWRAP_FAILED');
  }
}

function recoveryPublicKey() {
  const raw = process.env.PQC_RECOVERY_PUBLIC_KEY;
  if (!raw) return null;
  const key = Buffer.from(raw.trim(), 'base64');
  if (key.length !== ml_kem768.lengths.publicKey) {
    throw new KeyVaultError('PQC_RECOVERY_PUBLIC_KEY is not an ML-KEM-768 public key', 'RECOVERY_KEY_INVALID');
  }
  return key;
}

function recoveryAesKey(sharedSecret, context) {
  return Buffer.from(crypto.hkdfSync('sha256', sharedSecret, Buffer.alloc(0), context, 32));
}

/** Seal a copy of the seed to the offline recovery key; null when not configured. */
function sealForRecovery(seed, issuerUserId, keyVersion) {
  const publicKey = recoveryPublicKey();
  if (!publicKey) return null;
  const context = seedContext(issuerUserId, keyVersion);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(publicKey);
  const box = gcmEncrypt(recoveryAesKey(sharedSecret, context), seed, context);
  sharedSecret.fill(0);
  return {
    algorithm: 'ML-KEM-768',
    kem_ciphertext: Buffer.from(cipherText).toString('base64'),
    ...box,
  };
}

/** Used only by the offline recovery script, which holds the ML-KEM secret key. */
function openRecovery(recovery, recoverySecretKey, issuerUserId, keyVersion) {
  const context = seedContext(issuerUserId, keyVersion);
  const sharedSecret = ml_kem768.decapsulate(Buffer.from(recovery.kem_ciphertext, 'base64'), recoverySecretKey);
  return gcmDecrypt(recoveryAesKey(sharedSecret, context), recovery, context);
}

/** Safe to show on the dashboard: states and fingerprints, never key bytes. */
function vaultStatus() {
  let masterKey = 'ok';
  try { loadMasterKey(); } catch (err) { masterKey = err.code || 'error'; }
  let recovery = { enabled: false };
  try {
    const publicKey = recoveryPublicKey();
    if (publicKey) {
      recovery = {
        enabled: true,
        algorithm: 'ML-KEM-768',
        fingerprint: crypto.createHash('sha256').update(publicKey).digest('hex'),
      };
    }
  } catch (_err) {
    recovery = { enabled: false, error: 'invalid recovery public key' };
  }
  return {
    masterKey,
    masterKeySource: process.env.PQC_MASTER_KEY ? 'environment' : 'key file',
    recovery,
  };
}

export {
  KeyVaultError,
  DEFAULT_KEY_FILE,
  keyFilePath,
  loadMasterKey,
  wrapSeed,
  unwrapSeed,
  sealForRecovery,
  openRecovery,
  vaultStatus,
};
