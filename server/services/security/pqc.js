/*
 * ML-DSA-65 (FIPS 204) signatures and SHA-256 document hashing.
 *
 * Hashing gives integrity, the signature gives authenticity. Neither encrypts
 * anything; key establishment (ML-KEM) lives in keyVault.js.
 */
import crypto from 'crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

const ALGORITHM = 'ML-DSA-65';
const HASH_ALGORITHM = 'SHA-256';
const LIBRARY = '@noble/post-quantum';
// FIPS 204 context string: a signature made for this purpose cannot be replayed
// as a signature for any other.
const CONTEXT = Buffer.from('securecertify/attestation/v1');
const PAYLOAD_TYPE = 'securecertify/document-attestation';

const sha256Hex = (data) => crypto.createHash('sha256').update(data).digest('hex');

/** A new key pair. Only the seed needs protecting; the secret key derives from it. */
function generateKeyPair() {
  const seed = crypto.randomBytes(ml_dsa65.lengths.seed);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  secretKey.fill(0);
  return { seed, publicKey: Buffer.from(publicKey) };
}

/** The exact text that gets signed. Field order is fixed; do not reorder. */
function buildPayload({ documentRef, sha256, issuerId, keyFingerprint, signedAt }) {
  return JSON.stringify({
    type: PAYLOAD_TYPE,
    v: 1,
    alg: ALGORITHM,
    documentRef,
    sha256,
    issuerId,
    keyFingerprint,
    signedAt,
  });
}

function signPayload(payload, seed) {
  const { secretKey } = ml_dsa65.keygen(seed);
  try {
    return Buffer.from(ml_dsa65.sign(Buffer.from(payload), secretKey, { context: CONTEXT }));
  } finally {
    secretKey.fill(0);
  }
}

/** False for any malformed input rather than throwing. */
function verifyPayload(payload, signature, publicKey) {
  try {
    if (signature.length !== ml_dsa65.lengths.signature) return false;
    if (publicKey.length !== ml_dsa65.lengths.publicKey) return false;
    return ml_dsa65.verify(signature, Buffer.from(payload), publicKey, { context: CONTEXT }) === true;
  } catch (_err) {
    return false;
  }
}

export {
  ALGORITHM,
  HASH_ALGORITHM,
  LIBRARY,
  sha256Hex,
  generateKeyPair,
  buildPayload,
  signPayload,
  verifyPayload,
};
