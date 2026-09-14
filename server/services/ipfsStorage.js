// IPFS storage layer (Phase 4E).
//
// COMPLEMENTS local storage. It does not replace it. `file_url` +
// resolveSafeFilePath() remain the application's serving path, the AI pipeline
// still reads the local file, and SHA-256 integrity is still computed from the
// bytes on disk. Nothing in this module is on the read path of any existing
// feature.
//
// ============================================================================
// THE PRIVACY MODEL, STATED PLAINLY
// ============================================================================
//
// A certificate in this system is PRIVATE. An interviewer needs an explicit,
// revocable grant to view one; server/authorize.cjs and server/grants.cjs
// enforce that on every read, and server/certificateAccess.cjs deliberately
// withholds even the SHA-256 from public verification so a QR token cannot
// become a file-identity oracle.
//
// A plaintext IPFS CID is the opposite of all of that:
//
//   * WORLD-READABLE. A CID is a capability. Anyone who learns it can fetch
//     the bytes from any gateway, with no account, no grant, and no audit
//     trail. Publishing one moves the document outside every access check this
//     application makes.
//   * EFFECTIVELY PERMANENT. Unpinning removes YOUR copy. It does not remove
//     copies other nodes made, and it cannot un-publish. "Revoke" has no
//     meaning on IPFS - a revoked certificate stays fetchable forever.
//   * CONTENT-ADDRESSED, SO ENUMERABLE. The CID is a hash of the bytes. Anyone
//     holding a candidate file can compute its CID and confirm publication,
//     which is exactly the oracle the public verification route was hardened
//     to prevent.
//
// So: PLAINTEXT IPFS CANNOT SAFELY CARRY A PRIVATE CERTIFICATE under this
// application's privacy model. This module does not pretend otherwise.
//
// WHAT THIS PHASE THEREFORE DOES
// ------------------------------
// It builds the storage BOUNDARY - upload/pin, CID validation, retrieval,
// explicit unavailable and error states - and puts publication behind three
// independent gates that must ALL be satisfied:
//
//   1. an operator must enable IPFS in the environment;
//   2. an authorised actor (owner, issuing provider, or admin) must ask;
//   3. that actor must acknowledge, per request, that they are making an
//      irreversible public disclosure.
//
// Nothing is ever published automatically. There is no code path from
// issuance, anchoring, revocation or analysis to this module.
//
// WHAT IS DELIBERATELY NOT BUILT
// ------------------------------
// Client-side encryption and key management. Encrypting before pinning is the
// only way IPFS carries a private certificate safely, and it needs a key
// hierarchy, per-grant key distribution, rotation on revocation, and a
// recovery story - a phase of its own, not a helper function bolted on here.
// Inventing a half-version would be worse than not having it, because it would
// look like privacy while providing none. `ENCRYPTION_REQUIREMENT` below states
// what must exist before plaintext publication is appropriate for anything
// other than a document the owner has deliberately made public.

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';

const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..');
const UPLOADS_ROOT = path.resolve(REPO_ROOT, 'uploads');

// Kubo's HTTP API. Local by default: this phase does not use a public pinning
// service, and pointing at one is a deliberate configuration act.
const DEFAULT_API_URL = 'http://127.0.0.1:5001';

const REQUEST_TIMEOUT_MS = 20 * 1000;

// Certificates are small; anything larger is not a certificate and should not
// be pushed to a content network on a whim.
const MAX_PUBLISH_BYTES = 25 * 1024 * 1024;

const ENCRYPTION_REQUIREMENT = [
  'Client-side encryption before pinning, with the ciphertext - never the plaintext - addressed by the CID.',
  'A key hierarchy that does not put the decryption key anywhere the CID can be learned.',
  'Per-grant key distribution, so revoking a grant actually removes the ability to read.',
  'Key rotation on revocation, because an IPFS object cannot be recalled.',
  'A recovery story for a lost key that does not amount to re-publishing plaintext.',
];

class IpfsError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'IpfsError';
    this.code = code || 'IPFS_ERROR';
  }
}

// --- configuration ---------------------------------------------------------
//
// Everything comes from the environment. No URL, token or key is written in
// source, and none is logged.

function isEnabled() {
  return String(process.env.SECURECERTIFY_IPFS_ENABLED || '').trim().toLowerCase() === 'true';
}

function apiUrl() {
  return (process.env.SECURECERTIFY_IPFS_API_URL || DEFAULT_API_URL).replace(/\/+$/, '');
}

/**
 * The endpoint with any embedded credential removed, for REPORTING only.
 *
 * SECURECERTIFY_IPFS_API_URL can legitimately carry userinfo - a hosted pinning
 * API is often addressed as https://key:secret@host - and this module reports
 * the endpoint in four places a client can read: describeBackend(), both
 * branches of status(), and a successful publish result. Returning the raw
 * value there hands the credential to every caller, which is a strange way for
 * the module that refuses to echo SECURECERTIFY_IPFS_API_TOKEN to behave.
 *
 * apiUrl() itself is untouched: the real request still needs the real URL.
 * Anything that leaves the process uses this instead.
 */
function safeApiUrl() {
  const raw = apiUrl();
  try {
    const parsed = new URL(raw);
    if (!parsed.username && !parsed.password) return raw;
    parsed.username = '';
    parsed.password = '';
    return parsed.toString().replace(/\/$/, '');
  } catch (_err) {
    // Unparseable: report nothing rather than guess at what is safe.
    return null;
  }
}

/** Optional bearer credential for a remote API. Read, never echoed. */
function authHeader() {
  const token = process.env.SECURECERTIFY_IPFS_API_TOKEN;
  return token ? { Authorization: `Bearer ${token}` } : {};
}

function describeBackend() {
  return {
    enabled: isEnabled(),
    apiUrl: isEnabled() ? safeApiUrl() : null,
    // Reported so an operator can see whether a credential is configured
    // WITHOUT the value ever appearing in a response or a log.
    credentialConfigured: Boolean(process.env.SECURECERTIFY_IPFS_API_TOKEN),
    publishesPlaintext: true,
    privacyWarning:
      'IPFS content is public, permanent and enumerable by CID. Publishing a '
      + 'private certificate in plaintext places it outside this application\'s '
      + 'access control permanently.',
    encryptionImplemented: false,
    encryptionRequirement: ENCRYPTION_REQUIREMENT,
  };
}

// --- CID validation --------------------------------------------------------
//
// Structural, not a regex glance. A CID that merely "looks right" but decodes
// to the wrong length or the wrong multihash would be stored, returned to a
// client, and fetched from - so it is decoded and checked.

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BASE32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';

function base58Decode(input) {
  const bytes = [0];
  for (const char of input) {
    const value = BASE58_ALPHABET.indexOf(char);
    if (value === -1) return null;
    let carry = value;
    for (let i = 0; i < bytes.length; i += 1) {
      carry += bytes[i] * 58;
      bytes[i] = carry & 0xff;
      carry >>= 8;
    }
    while (carry > 0) {
      bytes.push(carry & 0xff);
      carry >>= 8;
    }
  }
  for (let i = 0; i < input.length && input[i] === '1'; i += 1) bytes.push(0);
  return Buffer.from(bytes.reverse());
}

function base32Decode(input) {
  let bits = 0;
  let value = 0;
  const out = [];
  for (const char of input) {
    const index = BASE32_ALPHABET.indexOf(char);
    if (index === -1) return null;
    value = (value << 5) | index;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

/**
 * Validate a CID and report what it is.
 *
 * Supports CIDv0 (base58btc, "Qm...", sha2-256) and CIDv1 (base32 lowercase,
 * "b..."). Anything else is rejected rather than guessed at.
 */
function validateCid(cid) {
  if (typeof cid !== 'string' || cid.length === 0) {
    return { valid: false, reason: 'CID must be a non-empty string' };
  }
  if (cid.length > 256) {
    return { valid: false, reason: 'CID is implausibly long' };
  }

  if (cid.startsWith('Qm')) {
    if (cid.length !== 46) {
      return { valid: false, reason: 'CIDv0 must be 46 characters' };
    }
    const decoded = base58Decode(cid);
    if (!decoded) return { valid: false, reason: 'CIDv0 is not valid base58btc' };
    if (decoded.length !== 34) {
      return { valid: false, reason: 'CIDv0 must decode to 34 bytes' };
    }
    // multihash: sha2-256 (0x12), 32-byte digest (0x20)
    if (decoded[0] !== 0x12 || decoded[1] !== 0x20) {
      return { valid: false, reason: 'CIDv0 must be a sha2-256 multihash' };
    }
    return { valid: true, version: 0, multihash: 'sha2-256' };
  }

  if (cid.startsWith('b')) {
    const body = cid.slice(1);
    if (!/^[a-z2-7]+$/.test(body)) {
      return { valid: false, reason: 'CIDv1 must be lowercase base32 (multibase "b")' };
    }
    const decoded = base32Decode(body);
    if (!decoded || decoded.length < 4) {
      return { valid: false, reason: 'CIDv1 is not valid base32' };
    }
    if (decoded[0] !== 0x01) {
      return { valid: false, reason: 'CIDv1 must declare version 1' };
    }
    return { valid: true, version: 1, codec: decoded[1] };
  }

  return { valid: false, reason: 'Unrecognised CID prefix; expected "Qm" (v0) or "b" (v1)' };
}

function assertValidCid(cid) {
  const result = validateCid(cid);
  if (!result.valid) throw new IpfsError(`Invalid CID: ${result.reason}`, 'IPFS_INVALID_CID');
  return result;
}

// --- transport -------------------------------------------------------------

async function apiRequest(endpoint, { body, headers } = {}) {
  if (!isEnabled()) {
    throw new IpfsError(
      'IPFS is not enabled in this environment (set SECURECERTIFY_IPFS_ENABLED=true).',
      'IPFS_DISABLED');
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  let response;
  try {
    response = await fetch(`${apiUrl()}/api/v0/${endpoint}`, {
      method: 'POST',
      body,
      headers: { ...authHeader(), ...(headers || {}) },
      signal: controller.signal,
    });
  } catch (err) {
    // No silent fallback: an unreachable node is reported, never quietly
    // substituted with local-only behaviour.
    throw new IpfsError(
      err.name === 'AbortError'
        ? `IPFS API did not respond within ${REQUEST_TIMEOUT_MS}ms`
        : `IPFS API at ${safeApiUrl() || 'the configured endpoint'} is not reachable`,
      err.name === 'AbortError' ? 'IPFS_TIMEOUT' : 'IPFS_UNAVAILABLE');
  } finally {
    clearTimeout(timer);
  }

  if (!response.ok) {
    throw new IpfsError(
      `IPFS API returned ${response.status} for ${endpoint}`, 'IPFS_API_ERROR');
  }
  return response;
}

/** Node identity, as a reachability probe. Never returns a credential. */
async function status() {
  if (!isEnabled()) {
    return { enabled: false, reachable: false, reason: 'IPFS is not enabled in this environment' };
  }
  try {
    const response = await apiRequest('version');
    const info = await response.json();
    return { enabled: true, reachable: true, version: info.Version || null, apiUrl: safeApiUrl() };
  } catch (err) {
    return { enabled: true, reachable: false, code: err.code, reason: err.message, apiUrl: safeApiUrl() };
  }
}

// --- publication -----------------------------------------------------------

/**
 * Publish ONE local certificate file to IPFS and pin it.
 *
 * Every gate is checked here rather than trusted to the caller, because a
 * publication cannot be undone and a missing check would not be visible until
 * after the document was already public.
 *
 * @param {object} args
 * @param {string} args.filePath          must already come from resolveSafeFilePath()
 * @param {object} args.certificate       the row, for provenance only
 * @param {boolean} args.authorized       caller asserts the actor passed the route's ACL
 * @param {boolean} args.consentToPublicDisclosure  explicit, per-request acknowledgement
 */
async function publishCertificate({ filePath, certificate, authorized, consentToPublicDisclosure } = {}) {
  if (!isEnabled()) {
    throw new IpfsError(
      'IPFS publication is not enabled in this environment.', 'IPFS_DISABLED');
  }
  // Defence in depth. The route checks the ACL too; this refuses to publish on
  // an unasserted authorization rather than assuming a caller did its job.
  if (authorized !== true) {
    throw new IpfsError(
      'IPFS publication requires an authorised owner, issuing provider or admin.',
      'IPFS_NOT_AUTHORIZED');
  }
  // The opt-in. Never defaulted, never inferred from configuration.
  if (consentToPublicDisclosure !== true) {
    throw new IpfsError(
      'IPFS publication makes this certificate permanently public and readable by '
      + 'anyone holding its CID, outside this application\'s access control. It '
      + 'requires explicit per-request consent.',
      'IPFS_CONSENT_REQUIRED');
  }

  if (typeof filePath !== 'string' || !filePath) {
    throw new IpfsError('No certificate file was provided to publish.', 'IPFS_BAD_INPUT');
  }
  // The path decides which bytes leave the building permanently, so it is
  // re-checked here even though the route resolved it.
  const resolved = path.resolve(filePath);
  if (resolved !== UPLOADS_ROOT && !resolved.startsWith(UPLOADS_ROOT + path.sep)) {
    throw new IpfsError('Refusing to publish a file outside the uploads directory.', 'IPFS_PATH_REJECTED');
  }
  if (!fs.existsSync(resolved)) {
    throw new IpfsError('The certificate file could not be found on disk.', 'IPFS_FILE_MISSING');
  }
  const stat = fs.statSync(resolved);
  if (stat.size === 0) {
    throw new IpfsError('Refusing to publish an empty file.', 'IPFS_BAD_INPUT');
  }
  if (stat.size > MAX_PUBLISH_BYTES) {
    throw new IpfsError(
      `File is larger than the ${MAX_PUBLISH_BYTES}-byte publication limit.`, 'IPFS_TOO_LARGE');
  }

  const bytes = fs.readFileSync(resolved);
  // Recorded so a later fetch can be checked against what was published. This
  // is NOT the certificate's integrity fingerprint - fileAccess.cjs owns that -
  // it is provenance for the IPFS object.
  const sha256 = crypto.createHash('sha256').update(bytes).digest('hex');

  const form = new FormData();
  // The original filename is deliberately NOT sent: it is derived from a UUID,
  // but the uploads path also contains the provider's account id, and nothing
  // about the internal layout needs to become public.
  form.append('file', new Blob([bytes]), 'certificate');

  const response = await apiRequest('add?pin=true&cid-version=1&quiet=true', { body: form });
  const text = await response.text();

  let cid = null;
  for (const line of text.trim().split('\n')) {
    if (!line.trim()) continue;
    try {
      const parsed = JSON.parse(line);
      if (parsed && parsed.Hash) cid = parsed.Hash;
    } catch (_err) { /* a non-JSON line is not an answer */ }
  }
  if (!cid) {
    throw new IpfsError('The IPFS API returned no CID for the upload.', 'IPFS_NO_CID');
  }
  assertValidCid(cid);

  return {
    cid,
    bytes: stat.size,
    sha256,
    pinned: true,
    publishedAt: new Date().toISOString(),
    certificateId: certificate?.id || null,
    apiUrl: safeApiUrl(),
    warning:
      'This certificate is now public. Anyone holding the CID can fetch it from '
      + 'any IPFS gateway, and it cannot be recalled.',
  };
}

/**
 * Fetch a published object by CID.
 *
 * Safe by construction: the CID is validated before use, the response is size-
 * capped, and the bytes are returned to the caller rather than written
 * anywhere. Nothing here touches the uploads directory.
 */
async function fetchByCid(cid, { maxBytes = MAX_PUBLISH_BYTES } = {}) {
  assertValidCid(cid);
  const response = await apiRequest(`cat?arg=${encodeURIComponent(cid)}`);
  const buffer = Buffer.from(await response.arrayBuffer());
  if (buffer.length > maxBytes) {
    throw new IpfsError('The fetched object exceeds the size limit.', 'IPFS_TOO_LARGE');
  }
  return {
    cid,
    bytes: buffer.length,
    sha256: crypto.createHash('sha256').update(buffer).digest('hex'),
    content: buffer,
  };
}

/**
 * Unpin an object from THIS node.
 *
 * Named honestly. It does not delete the content from IPFS and cannot make a
 * published certificate private again - other nodes may hold copies, and the
 * CID remains a valid address forever. It only stops this node serving it.
 */
async function unpin(cid) {
  assertValidCid(cid);
  await apiRequest(`pin/rm?arg=${encodeURIComponent(cid)}`);
  return {
    cid,
    unpinned: true,
    caveat:
      'Unpinning removes this node\'s copy only. It does not delete the content '
      + 'from IPFS, does not affect copies held elsewhere, and does not make the '
      + 'certificate private again.',
  };
}

export {
  isEnabled,
  apiUrl,
  safeApiUrl,
  describeBackend,
  status,
  validateCid,
  assertValidCid,
  publishCertificate,
  fetchByCid,
  unpin,
  IpfsError,
  ENCRYPTION_REQUIREMENT,
  MAX_PUBLISH_BYTES,
  REQUEST_TIMEOUT_MS,
};
