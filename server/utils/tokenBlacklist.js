import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import jwt from 'jsonwebtoken';

// --- Revoked session tokens -----------------------------------------------
//
// Replaces the plain in-memory Set that used to hold logged-out tokens. That
// had two problems, and this module exists to fix both:
//
//   1. A logout was undone by the next server restart. The Set lived only in
//      process memory, so once the process died the token was accepted again
//      for the remainder of its 7-day life.
//   2. It grew without bound. Nothing was ever removed, so every logout for
//      the lifetime of the process added an entry that was never reclaimed.
//
// The interface is deliberately unchanged - `.has(token)` and `.add(token)` -
// so authorize and the /session route call it exactly as before.
//
// What is stored is the SHA-256 of the token, never the token itself.

const STORE_PATH = path.resolve(import.meta.dirname, '..', '..', 'revoked-tokens.json');

const FALLBACK_TTL_MS = 7 * 24 * 60 * 60 * 1000;
const PRUNE_INTERVAL_MS = 60 * 60 * 1000;

/** SHA-256 of the token. The stored key is never the token itself. */
function fingerprint(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

function expiryOf(token) {
  try {
    const decoded = jwt.decode(token);
    if (decoded && typeof decoded.exp === 'number') return decoded.exp * 1000;
  } catch (err) {
    // fall through to the bounded default
  }
  return Date.now() + FALLBACK_TTL_MS;
}

/** fingerprint -> expiry in ms. */
let revoked = new Map();

function load() {
  try {
    if (!fs.existsSync(STORE_PATH)) return;
    const parsed = JSON.parse(fs.readFileSync(STORE_PATH, 'utf-8'));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return;

    const now = Date.now();
    for (const [key, expiresAt] of Object.entries(parsed)) {
      if (typeof expiresAt === 'number' && expiresAt > now) revoked.set(key, expiresAt);
    }
  } catch (err) {
    console.warn(
      'Revoked-token store could not be read; previously revoked tokens will be accepted until they expire:',
      err && err.message ? err.message : err
    );
  }
}

function persist() {
  try {
    const tmp = `${STORE_PATH}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify(Object.fromEntries(revoked)), 'utf-8');
    fs.renameSync(tmp, STORE_PATH);
  } catch (err) {
    console.warn(
      'Revoked-token store could not be written; this logout will not survive a restart:',
      err && err.message ? err.message : err
    );
  }
}

function prune() {
  const now = Date.now();
  let removed = 0;
  for (const [key, expiresAt] of revoked) {
    if (expiresAt <= now) {
      revoked.delete(key);
      removed++;
    }
  }
  return removed;
}

function add(token) {
  if (!token) return;
  revoked.set(fingerprint(token), expiryOf(token));
  prune();
  persist();
}

function has(token) {
  if (!token) return false;
  const key = fingerprint(token);
  const expiresAt = revoked.get(key);
  if (expiresAt === undefined) return false;

  if (expiresAt <= Date.now()) {
    revoked.delete(key);
    return false;
  }
  return true;
}

load();

const size = () => revoked.size;

const pruneTimer = setInterval(() => {
  if (prune() > 0) persist();
}, PRUNE_INTERVAL_MS);
pruneTimer.unref();

export { add, has, size, prune, STORE_PATH };