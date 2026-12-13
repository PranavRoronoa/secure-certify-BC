import mongoose from 'mongoose';
import crypto from 'crypto';
import { loadEnvFile } from './utils/env.js';
import {
  User,
  Profile,
  UserRole,
  Certificate,
  AccessRequest,
  CertificateAccessGrant,
  CertificateBlockchainLedger,
  CertificateTrackingEvent,
  IssuerKey,
  DocumentAttestation,
  SecurityAuditEvent,
  SecurityAlert,
} from './models/index.js';

loadEnvFile();

// Default to the Dockerized MongoDB Community Server (see docker-compose.yml).
const DEFAULT_MONGO_URI = 'mongodb://root:securecertify@localhost:27017/securecertify?authSource=admin';
const MONGO_URI = process.env.MONGO_URI || DEFAULT_MONGO_URI;

const MODELS = {
  users: User,
  profiles: Profile,
  user_roles: UserRole,
  certificates: Certificate,
  access_requests: AccessRequest,
  certificate_access_grants: CertificateAccessGrant,
  certificate_blockchain_ledger: CertificateBlockchainLedger,
  // NOTE: certificate_tracking_events is deliberately absent from this map.
  // `MODELS` is the allowlist the generic POST /api/query endpoint resolves
  // tables against, and tracking rows carry actor identity — they must only be
  // reachable through the purpose-built, per-route authorized endpoints in
  // routes/certificateTracking.js. Registering it here would make the whole
  // trail readable by anything that can pass `authorizeDataRequest`.
  // The security_* collections (keys, attestations, audit, alerts) are absent
  // for the same reason: only routes/security.js may reach them.
};

let isConnected = false;

async function connectDB() {
  if (isConnected) return;
  try {
    mongoose.set('strictQuery', false);
    await mongoose.connect(MONGO_URI, { serverSelectionTimeoutMS: 10000 });
    isConnected = true;
    console.log('MongoDB connected successfully');
  } catch (err) {
    console.error(
      'FATAL: MongoDB connection failed. Is the Docker MongoDB container running?\n' +
        '  Run: docker compose up -d mongodb\n' +
        `  URI: ${MONGO_URI.replace(/\/\/.*@/, '//***@')}\n` +
        `  ${err.message}`
    );
    process.exit(1);
  }
}

// --- Query translation ----------------------------------------------------
// The pure request→Mongoose translation lives in utils/queryOptions.js so it
// can be unit-tested without importing this module (which connects to MongoDB
// on load). Re-exported here for the route and existing callers.
import {
  buildFilterConditions,
  buildSearchConditions,
  mergeConditions,
  buildSort,
  resolvePagination,
  escapeRegex,
  QueryError,
  DEFAULT_PAGE_SIZE,
  MAX_PAGE_SIZE,
  SAFETY_CAP,
} from './utils/queryOptions.js';

// --- Unique identifier helpers (CSPRNG-backed) ---------------------------

const USER_CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function generateUserCode() {
  let suffix = '';
  for (let i = 0; i < 8; i++) {
    suffix += USER_CODE_ALPHABET[crypto.randomInt(USER_CODE_ALPHABET.length)];
  }
  return `USR-${suffix}`;
}

async function generateUniqueUserCode() {
  for (let attempt = 0; attempt < 10; attempt++) {
    const code = generateUserCode();
    const existing = await User.findOne({ user_code: code }).lean();
    if (!existing) return code;
  }
  throw new Error('Failed to generate a unique user code after multiple attempts');
}

function generateQrToken() {
  return crypto.randomBytes(24).toString('base64url');
}

async function generateUniqueQrToken() {
  for (let attempt = 0; attempt < 10; attempt++) {
    const token = generateQrToken();
    const existing = await Certificate.findOne({ qr_token: token }).lean();
    if (!existing) return token;
  }
  throw new Error('Failed to generate a unique QR token after multiple attempts');
}

/**
 * Mints the reference printed on the certificate, e.g. `CERT-2026-00125`.
 *
 * This is not a secret and is not derived from a counter alone for security —
 * it is a human-transcribable reference that a verifier reads off paper and
 * types into the public tracker. It must therefore be (a) unique, (b) short
 * enough to read aloud, and (c) stable for the life of the certificate, because
 * it is printed on a document that may already be in someone's hand.
 *
 * Uniqueness comes from the highest existing number in the year plus an
 * existence check, rather than from a counter document, so it needs no extra
 * state and cannot drift out of step with the certificates table. Sequential
 * rather than random, because a certificate number a human has to copy should
 * look like a certificate number.
 *
 * Zero-padded to five digits so a lexicographic sort is also a numeric sort —
 * that is what makes "the highest this year" a single indexed query. Correct up
 * to 99999 certificates per year; beyond that the padding stops ordering, and
 * the year prefix keeps it unique regardless.
 */
async function generateUniqueRegistrationNumber({ year = new Date().getFullYear() } = {}) {
  const prefix = `CERT-${year}-`;
  const highest = await Certificate.findOne({
    registration_number: { $regex: `^${prefix}\\d{5}$` },
  })
    .sort({ registration_number: -1 })
    .select('registration_number')
    .lean();

  const lastNumber = highest?.registration_number
    ? Number.parseInt(String(highest.registration_number).slice(prefix.length), 10)
    : 0;

  for (let offset = 1; offset <= 20; offset++) {
    const candidate = `${prefix}${String(lastNumber + offset).padStart(5, '0')}`;
    const existing = await Certificate.findOne({ registration_number: candidate }).lean();
    if (!existing) return candidate;
  }
  throw new Error('Failed to generate a unique registration number');
}

// --- Tracking event identifiers -------------------------------------------
// Runtime writes use a random id. The migration needs a *deterministic* one so
// that re-running it against an already-migrated database is a no-op rather
// than a duplicate: the same (certificate, position) pair always maps to the
// same id, so an upsert overwrites in place.
function generateTrackingEventId() {
  return crypto.randomUUID();
}

function deterministicTrackingEventId(certificateId, position) {
  return `trk-${crypto
    .createHash('sha256')
    .update(`${certificateId}::${position}`)
    .digest('hex')
    .slice(0, 32)}`;
}

// --- Student UID generation (CSPRNG-backed) -------------------------------
//
// A Student UID is a permanent, publicly-transcribable identifier: it is
// printed on certificates, typed into the public tracker, and quoted in
// support conversations. That drives two properties which pull in opposite
// directions, so both are called out explicitly.
//
// Readable: purely alphanumeric and zero-padded to a fixed width, so it can be
// read aloud and copied off paper without ambiguity, and it always satisfies
// STUDENT_UID_PATTERN.
//
// Unguessable: drawn from the CSPRNG, NOT from a counter. The previous
// implementation took "highest existing number + 1", which made every UID
// predictable to anyone who could sign up and see their own — a sequential
// identifier leaks the size of the student body and lets an attacker walk
// existing students' UIDs, which are the exact values the public verify
// endpoints accept. Eight digits is ~10^8 values for a population in the
// thousands, so collisions are rare enough that the check-and-retry below is
// effectively never exercised — but it is the database, not this function,
// that makes uniqueness a guarantee (see the partial unique index on
// Profile.student_uid).
const STUDENT_UID_MIN = 10000000;
const STUDENT_UID_MAX = 100000000;
const STUDENT_UID_ATTEMPTS = 12;

function generateStudentUid() {
  return String(crypto.randomInt(STUDENT_UID_MIN, STUDENT_UID_MAX));
}

async function generateUniqueStudentUid({ attempts = STUDENT_UID_ATTEMPTS } = {}) {
  for (let attempt = 0; attempt < attempts; attempt++) {
    const uid = generateStudentUid();
    const existing = await Profile.exists({ student_uid: uid });
    if (!existing) return uid;
  }
  throw new Error('Failed to generate a unique student UID after multiple attempts');
}

// --- Startup readiness ----------------------------------------------------
// The server waits on this promise before accepting requests, mirroring the
// SQLite layer's `ready` export. Connects to MongoDB and builds indexes.
//
// The Student UID backfill is deliberately NOT run here. This module is the
// database layer, and it is imported by the migration scripts, which need to
// observe the un-repaired state in order for --dry-run and --verify to mean
// anything. A backfill chained onto this promise would repair the data before
// the first line of the script ran, so it would always report "nothing to do"
// and always verify clean. The bootstrap in index.js owns that step instead.
const ready = (async () => {
  await connectDB();
  await Promise.all([
    User.init(),
    Profile.init(),
    UserRole.init(),
    Certificate.init(),
    AccessRequest.init(),
    CertificateAccessGrant.init(),
    CertificateBlockchainLedger.init(),
    CertificateTrackingEvent.init(),
    IssuerKey.init(),
    DocumentAttestation.init(),
    SecurityAuditEvent.init(),
    SecurityAlert.init(),
  ]);
})();
ready.catch((err) => {
  console.error('FATAL: failed to initialize the database:', err);
});

export {
  MODELS,
  buildFilterConditions,
  buildSearchConditions,
  mergeConditions,
  buildSort,
  resolvePagination,
  escapeRegex,
  QueryError,
  DEFAULT_PAGE_SIZE,
  MAX_PAGE_SIZE,
  SAFETY_CAP,
  generateUniqueUserCode,
  generateQrToken,
  generateUniqueQrToken,
  generateUniqueRegistrationNumber,
  generateTrackingEventId,
  deterministicTrackingEventId,
  generateStudentUid,
  generateUniqueStudentUid,
  MONGO_URI,
  ready,
};