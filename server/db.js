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
        `  URI: ${MONGO_URI}\n` +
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
    registration_number: { $regex: `^${prefix}\d{5}$` },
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

// --- Student UID auto-generation (sequential numeric) --------------------
const STUDENT_UID_BASE = 100001;

async function generateStudentUid() {
  const profiles = await Profile.find({ student_uid: { $ne: null } }).select('student_uid').lean();
  let maxNum = STUDENT_UID_BASE - 1;
  const used = new Set();
  for (const p of profiles) {
    const uid = p.student_uid;
    if (uid === null || uid === undefined) continue;
    const num = parseInt(String(uid), 10);
    if (!isNaN(num)) {
      used.add(String(num));
      if (num > maxNum) maxNum = num;
    }
  }
  let candidate = maxNum + 1;
  for (let attempt = 0; attempt < 1000; attempt++) {
    if (!used.has(String(candidate))) return String(candidate);
    candidate++;
  }
  throw new Error('Failed to generate a unique student UID after multiple attempts');
}

// --- Startup readiness ----------------------------------------------------
// The server waits on this promise before accepting requests, mirroring the
// SQLite layer's `ready` export. Connects to MongoDB and builds indexes.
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
  MONGO_URI,
  ready,
};