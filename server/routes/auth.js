import crypto from 'crypto';
import express from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { User, Profile, UserRole } from '../models/index.js';
import { generateUniqueUserCode, generateUniqueStudentUid } from '../db.js';
import { loadEnvFile } from '../utils/env.js';
import { rateLimit } from '../utils/rateLimit.js';

loadEnvFile();

const router = express.Router();

const JWT_SECRET = process.env.JWT_SECRET && process.env.JWT_SECRET.trim();
if (!JWT_SECRET) {
  console.error(
    'FATAL: JWT_SECRET is not set. Add JWT_SECRET=<a long random value> to secure-certify-main/.env before starting the server.'
  );
  process.exit(1);
}

import * as tokenBlacklist from '../utils/tokenBlacklist.js';

const MIN_PASSWORD_LENGTH = 8;
const MAX_PASSWORD_LENGTH = 72;

function normalizeEmail(value) {
  return typeof value === 'string' ? value.trim().toLowerCase() : '';
}

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// Roles an account may claim for itself at sign-up. `student_admin` is
// deliberately absent: it is granted by an existing admin, or claimed only by
// the very first account on an empty registry (see resolveRoleToAssign).
const SELF_SERVE_ROLES = ['student', 'interviewer', 'certificate_provider'];

// Kept in step with STUDENT_UID_PATTERN in middleware/authorize.js and in
// models/Profile.js. It is no longer used to validate inbound input — nobody
// can supply a UID any more — only to assert that a UID the generator minted
// is in the shape every other layer expects.
const STUDENT_UID_PATTERN = /^[A-Z0-9][A-Z0-9-]{2,31}$/;

const loginLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 10,
  keyFn: (req) => `${req.ip}:${normalizeEmail(req.body?.email)}`,
});
const signupLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 20,
  keyFn: (req) => req.ip,
});

function generateUUID() {
  return crypto.randomUUID();
}

/**
 * Decides the role a new account gets, before any row is written.
 *
 * Returning null means "this sign-up is not allowed to claim that role", which
 * the caller turns into a 400. Resolving this first is deliberate: the role
 * decides whether the account needs a Student UID, and an account that already
 * has a User and Profile row but no valid role is an orphan nobody can sign in
 * to, so there must be no writes before this returns.
 */
async function resolveRoleToAssign(requestedRole) {
  if (!requestedRole) return null;
  if (SELF_SERVE_ROLES.includes(requestedRole)) return requestedRole;
  if (requestedRole === 'student_admin') {
    const existingAdmins = await UserRole.countDocuments({ role: 'student_admin' });
    if (existingAdmins === 0) return 'student_admin';
  }
  return null;
}

// A Student UID is minted by the server, once, at registration. It is never
// read from the request body.
//
// Three consequences are worth spelling out, because each one is a property
// something else depends on:
//
//   * The client cannot choose it. A sign-up that carries `data.student_uid` is
//     rejected outright rather than quietly ignored — silently dropping the
//     value would leave the applicant believing they had reserved an
//     identifier, which is precisely the failure mode an institution-number
//     workflow would create. There is no privileged variant of this endpoint;
//     the backfill in services/studentUids.js is the only other writer.
//   * It is permanent. The UID is what a certificate is issued against and what
//     a verifier reads off paper, so it must survive every later profile edit.
//     The write path in middleware/authorize.js rejects `student_uid`
//     unconditionally, and models/Profile.js validates the shape, so the only
//     way a UID changes is by editing the database directly.
//   * It is a hard precondition for issuance. authorizeCertificates refuses to
//     issue a certificate to a profile without a UID rather than guessing one,
//     so every student account must have exactly one.
const SIGNUP_UID_ATTEMPTS = 5;

router.post('/signup', signupLimiter, async (req, res) => {
  const { email: rawEmail, password, data } = req.body;
  const email = normalizeEmail(rawEmail);
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

  if (!EMAIL_PATTERN.test(email)) {
    return res.status(400).json({ error: 'Please provide a valid email address' });
  }

  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
    return res
      .status(400)
      .json({ error: `Password must be at least ${MIN_PASSWORD_LENGTH} characters` });
  }
  if (typeof password === 'string' && password.length > MAX_PASSWORD_LENGTH) {
    return res
      .status(400)
      .json({ error: `Password must be at most ${MAX_PASSWORD_LENGTH} characters` });
  }

  if (data && Object.prototype.hasOwnProperty.call(data, 'student_uid')) {
    return res.status(400).json({
      error:
        'A Student UID is issued automatically and cannot be chosen at sign-up. Remove the student_uid field and try again.',
    });
  }

  try {
    const existing = await User.findOne({ email }).collation({ locale: 'en', strength: 2 }).lean();
    if (existing) return res.status(400).json({ error: 'User already exists' });

    const roleToAssign = await resolveRoleToAssign(data?.role);
    if (data?.role && !roleToAssign) {
      return res.status(400).json({ error: 'Invalid or disallowed role for self-registration' });
    }

    const id = generateUUID();
    const hashedPassword = await bcrypt.hash(password, 10);
    const userCode = await generateUniqueUserCode();
    const fullName = String(data?.full_name || '').slice(0, 200);
    const avatarUrl = String(data?.avatar_url || '').slice(0, 1000);

    // A duplicate-key error on `student_uid` is the unique index doing its job
    // on a collision the pre-check missed (two concurrent sign-ups drawing the
    // same value). Rolling a fresh UID and replaying the whole insert is safe
    // because nothing outside this request can observe the half-built account:
    // the email is still free, the id is still unused, and the user holds no
    // token until the response is sent.
    let studentUid = null;
    for (let attempt = 1; ; attempt++) {
      studentUid = roleToAssign === 'student' ? await generateUniqueStudentUid() : null;

      if (studentUid !== null && !STUDENT_UID_PATTERN.test(studentUid)) {
        // The generator and the pattern are maintained together; if they ever
        // drift, fail loudly rather than persisting a UID no other layer can
        // read back (issuance resolves the UID from the profile, and the public
        // verify routes match it exactly).
        throw new Error(`Generated an out-of-range Student UID: ${studentUid}`);
      }

      try {
        await User.create({ id, email, encrypted_password: hashedPassword, user_code: userCode });

        if (data) {
          await Profile.create({
            id,
            email,
            full_name: fullName,
            avatar_url: avatarUrl,
            student_uid: studentUid,
          });
          if (roleToAssign) {
            await UserRole.create({ id: generateUUID(), user_id: id, role: roleToAssign });
          }
        }
        break;
      } catch (writeErr) {
        // A partial write leaves a half-created account behind; clean it up so
        // a retry is possible rather than a permanent JWT-less orphan.
        await User.deleteOne({ id });
        await Profile.deleteOne({ id });
        await UserRole.deleteOne({ user_id: id });

        const isUidCollision =
          writeErr &&
          writeErr.code === 11000 &&
          writeErr.keyPattern &&
          writeErr.keyPattern.student_uid != null;
        if (isUidCollision && attempt < SIGNUP_UID_ATTEMPTS) continue;
        throw writeErr;
      }
    }

    const token = jwt.sign({ id, email, jti: crypto.randomUUID() }, JWT_SECRET, { expiresIn: '7d' });
    // The UID is echoed back so the client can display the identifier the
    // account was issued without a second round-trip. It is the server's value
    // regardless of what was sent in `data`.
    const user = { id, email, user_code: userCode, user_metadata: data || {} };
    if (roleToAssign === 'student') user.student_uid = studentUid;
    res.json({ user, session: { access_token: token, user } });
  } catch (err) {
    if (err && err.code === 11000) {
      return res.status(409).json({ error: 'That email or identifier is already in use by another account.' });
    }
    console.error('Signup error:', err);
    res.status(500).json({ error: 'Could not complete sign up. Please try again.' });
  }
});

router.post('/login', loginLimiter, async (req, res) => {
  const { email: rawEmail, password } = req.body;
  const email = normalizeEmail(rawEmail);
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });

  try {
    const users = await User.find({ email }).collation({ locale: 'en', strength: 2 }).lean();
    if (users.length === 0) return res.status(400).json({ error: 'Invalid credentials' });

    if (users.length > 1) {
      console.error(
        `Ambiguous login: ${users.length} accounts differ only by email casing for "${email}".`
      );
      return res.status(409).json({
        error: 'This email is registered more than once. Please contact an administrator.',
      });
    }

    const user = users[0];
    const match = await bcrypt.compare(password, user.encrypted_password);
    if (!match) return res.status(400).json({ error: 'Invalid credentials' });

    const token = jwt.sign({ id: user.id, email: user.email, jti: crypto.randomUUID() }, JWT_SECRET, { expiresIn: '7d' });
    const responseUser = { id: user.id, email: user.email, user_code: user.user_code };
    res.json({ user: responseUser, session: { access_token: token, user: responseUser } });
  } catch (err) {
    console.error('Login error:', err);
    res.status(500).json({ error: 'Could not complete sign in. Please try again.' });
  }
});

router.post('/logout', (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (token) tokenBlacklist.add(token);
  res.json({ success: true });
});

router.get('/session', async (req, res) => {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token || tokenBlacklist.has(token)) return res.json({ session: null });

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    const user = await User.findOne({ id: decoded.id }).lean();
    if (!user) return res.json({ session: null });

    res.json({
      session: {
        access_token: token,
        user: { id: decoded.id, email: decoded.email, user_code: user.user_code },
      },
    });
  } catch (err) {
    res.json({ session: null });
  }
});

export { router, JWT_SECRET, tokenBlacklist };