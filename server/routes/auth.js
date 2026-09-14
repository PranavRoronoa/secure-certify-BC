import crypto from 'crypto';
import express from 'express';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { User, Profile, UserRole } from '../models/index.js';
import { generateUniqueUserCode } from '../db.js';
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
// Student UIDs are user-chosen identifiers used to address a student. They
// must be plain ASCII, upper-case safe and reasonably short so they render
// cleanly in QR verifications and audit trails.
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

  try {
    const existing = await User.findOne({ email }).collation({ locale: 'en', strength: 2 }).lean();
    if (existing) return res.status(400).json({ error: 'User already exists' });

    const requestedStudentUid =
      data && typeof data.student_uid === 'string' ? data.student_uid.trim().toUpperCase() : '';
    if (requestedStudentUid && !STUDENT_UID_PATTERN.test(requestedStudentUid)) {
      return res.status(400).json({
        error: 'Student UID must be 3-32 characters using letters, numbers and dashes, starting with a letter or number',
      });
    }
    if (requestedStudentUid) {
      const uidClash = await Profile.findOne({ student_uid: requestedStudentUid }).lean();
      if (uidClash) {
        return res.status(409).json({ error: 'That Student UID is already in use by another account. Please choose a different one.' });
      }
    }

    const id = generateUUID();
    const hashedPassword = await bcrypt.hash(password, 10);
    const userCode = await generateUniqueUserCode();

    try {
      await User.create({ id, email, encrypted_password: hashedPassword, user_code: userCode });

      if (data) {
        await Profile.create({
          id,
          email,
          full_name: String(data.full_name || '').slice(0, 200),
          avatar_url: String(data.avatar_url || '').slice(0, 1000),
          student_uid: requestedStudentUid || null,
        });
        if (data.role) {
          const SELF_SERVE_ROLES = ['student', 'interviewer', 'certificate_provider'];
          let roleToAssign = null;
          if (SELF_SERVE_ROLES.includes(data.role)) {
            roleToAssign = data.role;
          } else if (data.role === 'student_admin') {
            const existingAdmins = await UserRole.countDocuments({ role: 'student_admin' });
            if (existingAdmins === 0) roleToAssign = 'student_admin';
          }
          if (!roleToAssign) {
            return res.status(400).json({ error: 'Invalid or disallowed role for self-registration' });
          }
          await UserRole.create({ id: generateUUID(), user_id: id, role: roleToAssign });
        }
      }
    } catch (writeErr) {
      // A partial write leaves a half-created account behind; clean it up so a
      // retry is possible rather than a permanent JWT-less orphan.
      await User.deleteOne({ id });
      await Profile.deleteOne({ id });
      await UserRole.deleteOne({ user_id: id });
      throw writeErr;
    }

    const token = jwt.sign({ id, email, jti: crypto.randomUUID() }, JWT_SECRET, { expiresIn: '7d' });
    const user = { id, email, user_code: userCode, user_metadata: data || {} };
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