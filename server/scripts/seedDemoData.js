/*
 * Adds demo accounts and certificates: 20 students, 3 administrators, 5
 * interviewers, 1 certificate provider (the issuer the certificates need) and
 * 10 certificates per student.
 *
 *   DEMO_PASSWORD='<password>' node server/scripts/seedDemoData.js
 *
 * The database is the one in MONGO_URI, as for the server itself. Additive and
 * safe to re-run: accounts are matched by email, and each demo student is only
 * topped up to 10 demo certificates. Existing data is never changed.
 */

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import bcrypt from 'bcryptjs';
import mongoose from 'mongoose';
import {
  ready,
  generateUniqueUserCode,
  generateUniqueStudentUid,
  generateUniqueQrToken,
  generateUniqueRegistrationNumber,
} from '../db.js';
import { User, Profile, UserRole, Certificate } from '../models/index.js';
import { anchorCertificate } from '../services/ledger.js';
import { recordTrackingEvent } from '../services/tracking.js';

const CERTIFICATES_PER_STUDENT = 10;
const UPLOADS_ROOT = path.resolve(import.meta.dirname, '..', '..', 'uploads');

const STUDENTS = [
  'Aarav Kumar', 'Diya Sharma', 'Vivaan Raman', 'Ananya Iyer', 'Arjun Nair',
  'Ishita Menon', 'Karthik Subramanian', 'Meera Pillai', 'Rohan Das', 'Sneha Reddy',
  'Aditya Verma', 'Priya Krishnan', 'Nikhil Joshi', 'Kavya Suresh', 'Rahul Bose',
  'Lakshmi Narayan', 'Sanjay Mohan', 'Divya Balan', 'Harish Babu', 'Nandini Rao',
];
const ADMINS = ['Meenakshi Sundaram', 'Vikram Shetty', 'Farah Ahmed'];
const INTERVIEWERS = ['Daniel Joseph', 'Pooja Malhotra', 'Imran Sheikh', 'Grace Thomas', 'Suresh Kannan'];

const COURSES = [
  'Python Programming', 'Data Structures and Algorithms', 'Web Development',
  'Database Management Systems', 'Cloud Computing Fundamentals', 'Cyber Security Essentials',
  'Machine Learning Basics', 'Blockchain Technology', 'Software Engineering',
  'Computer Networks', 'Operating Systems', 'Java Programming',
  'UI/UX Design', 'DevOps Practices', 'Communication Skills',
];

/** A one-page PDF. `lines` must be plain ASCII. */
function buildPdf(lines) {
  const text = lines
    .map((line, i) => {
      const escaped = line.replace(/[\\()]/g, '\\$&');
      return `BT /F1 ${i === 0 ? 24 : 14} Tf 72 ${740 - i * 36} Td (${escaped}) Tj ET`;
    })
    .join('\n');
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
    `<< /Length ${Buffer.byteLength(text)} >>\nstream\n${text}\nendstream`,
  ];

  let pdf = '%PDF-1.4\n';
  const offsets = objects.map((body, i) => {
    const offset = Buffer.byteLength(pdf);
    pdf += `${i + 1} 0 obj\n${body}\nendobj\n`;
    return offset;
  });
  const xrefAt = Buffer.byteLength(pdf);
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  pdf += offsets.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`).join('');
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xrefAt}\n%%EOF\n`;
  return Buffer.from(pdf);
}

async function ensureAccount({ email, fullName, role, passwordHash }) {
  const existing = await User.findOne({ email }).lean();
  if (existing) {
    const [profile, roleRow] = await Promise.all([
      Profile.findOne({ id: existing.id }).lean(),
      UserRole.findOne({ user_id: existing.id }).lean(),
    ]);
    if (!profile || roleRow?.role !== role) {
      throw new Error(`${email} already exists but is not a complete ${role} account`);
    }
    return { id: existing.id, userCode: existing.user_code, studentUid: profile.student_uid, created: false };
  }

  const id = crypto.randomUUID();
  const userCode = await generateUniqueUserCode();
  const studentUid = role === 'student' ? await generateUniqueStudentUid() : null;
  await User.create({ id, email, encrypted_password: passwordHash, user_code: userCode });
  await Profile.create({ id, email, full_name: fullName, student_uid: studentUid });
  await UserRole.create({ id: crypto.randomUUID(), user_id: id, role });
  return { id, userCode, studentUid, created: true };
}

async function issueCertificate({ provider, student, studentName, course, issuedAt }) {
  const id = crypto.randomUUID();
  const registrationNumber = await generateUniqueRegistrationNumber();
  const pdf = buildPdf([
    'Certificate of Completion (DEMO)',
    `Awarded to: ${studentName}`,
    `Student UID: ${student.studentUid}`,
    `Course: ${course}`,
    `Issued on: ${issuedAt.toISOString().slice(0, 10)}`,
    `Certificate number: ${registrationNumber}`,
    'Demo data for testing. Not a real qualification.',
  ]);

  const relative = `certificates/${provider.id}/${crypto.randomUUID()}.pdf`;
  const filePath = path.join(UPLOADS_ROOT, relative);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, pdf);

  const sha256 = crypto.createHash('sha256').update(pdf).digest('hex');
  const qrToken = await generateUniqueQrToken();

  await Certificate.create({
    id,
    provider_id: provider.id,
    student_id: student.id,
    student_uid: student.studentUid,
    certificate_name: course,
    registration_number: registrationNumber,
    file_url: `http://localhost:3001/uploads/${relative}`,
    file_type: 'pdf',
    status: 'issued',
    issued_at: issuedAt,
    sha256_hash: sha256,
    qr_token: qrToken,
  });

  const actor = { id: provider.id, userCode: provider.userCode, role: 'certificate_provider' };
  await recordTrackingEvent(id, 'issued', actor, { status: 'issued', provider: provider.id });

  const anchor = await anchorCertificate({
    certificateId: id,
    certificateReference: qrToken,
    sha256Hash: sha256,
  });
  await Certificate.updateOne(
    { id },
    {
      $set: {
        blockchain_status: 'anchored',
        blockchain_tx_hash: anchor.txHash,
        blockchain_anchored_at: anchor.anchoredAt,
        blockchain_reference: qrToken,
      },
    }
  );
  await recordTrackingEvent(id, 'anchored', actor, { txHash: anchor.txHash });
}

async function main() {
  const password = process.env.DEMO_PASSWORD || '';
  if (password.length < 8 || password.length > 72) {
    throw new Error('Set DEMO_PASSWORD (8-72 characters); it becomes the password of every new demo account');
  }

  await ready;
  const passwordHash = await bcrypt.hash(password, 10);
  let createdAccounts = 0;
  let createdCertificates = 0;

  async function account(prefix, index, fullName, role) {
    const email = `${prefix}${String(index + 1).padStart(2, '0')}@demo.test`;
    const result = await ensureAccount({ email, fullName, role, passwordHash });
    if (result.created) createdAccounts++;
    return result;
  }

  const provider = await account('provider', 0, 'Demo Institute of Technology', 'certificate_provider');
  for (const [i, name] of ADMINS.entries()) await account('admin', i, name, 'student_admin');
  for (const [i, name] of INTERVIEWERS.entries()) await account('interviewer', i, name, 'interviewer');

  for (const [i, name] of STUDENTS.entries()) {
    const student = await account('student', i, name, 'student');
    const held = await Certificate.find({ student_id: student.id, provider_id: provider.id })
      .select('certificate_name')
      .lean();
    const taken = new Set(held.map((c) => c.certificate_name));
    // Start each student at a different course so the records are not identical.
    const courses = COURSES.map((_, k) => COURSES[(i + k) % COURSES.length])
      .filter((course) => !taken.has(course))
      .slice(0, Math.max(0, CERTIFICATES_PER_STUDENT - held.length));

    for (const [k, course] of courses.entries()) {
      const issuedAt = new Date(Date.now() - ((courses.length - k) * 30 + i) * 86400000);
      await issueCertificate({ provider, student, studentName: name, course, issuedAt });
      createdCertificates++;
    }
    console.log(`${name}  ${student.studentUid}  ${held.length + courses.length} certificates`);
  }

  console.log(`Created ${createdAccounts} accounts and ${createdCertificates} certificates.`);
}

main()
  .catch((err) => {
    console.error(err.message);
    process.exitCode = 1;
  })
  .finally(() => mongoose.disconnect());
