#!/usr/bin/env node
/*
 * SecureCertify — live security smoke suite.
 *
 * Spawns the real Express + MongoDB server on an ephemeral port against a
 * dedicated test database, then exercises the invariants that previously lived
 * in the legacy SQLite B1-B15 suites and are now preserved in the Mongoose
 * server. Requires a running MongoDB container:
 *
 *     docker compose up -d mongodb
 *     npm test
 *
 * The suite uses its own database (`securecertify_test`) so nothing it writes
 * pollutes development data. The legacy `tests/security/` suites remain in the
 * repository as documentation of the original security model; they target the
 * retired SQLite layer and are not executed.
 */
import { spawn } from 'child_process';
import http from 'http';
import path from 'path';
import crypto from 'crypto';
import fs from 'fs';

const PROJECT_ROOT = path.resolve(import.meta.dirname, '..');
const PORT = 3999;
const BASE = `http://127.0.0.1:${PORT}`;
const MONGO_URI = process.env.SMOKE_MONGO_URI || 'mongodb://root:securecertify@localhost:27017/securecertify_test?authSource=admin';
const JWT_SECRET = crypto.randomBytes(32).toString('hex');

let passed = 0;
let failed = 0;
function check(name, ok, extra) {
  if (ok) {
    passed++;
    console.log(`  PASS  ${name}`);
  } else {
    failed++;
    console.log(`  FAIL  ${name}${extra ? ` :: ${extra}` : ''}`);
  }
}

async function post(url, body, token) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${BASE}${url}`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body || {}),
  });
  return { status: res.status, body: await res.json() };
}

async function get(url, token) {
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${BASE}${url}`, { method: 'GET', headers });
  return { status: res.status, body: await res.json() };
}

async function patch(url, body, token) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`${BASE}${url}`, {
    method: 'PATCH',
    headers,
    body: JSON.stringify(body || {}),
  });
  return { status: res.status, body: await res.json() };
}

async function query(token, table, method, payload) {
  return post('/api/query', { table, method, columns: '*', filters: [], ...payload }, token);
}

function waitForServer(child) {
  return new Promise((resolve, reject) => {
    let data = '';
    const timer = setTimeout(() => reject(new Error('server did not start in time')), 30000);
    child.stdout.on('data', (chunk) => {
      data += chunk;
      if (data.includes('listening on port')) {
        clearTimeout(timer);
        resolve();
      }
    });
    child.on('error', reject);
  });
}

function uniqueEmail(prefix) {
  return `${prefix}-${crypto.randomBytes(6).toString('hex')}@example.com`;
}

/**
 * Reads a student's issued Student UID from their own profile.
 *
 * The UID is minted by the server at registration and is no longer something a
 * test can choose, so every fixture that needs one has to fetch it. Reading it
 * through the generic query API also keeps this honest: if the UID were not
 * actually persisted to the profile, this would return null and the issuance
 * assertions downstream would fail rather than pass on a hardcoded value.
 */
async function readStudentUid(token, userId) {
  const r = await query(token, 'profiles', 'select', {
    filters: [{ type: 'eq', column: 'id', value: userId }],
  });
  return r.status === 200 && r.body.data && r.body.data[0]
    ? r.body.data[0].student_uid
    : null;
}

async function main() {
  console.log('SecureCertify — live security smoke (Express + MongoDB)');
  console.log(`  base    : ${BASE}  db: ${MONGO_URI.replace(/\/\/[^@/]*@/, '//***@')}`);
  console.log('');

  // Drop the test DB before each run so leftover UIDs from a prior run
  // never cause false failures (sparse unique indexes, UID uniqueness, etc.).
  const { MongoClient } = await import('mongodb');
  const mg = new MongoClient(MONGO_URI);
  await mg.connect();
  await mg.db().dropDatabase().catch(() => {});
  await mg.close();

  // Stand-in for the AI service: it "reads" whatever certificate number the
  // uploaded file names.
  const aiStub = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      const id = (body.match(/CERT-\d{4}-\d{5}/) || [null])[0];
      res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify({ status: 'ok', confidence: 0.9, fields: { certificate_id: id } }));
    });
  });
  await new Promise((resolve) => aiStub.listen(0, '127.0.0.1', resolve));
  const AI_SERVICE_URL = `http://127.0.0.1:${aiStub.address().port}`;

  const server = spawn(process.execPath, [path.join('server', 'index.js')], {
    cwd: PROJECT_ROOT,
    env: {
      ...process.env, MONGO_URI, JWT_SECRET, PORT: String(PORT),
      AI_SERVICE_URL, AI_SERVICE_DISABLED: 'false', TRUST_PROXY_HOPS: '1',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  server.stderr.on('data', (chunk) => process.stderr.write(chunk));

  // Set inside the try for the lifecycle block; the finally only removes a
  // directory when one was actually created, so a failing run cancels the
  // cleanup instead of deleting the whole uploads tree.
  let lifecycleProviderId = null;
  let ppProviderId = null;

  try {
    await waitForServer(server);

    // 1. Unauthenticated access is rejected.
    let r = await post('/api/query', { table: 'profiles', method: 'select', columns: '*', filters: [] });
    check('unauthenticated /api/query is 401', r.status === 401);

    // 2. Unauthenticated profile read returns nothing.
    const session = await fetch(`${BASE}/auth/v1/session`).then((x) => x.json());
    check('no session without a token', session && session.session === null);

    // 3. Signup creates a session and a code; profile row created from `data`.
    const email = uniqueEmail('stu');
    const signup = await post('/auth/v1/signup', {
      email,
      password: 'Password123!',
      data: { full_name: 'Smoke Student' },
    });
    const stuId = signup.body.user && signup.body.user.id;
    const stuToken = signup.body.session && signup.body.session.access_token;
    check('signup returns a session', r = Boolean(stuId && stuToken), JSON.stringify(signup.body));
    check('signup generates a USR- code', r = Boolean(signup.body.user && /^USR-/.test(signup.body.user.user_code)));

    // 4. Assign a role through the generic query API (self-service path).
    r = await query(stuToken, 'user_roles', 'insert', { data: { user_id: stuId, role: 'student' } });
    check('self role insert succeeds', r.status === 200 && Array.isArray(r.body.data));

    // 5. A student can read only their own profile.
    r = await query(stuToken, 'profiles', 'select', { filters: [{ type: 'eq', column: 'id', value: stuId }] });
    check('student reads own profile', r.status === 200 && r.body.data.length === 1 && r.body.data[0].id === stuId);

    r = await query(stuToken, 'profiles', 'select', { filters: [{ type: 'eq', column: 'id', value: 'someone-else' }] });
    check('student cannot read another profile', r.status === 403 || r.body.data.length === 0);

    // 6. A student cannot read the whole roles table (no directory).
    r = await query(stuToken, 'user_roles', 'select', {});
    check('student cannot list all roles', r.status === 403 || r.body.data.length === 0);

    // 7. Public QR verification of an unknown token is NOT_FOUND, not a leak.
    r = await get('/api/verify/does-not-exist');
    check('unknown QR token returns NOT_FOUND', r.status === 404 && r.body.data && r.body.data.result === 'NOT_FOUND');

    // 8. Anonymous users cannot reach certificate routes.
    r = await get('/api/certificates/some-id/download');
    check('anonymous download is 401', r.status === 401);

    // 9. Logout revokes the token.
    r = await post('/auth/v1/logout', {}, stuToken);
    check('logout succeeds', r.status === 200);
    r = await post('/auth/v1/logout', {});
    const loggedOutSession = await fetch(`${BASE}/auth/v1/session`, { headers: { Authorization: `Bearer ${stuToken}` } }).then((x) => x.json());
    check('session gone after logout', loggedOutSession.session === null);

    // 10. Signup rejects a duplicate email (case-insensitively).
    const dup = await post('/auth/v1/signup', { email: email.toUpperCase(), password: 'Password123!' });
    check('duplicate email rejected', dup.status === 400 || dup.status === 409);

    // 11. Weak password rejected.
    const weak = await post('/auth/v1/signup', { email: uniqueEmail('weak'), password: 'short' });
    check('weak password rejected', weak.status === 400);

    // 12. The Student UID is issued by the server, once, and is unique.
    //
    //     These assertions replaced a pair that used to sign up two students
    //     with the same hand-picked UID and check the second was refused. A
    //     client can no longer supply one at all, so the property to test is
    //     that the server's own values never collide — and that the values it
    //     does issue are not a guessable sequence.
    const uidA = await post('/auth/v1/signup', {
      email: uniqueEmail('uid-a'),
      password: 'Password123!',
      data: { full_name: 'A', role: 'student' },
    });
    const uidAResolved = await readStudentUid(uidA.body.session.access_token, uidA.body.user.id);
    check('student A is issued a UID by the server', uidA.status === 200 && /^[A-Z0-9][A-Z0-9-]{2,31}$/.test(uidAResolved || ''), String(uidAResolved));
    check('signup echoes the issued UID', uidA.body.user && uidA.body.user.student_uid === uidAResolved, JSON.stringify(uidA.body.user));

    const uidB = await post('/auth/v1/signup', {
      email: uniqueEmail('uid-b'),
      password: 'Password123!',
      data: { full_name: 'B', role: 'student' },
    });
    const uidBResolved = await readStudentUid(uidB.body.session.access_token, uidB.body.user.id);
    check('a second student gets a different UID', uidBResolved && uidBResolved !== uidAResolved, `${uidAResolved} vs ${uidBResolved}`);

    // The old generator handed out 100001, 100002, ... A UID that increments
    // by one is both guessable and a count of the student body, so assert the
    // issued value is not the first number of that sequence.
    check('issued UIDs are not a guessable sequence', !/^1000\d\d$/.test(uidAResolved || ''), String(uidAResolved));

    // A client that tries to choose its own UID is refused outright rather
    // than silently ignored — being ignored would leave the applicant believing
    // they had reserved an identifier.
    const chosen = await post('/auth/v1/signup', {
      email: uniqueEmail('uid-choose'),
      password: 'Password123!',
      data: { full_name: 'Chooser', role: 'student', student_uid: 'CHOSEN-BY-CLIENT' },
    });
    check('a client-supplied student_uid is rejected', chosen.status === 400 && /cannot be chosen/i.test(chosen.body.error || ''), JSON.stringify(chosen.body));

    const twoNoUid = await post('/auth/v1/signup', {
      email: uniqueEmail('no-uid'),
      password: 'Password123!',
      data: { full_name: 'No UID' },
    });
    check('a signup with no declared role is still allowed', twoNoUid.status === 200);
    const noUidResolved = await readStudentUid(twoNoUid.body.session.access_token, twoNoUid.body.user.id);
    check('a non-student account is not issued a UID', twoNoUid.status === 200 && noUidResolved === null, String(noUidResolved));

    // +++++++++++++ Certificate lifecycle 2.0 ++++++++++++++++++++++++++++++
    // A fresh provider + student pair, real files on disk, and the issuance
    // path the frontend uses (hash computed server-side from the same bytes
    // any later verification recomputes).

    const lcProviderEmail = uniqueEmail('lc-prov');
    const lcProv = await post('/auth/v1/signup', {
      email: lcProviderEmail,
      password: 'Password123!',
      data: { full_name: 'Lifecycle Provider' },
    });
    const lcProvId = lcProv.body.user && lcProv.body.user.id;
    lifecycleProviderId = lcProvId;
    const lcProvToken = lcProv.body.session && lcProv.body.session.access_token;
    r = await query(lcProvToken, 'user_roles', 'insert', { data: { user_id: lcProvId, role: 'certificate_provider' } });
    check('lifecycle: provider role assigned', r.status === 200 && Array.isArray(r.body.data));

    const lcStudentEmail = uniqueEmail('lc-stu');
    const lcStu = await post('/auth/v1/signup', {
      email: lcStudentEmail,
      password: 'Password123!',
      data: { full_name: 'Lifecycle Student', role: 'student' },
    });
    const lcStuId = lcStu.body.user && lcStu.body.user.id;
    const lcStuToken = lcStu.body.session && lcStu.body.session.access_token;
    // The UID the server issued, not one this test chose: issuance resolves the
    // holder's UID from their profile and refuses to accept anything else, so
    // the certificate insert below has to use the real value.
    const lcStuUid = await readStudentUid(lcStuToken, lcStuId);
    check('lifecycle: student was issued a UID', /^[A-Z0-9][A-Z0-9-]{2,31}$/.test(lcStuUid || ''), String(lcStuUid));
    // The role is requested at sign-up and the server records it in the same
    // transaction, so there is nothing for the account to insert afterwards. The
    // role is read back through the generic API to confirm it landed, rather
    // than re-inserting it — a second insert would be refused, and quietly
    // ignoring that refusal is how a test ends up passing on a role it never
    // actually set.
    r = await query(lcStuToken, 'user_roles', 'select', {
      filters: [{ type: 'eq', column: 'user_id', value: lcStuId }],
    });
    check(
      'lifecycle: student role assigned at sign-up',
      r.status === 200 && r.body.data.length === 1 && r.body.data[0].role === 'student',
      JSON.stringify(r.body)
    );

    const lcUploadDir = path.join(PROJECT_ROOT, 'uploads', 'certificates', lcProvId);
    fs.mkdirSync(lcUploadDir, { recursive: true });
    fs.writeFileSync(path.join(lcUploadDir, 'lifecycle.pdf'), '%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n');
    fs.writeFileSync(path.join(lcUploadDir, 'lifecycle-replacement.pdf'), '%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n');

    const certUrl = `http://localhost:3001/uploads/certificates/${lcProvId}/lifecycle.pdf`;
    r = await query(lcProvToken, 'certificates', 'insert', {
      data: {
        student_uid: lcStuUid,
        student_id: lcStuId,
        certificate_name: 'Lifecycle Test Certificate',
        file_url: certUrl,
        file_type: 'pdf',
        status: 'issued',
        issued_at: new Date().toISOString(),
      },
    });
    const lifeCert = r.body.data && r.body.data[0];
    check('lifecycle: certificate issued with qr_token + fingerprint', r.status === 200 && lifeCert && lifeCert.id && lifeCert.qr_token && lifeCert.sha256_hash);

    // Without an expiry the record verifies as VALID.
    r = await get(`/api/verify/${lifeCert.qr_token}`);
    check('lifecycle: no expiry verifies VALID', r.status === 200 && r.body.data && r.body.data.result === 'VALID');

    // Setting an expiry in the past flips the verdict to EXPIRED. The file
    // and its fingerprint are unchanged.
    r = await patch(`/api/certificates/${lifeCert.id}`, { valid_until: new Date(Date.now() - 86400000).toISOString() }, lcProvToken);
    check('lifecycle: set expiry via PATCH', r.status === 200 && r.body.data && r.body.data.valid_until);

    r = await get(`/api/verify/${lifeCert.qr_token}`);
    check('lifecycle: past expiry verifies EXPIRED', r.status === 200 && r.body.data && r.body.data.result === 'EXPIRED' && r.body.data.validity && r.body.data.validity.result === 'EXPIRED', JSON.stringify(r.body.data));

    // Protected fields are rejected, not silently dropped.
    r = await patch(`/api/certificates/${lifeCert.id}`, { qr_token: 'forged' }, lcProvToken);
    check('lifecycle: protected field rejected', r.status === 400);
    r = await patch(`/api/certificates/${lifeCert.id}`, { student_uid: 'SMOKE-UID-OTHER' }, lcProvToken);
    check('lifecycle: student_uid not editable', r.status === 400);

    // Renaming works and is recorded in the audit trail.
    r = await patch(`/api/certificates/${lifeCert.id}`, { certificate_name: 'Renamed Lifecycle Certificate' }, lcProvToken);
    check('lifecycle: rename via PATCH', r.status === 200 && r.body.data.certificate_name === 'Renamed Lifecycle Certificate');

    r = await get(`/api/certificates/${lifeCert.id}/events`, lcProvToken);
    const lcEvents = r.body.data && r.body.data.events ? r.body.data.events : [];
    check(
      'lifecycle: audit trail records issued + edits',
      Array.isArray(lcEvents) && lcEvents.some((e) => e.action === 'issued') && lcEvents.some((e) => e.action === 'metadata_updated'),
    );

    // Anonymous callers cannot read the audit trail.
    r = await get(`/api/certificates/${lifeCert.id}/events`);
    check('lifecycle: audit trail requires auth', r.status === 401);

    // The authenticated integrity endpoint reports the same computed validity.
    r = await get(`/api/certificates/${lifeCert.id}/verify-integrity`, lcProvToken);
    check('lifecycle: verify-integrity reports EXPIRED', r.status === 200 && r.body.data && r.body.data.validity && r.body.data.validity.result === 'EXPIRED', JSON.stringify(r.body));

    // Supersession now works on the default local backend (previously it
    // returned 409 CHAIN_BACKEND_REQUIRED).
    const replacementUrl = `http://localhost:3001/uploads/certificates/${lcProvId}/lifecycle-replacement.pdf`;
    r = await query(lcProvToken, 'certificates', 'insert', {
      data: {
        student_uid: lcStuUid,
        student_id: lcStuId,
        certificate_name: 'Lifecycle Replacement',
        file_url: replacementUrl,
        file_type: 'pdf',
        status: 'issued',
        issued_at: new Date().toISOString(),
      },
    });
    const replacement = r.body.data && r.body.data[0];
    check('lifecycle: replacement issued', r.status === 200 && replacement && replacement.id);

    r = await post(`/api/certificates/${lifeCert.id}/blockchain/supersede`, { replacementCertificateId: replacement.id }, lcProvToken);
    const lcSupersede = r.body.data;
    check(
      'lifecycle: local supersede succeeds',
      r.status === 200 && lcSupersede && lcSupersede.superseded === true && lcSupersede.oldCertificateId === lifeCert.id && lcSupersede.newCertificateId === replacement.id,
      JSON.stringify(r.body),
    );

    r = await get(`/api/verify/${lifeCert.qr_token}`);
    check(
      'lifecycle: superseded original verifies SUPERSEDED',
      r.status === 200 && r.body.data && r.body.data.result === 'SUPERSEDED' && r.body.data.validity && r.body.data.validity.supersededBy && r.body.data.validity.supersededBy.certificateName === 'Lifecycle Replacement',
      JSON.stringify(r.body.data),
    );
    r = await get(`/api/verify/${replacement.qr_token}`);
    check('lifecycle: replacement verifies VALID', r.status === 200 && r.body.data && r.body.data.result === 'VALID');

    r = await get(`/api/certificates/${lifeCert.id}/events`, lcProvToken);
    const postSupersede = (r.body.data && r.body.data.events ? r.body.data.events : []).map((e) => e.action);
    r = await get(`/api/certificates/${replacement.id}/events`, lcProvToken);
    const replacementActions = (r.body.data && r.body.data.events ? r.body.data.events : []).map((e) => e.action);
    check(
      'lifecycle: supersede writes events on both records',
      postSupersede.includes('superseded') && replacementActions.includes('replaced_certificate'),
      JSON.stringify({ original: postSupersede, replacement: replacementActions }),
    );

    // Revoking an already-superseded certificate still leaves the verdict
    // SUPERSEDED — the decision record states supersession outranks revocation.
    r = await post(`/api/certificates/${lifeCert.id}/revoke`, {}, lcProvToken);
    check('lifecycle: superseded certificate can still be revoked', r.status === 200);
    r = await get(`/api/verify/${lifeCert.qr_token}`);
    check('lifecycle: revoked superseded original still SUPERSEDED', r.status === 200 && r.body.data && r.body.data.result === 'SUPERSEDED', JSON.stringify(r.body.data));

    // A draft has not been issued, so neither public nor upload verification
    // may vouch for it, even though the file and fingerprint are intact.
    const draftBytes = '%PDF-1.4\n% draft\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n';
    fs.writeFileSync(path.join(lcUploadDir, 'lifecycle-draft.pdf'), draftBytes);
    r = await query(lcProvToken, 'certificates', 'insert', {
      data: {
        student_uid: lcStuUid,
        student_id: lcStuId,
        certificate_name: 'Lifecycle Draft',
        file_url: `http://localhost:3001/uploads/certificates/${lcProvId}/lifecycle-draft.pdf`,
        file_type: 'pdf',
        status: 'draft',
      },
    });
    const draft = r.body.data && r.body.data[0];
    check('lifecycle: draft saved', r.status === 200 && draft && draft.qr_token, JSON.stringify(r.body));

    r = await get(`/api/verify/${draft.qr_token}`);
    check('lifecycle: draft does not verify VALID by QR', r.status === 200 && r.body.data.result === 'DRAFT', `result=${r.body.data && r.body.data.result}`);

    const draftForm = new FormData();
    draftForm.append('file', new Blob([draftBytes], { type: 'application/pdf' }), 'draft.pdf');
    const draftUpload = await fetch(`${BASE}/api/certificate-verification/upload`, {
      method: 'POST',
      headers: { Authorization: `Bearer ${lcProvToken}` },
      body: draftForm,
    }).then((x) => x.json());
    check('lifecycle: draft does not verify by upload', draftUpload.data && draftUpload.data.result === 'DRAFT', `result=${draftUpload.data && draftUpload.data.result}`);

    // A stored file that no longer matches its fingerprint, or is gone, must
    // change the headline result and not only the integrity detail.
    const checkedPath = path.join(lcUploadDir, 'lifecycle-integrity.pdf');
    fs.writeFileSync(checkedPath, '%PDF-1.4\n% integrity\n%%EOF\n');
    r = await query(lcProvToken, 'certificates', 'insert', {
      data: {
        student_uid: lcStuUid,
        student_id: lcStuId,
        certificate_name: 'Lifecycle Integrity',
        file_url: `http://localhost:3001/uploads/certificates/${lcProvId}/lifecycle-integrity.pdf`,
        file_type: 'pdf',
        status: 'issued',
        issued_at: new Date().toISOString(),
      },
    });
    const checked = r.body.data && r.body.data[0];
    const qrResult = async () => (await get(`/api/verify/${checked.qr_token}`)).body.data.result;
    let seen = await qrResult();
    check('integrity: intact file verifies VALID', seen === 'VALID', `result=${seen}`);

    fs.appendFileSync(checkedPath, '% altered\n');
    seen = await qrResult();
    check('integrity: altered file overrides VALID', seen === 'FILE_INTEGRITY_MISMATCH', `result=${seen}`);

    await patch(`/api/certificates/${checked.id}`, { valid_until: new Date(Date.now() - 86400000).toISOString() }, lcProvToken);
    seen = await qrResult();
    check('integrity: altered file overrides EXPIRED', seen === 'FILE_INTEGRITY_MISMATCH', `result=${seen}`);

    fs.rmSync(checkedPath);
    seen = await qrResult();
    check('integrity: missing file is not reported as checked', seen === 'FILE_MISSING', `result=${seen}`);

    await post(`/api/certificates/${checked.id}/revoke`, {}, lcProvToken);
    seen = await qrResult();
    check('integrity: revocation still outranks a file problem', seen === 'REVOKED', `result=${seen}`);

    // Certificate numbers are sequential, so naming one must not reveal whose
    // it is to an account with no claim on it.
    const unrelatedAccount = await post('/auth/v1/signup', {
      email: uniqueEmail('outsider'),
      password: 'Password123!',
      data: { full_name: 'Unrelated Person', role: 'student' },
    });
    const uploadAs = async (token, bytes) => {
      const form = new FormData();
      form.append('file', new Blob([bytes], { type: 'application/pdf' }), 'check.pdf');
      return fetch(`${BASE}/api/certificate-verification/upload`, {
        method: 'POST', headers: { Authorization: `Bearer ${token}` }, body: form,
      }).then((x) => x.json()).then((x) => x.data);
    };
    const namesIt = `%PDF-1.4\n% ${replacement.registration_number}\n%%EOF\n`;
    const secrets = ['Lifecycle Replacement', lcStuUid, 'Lifecycle Student', replacement.id];
    const leaked = (data) => secrets.filter((value) => JSON.stringify(data).includes(value));

    const guessed = await uploadAs(unrelatedAccount.body.session.access_token, namesIt);
    check('privacy: guessed number still gets a verdict', guessed && guessed.match.found === true && Boolean(guessed.result));
    check('privacy: guessed number reveals no holder details', leaked(guessed).length === 0 && guessed.match.detailsWithheld === true, `leaked=${leaked(guessed).join(', ')}`);
    const byOwner = await uploadAs(lcStuToken, namesIt);
    check('privacy: the holder sees the details', byOwner.match.certificateName === 'Lifecycle Replacement' && !byOwner.match.detailsWithheld);
    const byIssuer = await uploadAs(lcProvToken, namesIt);
    check('privacy: the issuer sees the details', byIssuer.match.certificateName === 'Lifecycle Replacement');
    const withFile = await uploadAs(unrelatedAccount.body.session.access_token, fs.readFileSync(path.join(lcUploadDir, 'lifecycle.pdf')));
    check('privacy: whoever uploads the original file sees the details', Boolean(withFile.match.certificateName) && !withFile.match.detailsWithheld);

    // Behind the proxy every connection comes from one address, so limits must
    // follow the address the proxy forwards.
    const loginFrom = async (base, email, forwarded) => (await fetch(`${base}/auth/v1/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Forwarded-For': forwarded },
      body: JSON.stringify({ email, password: 'wrong-password' }),
    })).status;
    const target = uniqueEmail('limit');
    let status;
    for (let i = 0; i < 11; i += 1) status = await loginFrom(BASE, target, '203.0.113.9');
    check('limits: repeated guesses are blocked', status === 429, `status=${status}`);
    status = await loginFrom(BASE, target, '198.51.100.7');
    check('limits: another client is not locked out', status === 400, `status=${status}`);
    status = await loginFrom(BASE, target, '198.51.100.99, 203.0.113.9');
    check('limits: a forged forwarded entry does not escape the block', status === 429, `status=${status}`);

    // Reached directly, the header is the caller's own claim and is ignored.
    const directPort = PORT - 1;
    const direct = spawn(process.execPath, [path.join('server', 'index.js')], {
      cwd: PROJECT_ROOT,
      env: { ...process.env, MONGO_URI, JWT_SECRET, PORT: String(directPort), TRUST_PROXY_HOPS: '0' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    try {
      await waitForServer(direct);
      for (let i = 0; i < 11; i += 1) status = await loginFrom(`http://127.0.0.1:${directPort}`, target, `192.0.2.${i}`);
      check('limits: without a proxy a forged header changes nothing', status === 429, `status=${status}`);
    } finally {
      direct.kill('SIGTERM');
    }

    // Cross-provider edit is denied.
    const lcOtherEmail = uniqueEmail('lc-other');
    const lcOther = await post('/auth/v1/signup', {
      email: lcOtherEmail,
      password: 'Password123!',
      data: { full_name: 'Other Provider' },
    });
    const lcOtherToken = lcOther.body.session && lcOther.body.session.access_token;
    r = await query(lcOtherToken, 'user_roles', 'insert', { data: { user_id: lcOther.body.user.id, role: 'certificate_provider' } });
    check('lifecycle: second provider role assigned', r.status === 200 && Array.isArray(r.body.data));
    r = await patch(`/api/certificates/${replacement.id}`, { certificate_name: 'Hijack' }, lcOtherToken);
    check('lifecycle: cross-provider edit denied', r.status === 403);

    // +++++++++++++ Certificate Provider Panel ++++++++++++++++++++++++++++
    // Exercises the fail-closed provider-scoped endpoints: student lookup,
    // the dashboard aggregate, the status-computed certificate list, the
    // full details read, and the audit feed. Cross-provider and anonymous
    // accesses are checked at each level.

    const ppProviderEmail = uniqueEmail('pp-prov');
    const ppProv = await post('/auth/v1/signup', {
      email: ppProviderEmail,
      password: 'Password123!',
      data: { full_name: 'Panel Provider' },
    });
    const ppProvId = ppProv.body.user && ppProv.body.user.id;
    ppProviderId = ppProvId;
    const ppProvToken = ppProv.body.session && ppProv.body.session.access_token;
    r = await query(ppProvToken, 'user_roles', 'insert', { data: { user_id: ppProvId, role: 'certificate_provider' } });
    check('provider-panel: provider role assigned', r.status === 200 && Array.isArray(r.body.data));

    const ppStudentEmail = uniqueEmail('pp-stu');
    const ppStu = await post('/auth/v1/signup', {
      email: ppStudentEmail,
      password: 'Password123!',
      data: { full_name: 'Panel Student', role: 'student' },
    });
    const ppStuId = ppStu.body.user && ppStu.body.user.id;
    const ppStuToken = ppStu.body.session && ppStu.body.session.access_token;
    const ppStuUid = await readStudentUid(ppStuToken, ppStuId);
    check('provider-panel: student was issued a UID', /^[A-Z0-9][A-Z0-9-]{2,31}$/.test(ppStuUid || ''), String(ppStuUid));
    r = await query(ppStuToken, 'user_roles', 'select', {
      filters: [{ type: 'eq', column: 'user_id', value: ppStuId }],
    });
    check(
      'provider-panel: student role assigned at sign-up',
      r.status === 200 && r.body.data.length === 1 && r.body.data[0].role === 'student',
      JSON.stringify(r.body)
    );

    const ppUploadDir = path.join(PROJECT_ROOT, 'uploads', 'certificates', ppProvId);
    fs.mkdirSync(ppUploadDir, { recursive: true });
    fs.writeFileSync(path.join(ppUploadDir, 'panel.pdf'), '%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n');
    fs.writeFileSync(path.join(ppUploadDir, 'panel-valid.pdf'), '%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\n%%EOF\n');

    const ppUrl1 = `http://localhost:3001/uploads/certificates/${ppProvId}/panel.pdf`;
    r = await query(ppProvToken, 'certificates', 'insert', {
      data: {
        student_uid: ppStuUid,
        student_id: ppStuId,
        certificate_name: 'Panel Valid Certificate',
        file_url: ppUrl1,
        file_type: 'pdf',
        status: 'issued',
        issued_at: new Date().toISOString(),
      },
    });
    const ppCert1 = r.body.data && r.body.data[0];
    const ppUrl2 = `http://localhost:3001/uploads/certificates/${ppProvId}/panel-valid.pdf`;
    r = await query(ppProvToken, 'certificates', 'insert', {
      data: {
        student_uid: ppStuUid,
        student_id: ppStuId,
        certificate_name: 'Panel Expired Certificate',
        file_url: ppUrl2,
        file_type: 'pdf',
        status: 'issued',
        issued_at: new Date().toISOString(),
        valid_until: new Date(Date.now() - 86400000).toISOString(),
      },
    });
    const ppCert2 = r.body.data && r.body.data[0];
    check('provider-panel: two certificates issued', r.status === 200 && ppCert1 && ppCert1.id && ppCert2 && ppCert2.id);

    // A public QR verification records a public_verified event for the audit
    // role filter to surface.
    await get(`/api/verify/${ppCert1.qr_token}`);

    // Student lookup: found / not found / belongs-to-a-non-student / anon.
    r = await get(`/api/providers/students/${ppStuUid}`, ppProvToken);
    check('provider-panel: student lookup returns safe student record', r.status === 200 && r.body.data && r.body.data.fullName === 'Panel Student' && r.body.data.role === 'student' && r.body.data.studentUid === ppStuUid && r.body.data.id && !('email' in r.body.data), JSON.stringify(r.body.data));
    r = await get('/api/providers/students/NO-SUCH-UID-9', ppProvToken);
    check('provider-panel: student lookup 404', r.status === 404);
    r = await get(`/api/providers/students/${ppStuUid}`);
    check('provider-panel: student lookup requires auth', r.status === 401);
    r = await get(`/api/providers/students/${ppStuUid}`, ppStuToken);
    check('provider-panel: student lookup requires provider role', r.status === 403);

    // Dashboard aggregate + cross-provider isolation.
    r = await get('/api/providers/dashboard', ppProvToken);
    const ppCounts = r.body.data && r.body.data.counts;
    check(
      'provider-panel: dashboard counts computed server-side',
      r.status === 200 && ppCounts && ppCounts.total === 2 && ppCounts.valid === 1 && ppCounts.expired === 1 && ppCounts.notAnchored === 2 && ppCounts.integrityChecked === 2 && ppCounts.integrityMismatches === 0,
      JSON.stringify(ppCounts),
    );
    check(
      'provider-panel: dashboard carries attention + recent + activity',
      r.body.data && r.body.data.recentCertificates.length === 2
        && r.body.data.attention.some((a) => a.reason === 'expired')
        && r.body.data.activity.some((a) => a.action === 'public_verified'),
      JSON.stringify(r.body.data && { attn: r.body.data.attention, act: r.body.data.activity && r.body.data.activity.map((a) => a.action) }),
    );
    r = await get('/api/providers/dashboard', lcOtherToken);
    check('provider-panel: dashboard isolated by provider', r.status === 200 && r.body.data.counts.total === 0, JSON.stringify(r.body.data && r.body.data.counts));

    // List with server-computed statuses + filters + pagination.
    r = await get('/api/providers/certificates', ppProvToken);
    const ppRow1 = r.body.data && r.body.data.rows && r.body.data.rows[0];
    check(
      'provider-panel: list rows carry statuses, no secrets',
      r.status === 200 && r.body.data.total === 2
        && ppRow1 && ppRow1.validity && ppRow1.validity.result && ppRow1.integrity && ppRow1.integrity.result && ppRow1.ledger && ppRow1.ledger.result
        && !('qr_token' in ppRow1) && !('file_url' in ppRow1) && !('sha256_hash' in ppRow1) && !('student_id' in ppRow1),
      JSON.stringify(ppRow1),
    );
    r = await get('/api/providers/certificates?validity=EXPIRED', ppProvToken);
    check('provider-panel: list filters by validity', r.body.data.total === 1 && r.body.data.rows[0].validity.result === 'EXPIRED', JSON.stringify(r.body.data));
    r = await get('/api/providers/certificates?q=Valid', ppProvToken);
    check('provider-panel: list search by name', r.body.data.total === 1 && r.body.data.rows[0].certificateName.includes('Valid'), JSON.stringify(r.body.data));
    r = await get('/api/providers/certificates?sort=oldest&page=2&perPage=1', ppProvToken);
    check('provider-panel: list pagination', r.body.data.page === 2 && r.body.data.rows.length === 1 && r.body.data.total === 2, JSON.stringify(r.body.data));
    r = await get('/api/providers/certificates', lcOtherToken);
    check('provider-panel: list isolated by provider', r.status === 200 && r.body.data.total === 0);
    r = await get('/api/providers/certificates');
    check('provider-panel: list requires auth', r.status === 401);

    // Details + ownership gates.
    r = await get(`/api/certificates/${ppCert1.id}/details`, ppProvToken);
    const ppDetails = r.body.data;
    check(
      'provider-panel: details expose file + hashes + qr to owner',
      r.status === 200 && ppDetails
        && ppDetails.file.fileSize > 0 && ppDetails.file.missing === false
        && ppDetails.integrity.storedHash && ppDetails.integrity.result === 'MATCH'
        && ppDetails.ledger.result === 'NOT_ANCHORED'
        && ppDetails.providerName === 'Panel Provider'
        && !!ppDetails.qrToken && ppDetails.validity.result === 'VALID' && ppDetails.supersededBy === null,
      JSON.stringify(ppDetails && { f: ppDetails.file, integ: ppDetails.integrity, ledger: ppDetails.ledger, v: ppDetails.validity, pn: ppDetails.providerName }),
    );
    r = await get(`/api/certificates/${ppCert1.id}/details`, lcOtherToken);
    check('provider-panel: details denied for another provider', r.status === 403);
    r = await get(`/api/certificates/${ppCert1.id}/details`);
    check('provider-panel: details requires auth', r.status === 401);

    // Audit feed + scoping.
    r = await get('/api/providers/audit', ppProvToken);
    const ppActions = r.body.data && r.body.data.events ? r.body.data.events.map((e) => e.action) : [];
    check(
      'provider-panel: audit feed covers issued + public_verified',
      r.status === 200 && r.body.data.total >= 2 && ppActions.includes('issued') && ppActions.includes('public_verified'),
      JSON.stringify(ppActions),
    );
    r = await get(`/api/providers/audit?certificateId=${ppCert1.id}`, ppProvToken);
    check('provider-panel: audit scoped to a certificate', r.body.data.events.every((e) => e.certificateId === ppCert1.id) && r.body.data.events.some((e) => e.action === 'public_verified'), JSON.stringify(r.body.data && r.body.data.events && r.body.data.events.map((e) => e.action)));
    r = await get(`/api/providers/audit?certificateId=${ppCert1.id}`, lcOtherToken);
    check('provider-panel: audit on foreign certificate denied', r.status === 403);
    r = await get('/api/providers/audit?actorRole=public', ppProvToken);
    check('provider-panel: audit filters by actor role', r.status === 200 && r.body.data.events.every((e) => e.by === null), JSON.stringify(r.body.data && r.body.data.events && r.body.data.events.map((e) => e.by)));
    r = await get('/api/providers/audit');
    check('provider-panel: audit requires auth', r.status === 401);

    // =======================================================================
    // Student UID immutability + admin/interviewer student search.
    //
    // Two properties that only matter together. The UID is what a certificate
    // is issued against and what a verifier reads off paper, so it must be
    // permanent — which means no caller, admin included, may write it. And it
    // must be findable, so the roles that legitimately need to identify a
    // student can search for one without that search becoming a way to read
    // the whole registry.
    // =======================================================================
    console.log('\n--- student UID + search ---');

    // Fixtures local to this block. An admin and an interviewer, created here
    // rather than reused from the tracking section below so this block does not
    // depend on fixtures it does not own.
    const suAdmin = await post('/auth/v1/signup', {
      email: uniqueEmail('su-admin'),
      password: 'Password123!',
      data: { full_name: 'Search Admin', role: 'student_admin' },
    });
    const admToken = suAdmin.body.session && suAdmin.body.session.access_token;
    const admId = suAdmin.body.user && suAdmin.body.user.id;
    check('uid: the first account may claim the admin role', suAdmin.status === 200 && Boolean(admToken));

    const suIv = await post('/auth/v1/signup', {
      email: uniqueEmail('su-iv'),
      password: 'Password123!',
      data: { full_name: 'Search Interviewer', role: 'interviewer' },
    });
    const suIvToken = suIv.body.session && suIv.body.session.access_token;
    check('uid: an interviewer may self-register', suIv.status === 200 && Boolean(suIvToken));

    // -- a real UID that no longer belongs to a student --------------------
    // Only a student sign-up is issued a UID, so an account that holds one but
    // is no longer a student can only be made by promoting one away. The UID is
    // deliberately left in place: the interesting case is an account the lookup
    // *can* resolve by UID and must still refuse on role, not a lookup that
    // simply finds nothing.
    const demoted = await post('/auth/v1/signup', {
      email: uniqueEmail('demoted'),
      password: 'Password123!',
      data: { full_name: 'Demoted', role: 'student' },
    });
    const demotedUid = await readStudentUid(demoted.body.session.access_token, demoted.body.user.id);
    r = await get(`/api/providers/students/${demotedUid}`, ppProvToken);
    check('uid: a demoted account resolves as a student until the role changes', r.status === 200 && r.body.data.role === 'student');

    const demoteRes = await query(admToken, 'user_roles', 'update', {
      filters: [{ type: 'eq', column: 'user_id', value: demoted.body.user.id }],
      data: { role: 'certificate_provider' },
    });
    check('uid: an admin can move an account off the student role', demoteRes.status === 200, JSON.stringify(demoteRes.body));

    r = await get(`/api/providers/students/${demotedUid}`, ppProvToken);
    check('uid: a real UID on a non-student is refused 422, not found', r.status === 422 && r.body.code === 'NOT_A_STUDENT', JSON.stringify(r.body));

    r = await get('/api/students/search?q=' + encodeURIComponent(demotedUid), admToken);
    check('uid: admin search still finds the account by its retained UID', r.status === 200 && r.body.data.some((x) => x.id === demoted.body.user.id && x.role === 'certificate_provider'), JSON.stringify(r.body.data));

    r = await get('/api/students/search?q=' + encodeURIComponent(demotedUid), suIvToken);
    check('uid: interviewer search drops the account once it is not a student', r.status === 200 && !r.body.data.some((x) => x.id === demoted.body.user.id), JSON.stringify(r.body.data.map((x) => x.role)));

    // -- immutability ------------------------------------------------------
    r = await query(ppStuToken, 'profiles', 'update', {
      filters: [{ type: 'eq', column: 'id', value: ppStuId }],
      data: { full_name: 'Panel Student' },
    });
    check('uid: full_name remains editable', r.status === 200, JSON.stringify(r.body));

    r = await query(ppStuToken, 'profiles', 'update', {
      filters: [{ type: 'eq', column: 'id', value: ppStuId }],
      data: { student_uid: 'STOLEN-BY-STUDENT' },
    });
    check('uid: a student cannot change their own UID', r.status === 403 && /cannot be changed/i.test(r.body.error || ''), JSON.stringify(r.body));

    // The decisive part: an admin has no override either. An override is
    // indistinguishable from a bug at the point of use, and nothing in the
    // product needs one.
    //
    // The admin targets *their own* profile on purpose. The generic query API
    // already refuses to let anyone update a profile but their own, so an
    // attempt against another account would be refused by that rule before the
    // UID rule was ever reached — the assertion would pass for the wrong reason
    // and would keep passing if the UID rule were deleted. Against their own
    // profile, nothing else can refuse it, so the 403 here can only have come
    // from the UID rule.
    r = await query(admToken, 'profiles', 'update', {
      filters: [{ type: 'eq', column: 'id', value: admId }],
      data: { student_uid: 'SET-BY-ADMIN' },
    });
    check('uid: an admin cannot set a UID on their own profile either', r.status === 403 && /cannot be changed/i.test(r.body.error || ''), JSON.stringify(r.body));
    const adminUid = await readStudentUid(admToken, admId);
    check('uid: the admin was not issued a UID by that attempt', adminUid === null, String(adminUid));

    // And the value is genuinely untouched, not merely reported as rejected.
    const uidAfterAttempts = await readStudentUid(ppStuToken, ppStuId);
    check('uid: unchanged after both attempts', uidAfterAttempts === ppStuUid, `${ppStuUid} -> ${uidAfterAttempts}`);

    // The UID is returned on a read, which is what the profile page renders.
    r = await query(ppStuToken, 'profiles', 'select', {
      filters: [{ type: 'eq', column: 'id', value: ppStuId }],
    });
    check('uid: readable on the owner profile', r.status === 200 && r.body.data[0].student_uid === ppStuUid);

    // -- search: who may search -------------------------------------------
    r = await get('/api/students/search?q=Panel');
    check('search: anonymous is 401', r.status === 401);
    r = await get('/api/students/search?q=Panel', ppStuToken);
    check('search: a student may not search', r.status === 403, JSON.stringify(r.body));
    r = await get('/api/students/search?q=Panel', ppProvToken);
    check('search: a provider may not search', r.status === 403, JSON.stringify(r.body));
    r = await get('/api/students/search?q=Panel', admToken);
    check('search: an admin may search', r.status === 200, JSON.stringify(r.body));
    r = await get('/api/students/search?q=Panel', suIvToken);
    check('search: an interviewer may search', r.status === 200, JSON.stringify(r.body));

    // -- search: matching --------------------------------------------------
    r = await get('/api/students/search?q=' + encodeURIComponent('Panel Stu'), admToken);
    check('search: partial name matches', r.status === 200 && r.body.data.some((x) => x.id === ppStuId), JSON.stringify(r.body.data));

    const ppEmailRow = (await query(admToken, 'profiles', 'select', {
      filters: [{ type: 'eq', column: 'id', value: ppStuId }],
    })).body.data[0].email;
    r = await get('/api/students/search?q=' + encodeURIComponent(ppEmailRow.split('@')[0].slice(0, 12)), admToken);
    check('search: partial email matches', r.status === 200 && r.body.data.some((x) => x.id === ppStuId), JSON.stringify(r.body.data));

    r = await get('/api/students/search?q=' + encodeURIComponent(ppStuUid), admToken);
    check('search: exact UID matches, and only that account', r.status === 200 && r.body.data.length === 1 && r.body.data[0].id === ppStuId, JSON.stringify(r.body.data));

    r = await get('/api/students/search?q=' + encodeURIComponent(ppStuUid.toLowerCase()), admToken);
    check('search: UID match is case-insensitive', r.status === 200 && r.body.data[0]?.id === ppStuId, JSON.stringify(r.body.data));

    // A partial UID must NOT return near-miss students. An 8-digit space has
    // plenty of 4-digit collisions, so a substring match would answer with an
    // arbitrary-looking page of the wrong people.
    r = await get('/api/students/search?q=' + encodeURIComponent(ppStuUid.slice(0, 4)), admToken);
    check('search: a partial UID does not match by substring', r.status === 200 && !r.body.data.some((x) => x.id === ppStuId), JSON.stringify(r.body.data.map((x) => x.student_uid)));

    // -- search: input handling --------------------------------------------
    r = await get('/api/students/search?q=' + encodeURIComponent('.*'), admToken);
    check('search: regex metacharacters are matched literally', r.status === 200 && r.body.total === 0, JSON.stringify(r.body.total));
    r = await get('/api/students/search?q=' + encodeURIComponent('a'.repeat(5000)), admToken);
    check('search: an over-long term is truncated, not fatal', r.status === 200);
    r = await get('/api/students/search?sortColumn=' + encodeURIComponent('$where'), admToken);
    check('search: an unknown sort column falls back to the default', r.status === 200);
    r = await get('/api/students/search?perPage=100000', admToken);
    check('search: perPage is capped', r.status === 200 && r.body.perPage <= 100, JSON.stringify(r.body.perPage));
    r = await get('/api/students/search?role=not-a-role', admToken);
    check('search: an unknown role filter is a 400', r.status === 400);

    // -- search: role scoping ----------------------------------------------
    // An admin sees the whole registry; an interviewer sees students only, and
    // cannot widen that by asking for a different role.
    r = await get('/api/students/search', admToken);
    check('search(admin): sees non-student accounts by default', r.status === 200 && r.body.data.some((x) => x.id === admId), JSON.stringify(r.body.total));

    r = await get('/api/students/search', suIvToken);
    check('search(interviewer): every row is a student', r.status === 200 && r.body.data.every((x) => x.role === 'student'), JSON.stringify(r.body.data.map((x) => x.role)));
    check('search(interviewer): no provider or admin account is listed', !r.body.data.some((x) => x.id === admId || x.id === ppProvId));

    r = await get('/api/students/search?role=student_admin', suIvToken);
    check('search(interviewer): cannot widen the scope via ?role', r.status === 200 && r.body.data.every((x) => x.role === 'student') && !r.body.data.some((x) => x.id === admId), JSON.stringify(r.body.total));

    // -- detail view --------------------------------------------------------
    r = await get(`/api/students/${ppStuId}`, admToken);
    check('detail: an admin may open a student', r.status === 200 && r.body.data.student_uid === ppStuUid && r.body.data.role === 'student', JSON.stringify(r.body.data));
    r = await get(`/api/students/${ppStuId}`, suIvToken);
    check('detail: an interviewer may open a student', r.status === 200);
    r = await get(`/api/students/${ppStuId}`, ppStuToken);
    check('detail: a student may not open another profile here', r.status === 403, JSON.stringify(r.body));
    r = await get(`/api/students/${admId}`, suIvToken);
    check('detail: an interviewer may not open a non-student', r.status === 403, JSON.stringify(r.body));
    r = await get('/api/students/no-such-account', admToken);
    check('detail: an unknown id is a 404', r.status === 404);

    // =======================================================================
    // Certificate tracking.
    //
    // The trail that used to live in Certificate.events[], and the three
    // audiences that may read it. What matters here is not that a timeline
    // comes back, but that the *wrong* reader gets nothing: a granted
    // interviewer must not learn who else holds a grant, an ungranted one must
    // not learn the certificate exists, and the public surface must never
    // carry an actor.
    // =======================================================================
    console.log('\n--- tracking ---');

    const trIv = await post('/auth/v1/signup', {
      email: uniqueEmail('iv'),
      password: 'Password123!',
      data: { full_name: 'Tracking Interviewer' },
    });
    const trIvToken = trIv.body.session && trIv.body.session.access_token;
    const trIvCode = trIv.body.user && trIv.body.user.user_code;
    r = await query(trIvToken, 'user_roles', 'insert', { data: { user_id: trIv.body.user.id, role: 'interviewer' } });
    check('tracking: interviewer role assigned', r.status === 200);

    const shareRes = await post(
      '/api/certificates/share',
      { interviewerUserCode: trIvCode, certificateIds: [ppCert1.id] },
      ppStuToken
    );
    check('tracking: student granted the interviewer access', shareRes.status === 200, JSON.stringify(shareRes.body));
    const trGrantId = shareRes.body.data && shareRes.body.data.grantIds && shareRes.body.data.grantIds[0];

    // Derived state, counts and the audience the server chose.
    r = await get(`/api/certificates/${ppCert1.id}/tracking`, ppProvToken);
    const trProvider = r.body.data;
    check('tracking: provider reads as insider', r.status === 200 && trProvider.audience === 'insider');
    // Not "the state is X" — this certificate has already been integrity
    // verified by an earlier block, so the state moves. What must hold is that
    // the state is consistent with the steps it drew from: every step before
    // the current index is done, and the current one is not.
    const trSteps = trProvider.tracking.steps;
    const trCur = trProvider.tracking.currentStep;
    check(
      'tracking: state is consistent with the step list',
      trCur >= 0 && trCur <= trSteps.length && trSteps.slice(0, trCur).every((s) => s.state === 'done') && trSteps[trCur]?.state === 'pending',
      JSON.stringify({ state: trProvider.tracking.state, cur: trCur, steps: trSteps.map((s) => s.state) })
    );
    check('tracking: no IP is carried in the payload', !JSON.stringify(trProvider).match(/"ip"|"user_agent"|"ip_address"/i), 'ip-like key in the tracking payload');
    check('tracking: every step is drawn from the state machine', trProvider.tracking.steps.length === 4 && trProvider.tracking.steps.every((s) => ['done', 'pending', 'not_taken'].includes(s.state)));
    check('tracking: grant is recorded on the certificate', trProvider.timeline.some((e) => e.action === 'access_granted'));
    check('tracking: grant names the interviewer', trProvider.timeline.some((e) => e.action === 'access_granted' && e.detail && e.detail.interviewerUserCode));

    // The granted interviewer: a real audience, not the public one and not an
    // insider. Their own private events are visible; other people's are not.
    r = await get(`/api/certificates/${ppCert1.id}/tracking`, trIvToken);
    const trGranted = r.body.data;
    check('tracking: granted interviewer reads as granted', r.status === 200 && trGranted.audience === 'granted', JSON.stringify(r.body));
    check('tracking: granted reader sees no actor identity', trGranted.timeline.every((e) => e.actor_user_code === null), JSON.stringify(trGranted.timeline));
    check('tracking: granted reader still sees public events', trGranted.timeline.some((e) => e.action === 'issued'), JSON.stringify(trGranted.timeline.map((e) => e.action)));
    check(
      'tracking: granted reader cannot see who else holds a grant',
      !trGranted.timeline.some((e) => e.action === 'access_granted' && e.actor_user_code !== null)
    );

    // An interviewer with no grant must not learn the certificate exists.
    const trOut = await post('/auth/v1/signup', {
      email: uniqueEmail('iv2'),
      password: 'Password123!',
      data: { full_name: 'Ungranted Interviewer' },
    });
    const trOutToken = trOut.body.session && trOut.body.session.access_token;
    await query(trOutToken, 'user_roles', 'insert', { data: { user_id: trOut.body.user.id, role: 'interviewer' } });
    r = await get(`/api/certificates/${ppCert1.id}/tracking`, trOutToken);
    check('tracking: ungranted interviewer is denied', r.status === 403);
    r = await get(`/api/tracking/certificates`, trOutToken);
    check('tracking: ungranted interviewer list is empty', r.status === 200 && r.body.data.length === 0, JSON.stringify(r.body.data));

    // The public surface. The registration number is on the face of the
    // document, so it is not a credential on its own.
    // The registration number and QR token are generated by the server, so take
    // them from the insider payload rather than assuming the insert echoed them
    // back — and assert the token is withheld from a non-insider while we are here.
    const trRegNo = trProvider.certificate.registrationNumber;
    const trQrToken = trProvider.certificate.qrToken;
    check('tracking: insider payload carries the registration number', typeof trRegNo === 'string' && trRegNo.length > 0, String(trRegNo));
    check('tracking: insider payload carries the QR token', typeof trQrToken === 'string' && trQrToken.length > 0);
    check('tracking: a granted reader is not given the QR token', trGranted.certificate.qrToken === undefined, JSON.stringify(Object.keys(trGranted.certificate)));

    r = await get('/api/verify/track/TRACKING-NOT-A-NUMBER');
    check('tracking: public lookup without a token is refused', r.status === 401 || r.status === 404, String(r.status));
    r = await get(`/api/verify/track/${trRegNo}`);
    check('tracking: public lookup with a number but no token is refused', r.status === 401 || r.status === 404, String(r.status));
    r = await get(`/api/verify/track/${trRegNo}?token=${trQrToken}`);
    const trPublic = r.body.data;
    check('tracking: QR token unlocks the public summary', r.status === 200 && trPublic.result === 'FOUND', JSON.stringify(r.body));
    check('tracking: public summary carries no timeline', trPublic.timeline === undefined);
    check('tracking: public summary names no actor', trPublic.actor_user_code === undefined);
    check('tracking: public summary reports a tracking state', typeof trPublic.trackingState === 'string' && trPublic.isTerminal !== undefined);
    // A wrong token must be indistinguishable from an unknown number, or the
    // endpoint becomes an oracle for guessing valid registration numbers.
    r = await get(`/api/verify/track/${trRegNo}?token=not-the-real-token`);
    check('tracking: a wrong token gives the same answer as an unknown number', r.status === 404, String(r.status));

    // Hits: who looked, and the privacy floor of that log.
    r = await get(`/api/certificates/${ppCert1.id}/tracking/hits`, ppProvToken);
    check('tracking: hits are recorded for the provider', r.status === 200 && r.body.data.hits.length > 0, JSON.stringify(r.body.data));
    const trHit = r.body.data.hits[0];
    check('tracking: a hit is identity + action + time', trHit && trHit.action && trHit.at && ('actor_user_id' in trHit));
    check(
      'tracking: no IP address or user agent is stored',
      !('ip' in trHit) && !('ip_address' in trHit) && !('user_agent' in trHit) && !('ipAddress' in trHit),
      Object.keys(trHit).join(',')
    );
    r = await get(`/api/certificates/${ppCert1.id}/tracking/hits`, trIvToken);
    check('tracking: granted reader sees only their own hits', r.status === 200 && r.body.data.hits.every((h) => h.actor_user_id === trIv.body.user.id), JSON.stringify(r.body.data));

    // Aggregation is role-scoped, not merely authenticated.
    r = await get('/api/tracking/analytics', ppProvToken);
    check('tracking: provider may read analytics', r.status === 200 && r.body.data.scope === 'provider', String(r.status));
    r = await get('/api/tracking/analytics', trIvToken);
    check('tracking: interviewer denied analytics', r.status === 403);
    r = await get('/api/tracking/analytics', ppStuToken);
    check('tracking: student denied analytics', r.status === 403);

    // -- certificate lookup by Student UID ----------------------------------
    // Knowing a UID narrows what a caller may already see; it never widens it.
    // ppStu holds two issued certificates and trIv has been granted one.
    const eq = (column, value) => ({ type: 'eq', column, value });
    const notNull = (column) => ({ type: 'neq', column, value: null });
    const uidLookup = [eq('student_uid', ppStuUid), eq('status', 'issued')];
    const lookupIds = async (token, filters) => {
      const res = await query(token, 'certificates', 'select', { filters });
      return res.status === 200 ? res.body.data.map((c) => c.id).sort() : `HTTP ${res.status}`;
    };
    const sameIds = (got, want) => JSON.stringify(got) === JSON.stringify([...want].sort());
    const both = [ppCert1.id, ppCert2.id];

    const outsider = await post('/auth/v1/signup', {
      email: uniqueEmail('outsider'),
      password: 'Password123!',
      data: { full_name: 'Outsider Student', role: 'student' },
    });
    const outsiderId = outsider.body.user && outsider.body.user.id;
    const outsiderToken = outsider.body.session && outsider.body.session.access_token;

    let ids = await lookupIds(trIvToken, uidLookup);
    check('lookup: interviewer sees only the shared certificate', sameIds(ids, [ppCert1.id]), JSON.stringify(ids));
    ids = await lookupIds(ppStuToken, uidLookup);
    check('lookup: student sees their own certificates', sameIds(ids, both), JSON.stringify(ids));
    ids = await lookupIds(ppProvToken, uidLookup);
    check('lookup: provider sees the certificates they issued', sameIds(ids, both), JSON.stringify(ids));
    ids = await lookupIds(admToken, uidLookup);
    check('lookup: admin sees all', sameIds(ids, both), JSON.stringify(ids));
    ids = await lookupIds(outsiderToken, uidLookup);
    check('lookup: another student sees nothing', sameIds(ids, []), JSON.stringify(ids));
    ids = await lookupIds(lcOtherToken, uidLookup);
    check('lookup: another provider sees nothing', sameIds(ids, []), JSON.stringify(ids));

    // A later filter on a column replaces an earlier one, so a repeated filter
    // must not be able to slip past the scope check.
    const widened = [...uidLookup, notNull('student_uid'), notNull('status')];
    ids = await lookupIds(trIvToken, widened);
    check('lookup: repeated filters do not widen an interviewer', sameIds(ids, [ppCert1.id]), JSON.stringify(ids));
    ids = await lookupIds(outsiderToken, widened);
    check('lookup: repeated filters do not widen a student', sameIds(ids, []), JSON.stringify(ids));
    ids = await lookupIds(outsiderToken, [eq('student_id', outsiderId), eq('student_id', ppStuId)]);
    check('lookup: a second student_id does not replace the first', sameIds(ids, []), JSON.stringify(ids));
    ids = await lookupIds(lcOtherToken, [eq('provider_id', lcOther.body.user.id), eq('provider_id', ppProvId)]);
    check('lookup: a second provider_id does not replace the first', sameIds(ids, []), JSON.stringify(ids));

    r = await query(outsiderToken, 'certificates', 'select', {});
    check('lookup: a student listing without a UID or own id is still refused', r.status === 403, String(r.status));

    // -- repeated filters on the other tables --------------------------------
    // The authorizer reads the first filter on a column, so a second one must
    // narrow the query, never replace what was checked.
    const twice = (column, own, other) => [eq(column, own), eq(column, other)];
    const rowsFor = async (token, table, filters) => {
      const res = await query(token, table, 'select', { filters });
      return res.status === 200 ? res.body.data : [];
    };

    let rows = await rowsFor(outsiderToken, 'profiles', twice('id', outsiderId, ppStuId));
    check('filters: cannot read another profile', !rows.some((p) => p.id === ppStuId), JSON.stringify(rows));
    rows = await rowsFor(outsiderToken, 'user_roles', twice('user_id', outsiderId, ppStuId));
    check('filters: cannot read another role', !rows.some((p) => p.user_id === ppStuId), JSON.stringify(rows));

    const nameOf = async () => (await rowsFor(ppStuToken, 'profiles', [eq('id', ppStuId)]))[0]?.full_name;
    const nameBefore = await nameOf();
    await query(outsiderToken, 'profiles', 'update', {
      data: { full_name: 'Overwritten by someone else' },
      filters: twice('id', outsiderId, ppStuId),
    });
    check('filters: cannot update another profile', (await nameOf()) === nameBefore, await nameOf());

    await query(trIvToken, 'access_requests', 'insert', { data: { student_id: ppStuId } });
    await query(trIvToken, 'access_requests', 'insert', { data: { student_id: outsiderId } });
    const pendingFor = async (token, studentId) =>
      (await rowsFor(token, 'access_requests', [eq('student_id', studentId), eq('status', 'pending')]))[0];
    const victimRequest = await pendingFor(ppStuToken, ppStuId);
    const ownRequest = await pendingFor(outsiderToken, outsiderId);
    check('filters: fixtures have two pending requests', Boolean(victimRequest && ownRequest));

    rows = await rowsFor(outsiderToken, 'access_requests', twice('student_id', outsiderId, ppStuId));
    check('filters: cannot list another student\'s requests', !rows.some((x) => x.student_id === ppStuId), JSON.stringify(rows));
    await query(outsiderToken, 'access_requests', 'update', {
      data: { status: 'denied' },
      filters: twice('id', ownRequest?.id, victimRequest?.id),
    });
    check('filters: cannot answer another student\'s request', (await pendingFor(ppStuToken, ppStuId))?.id === victimRequest?.id);

    // The interviewer's list must carry the expiry date, or an expired
    // certificate is shown to them as still valid.
    rows = await rowsFor(trIvToken, 'certificates', [eq('id', ppCert1.id)]);
    check('interviewer: listing includes valid_until', rows.length === 1 && 'valid_until' in rows[0], JSON.stringify(rows));

    // -- certificate numbering ----------------------------------------------
    const numbers = [];
    for (let i = 0; i < 22; i++) {
      const res = await query(lcProvToken, 'certificates', 'insert', {
        data: {
          student_id: lcStuId,
          student_uid: lcStuUid,
          certificate_name: `Numbering ${i}`,
          file_url: certUrl,
          file_type: 'pdf',
          status: 'draft',
        },
      });
      if (res.status !== 200) {
        numbers.push(`HTTP ${res.status}: ${res.body.error}`);
        break;
      }
      numbers.push(res.body.data[0].registration_number);
    }
    check(
      'numbering: more than 20 certificates a year get distinct numbers',
      numbers.length === 22 && new Set(numbers).size === 22 && numbers.every((n) => /^CERT-\d{4}-\d{5}$/.test(n)),
      JSON.stringify(numbers.slice(-3))
    );

    // -- a failed database connection must not log the password --------------
    const wrongPassword = `wrong-${crypto.randomBytes(8).toString('hex')}`;
    const badUri = new URL(MONGO_URI);
    badUri.username = badUri.username || 'root';
    badUri.password = wrongPassword;
    const failedStart = spawn(process.execPath, [path.join('server', 'index.js')], {
      cwd: PROJECT_ROOT,
      env: { ...process.env, MONGO_URI: badUri.toString(), JWT_SECRET, PORT: String(PORT + 1) },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let startupLog = '';
    failedStart.stdout.on('data', (chunk) => { startupLog += chunk; });
    failedStart.stderr.on('data', (chunk) => { startupLog += chunk; });
    await new Promise((resolve) => {
      const timer = setTimeout(() => { failedStart.kill('SIGKILL'); resolve(); }, 20000);
      failedStart.on('exit', () => { clearTimeout(timer); resolve(); });
    });
    check(
      'startup: database password is not logged',
      startupLog.includes('MongoDB connection failed') && !startupLog.includes(wrongPassword)
    );

    // A revoked grant withdraws the read, not just the UI affordance for it.
    r = await post('/api/certificates/revoke-access', { grantId: trGrantId }, ppStuToken);
    check('tracking: owner revoked the grant', r.status === 200);
    r = await get(`/api/certificates/${ppCert1.id}/tracking`, trIvToken);
    check('tracking: a revoked grant loses read access', r.status === 403, String(r.status));
    r = await get(`/api/certificates/${ppCert1.id}/tracking`, ppProvToken);
    check('tracking: revocation is itself on the trail', r.body.data.timeline.some((e) => e.action === 'access_revoked'));

    // The tracking collection is not reachable through the generic query API,
    // or every one of the checks above would be bypassable by INSERT.
    r = await query(ppProvToken, 'certificate_tracking_events', 'select', {});
    check('tracking: rows are not reachable via /api/query', r.status === 400 || r.status === 403, String(r.status));
  } catch (err) {
    failed++;
    console.log(`  FAIL  suite crashed :: ${err.message}`);
  } finally {
    if (ppProviderId) {
      fs.rmSync(path.join(PROJECT_ROOT, 'uploads', 'certificates', ppProviderId), { recursive: true, force: true });
    }
    if (lifecycleProviderId) {
      fs.rmSync(path.join(PROJECT_ROOT, 'uploads', 'certificates', lifecycleProviderId), { recursive: true, force: true });
    }
    server.kill('SIGTERM');
    aiStub.close();
    await new Promise((resolve) => {
      server.on('exit', resolve);
      setTimeout(resolve, 3000);
    });
  }

  console.log('');
  console.log(`  ${passed} passed, ${failed} failed`);
  process.exit(failed ? 1 : 0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});