/*
 * SecureCertify end-to-end integration driver.
 *
 * Talks HTTP to a REAL running server (sandbox replica of the live database),
 * exercising the workflows a user actually performs. No server code is
 * imported or stubbed — everything goes over the wire.
 */
const API = 'http://localhost:3001';
const ORIGIN = 'http://localhost:8080';

let pass = 0, fail = 0;
const failures = [];
function check(id, name, cond, expected, actual) {
  if (cond) { pass++; console.log(`  PASS  [${id}] ${name}`); }
  else {
    fail++; failures.push({ id, name, expected, actual });
    console.log(`  FAIL  [${id}] ${name}\n          expected: ${expected}\n          actual:   ${actual}`);
  }
}
function section(t) { console.log(`\n${t}`); }

async function api(path, { method = 'GET', token, body, raw = false } = {}) {
  const headers = { Origin: ORIGIN };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${API}${path}`, {
    method, headers, body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (raw) return { status: res.status, headers: res.headers, buf: Buffer.from(await res.arrayBuffer()) };
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* non-JSON */ }
  return { status: res.status, json, text };
}
const q = (token, body) => api('/api/query', { method: 'POST', token, body });

const stamp = Date.now();
const acct = (r) => `e2e-${r}-${stamp}@example.com`;
const PW = 'integration-test-pw';

async function signup(role, extra = {}) {
  return api('/auth/v1/signup', {
    method: 'POST',
    body: { email: acct(role), password: PW, data: { full_name: `E2E ${role}`, role, ...extra } },
  });
}
async function login(email, password = PW) {
  return api('/auth/v1/login', { method: 'POST', body: { email, password } });
}

const PDF = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.from('e2e integration fixture '.repeat(20)), Buffer.from('\n%%EOF\n')]);

async function upload(token, uid, name) {
  const fd = new FormData();
  fd.append('file', new Blob([PDF], { type: 'application/pdf' }), name);
  const res = await fetch(`${API}/storage/v1/object/certificates/${uid}/${name}`, {
    method: 'POST', headers: { Authorization: `Bearer ${token}`, Origin: ORIGIN }, body: fd,
  });
  return { status: res.status, json: await res.json().catch(() => null) };
}

(async () => {
  const STUDENT_UID = `E2EUID${stamp}`;

  // ================= 1. AUTHENTICATION ==============================
  section('=== 1. AUTHENTICATION ===');

  const sProv = await signup('certificate_provider');
  const sStud = await signup('student', { student_uid: STUDENT_UID });
  const sIntv = await signup('interviewer');
  check('1.1', 'POST /auth/v1/signup — provider created', sProv.status === 200, '200', sProv.status);
  check('1.2', 'POST /auth/v1/signup — student created', sStud.status === 200, '200', sStud.status);
  check('1.3', 'POST /auth/v1/signup — interviewer created', sIntv.status === 200, '200', sIntv.status);
  check('1.4', 'server-generated User ID returned (USR-XXXXXXXX)',
    /^USR-[A-Z0-9]{8}$/.test(sIntv.json?.user?.user_code || ''), 'USR-XXXXXXXX', sIntv.json?.user?.user_code);

  const short = await api('/auth/v1/signup', { method: 'POST', body: { email: `short-${stamp}@e.com`, password: 'abc', data: { full_name: 'x', role: 'student' } } });
  check('1.5', 'B4 — password under 8 chars rejected', short.status === 400 && /8 characters/.test(short.json?.error || ''), '400 + rule', `${short.status} ${short.json?.error}`);

  const dupCase = await api('/auth/v1/signup', { method: 'POST', body: { email: acct('student').toUpperCase(), password: PW, data: { full_name: 'x', role: 'student', student_uid: 'other' } } });
  check('1.6', 'B5 — mixed-case duplicate email rejected', dupCase.status === 400 && /already exists/i.test(dupCase.json?.error || ''), '400 already exists', `${dupCase.status} ${dupCase.json?.error}`);

  const lUpper = await login(acct('student').toUpperCase());
  check('1.7', 'B5 — login works with different email casing', lUpper.status === 200 && !!lUpper.json?.session, '200 + session', lUpper.status);

  const badPw = await login(acct('student'), 'wrong-password');
  check('1.8', 'wrong password rejected', badPw.status === 400 && /Invalid credentials/.test(badPw.json?.error || ''), '400 Invalid credentials', `${badPw.status} ${badPw.json?.error}`);

  const provider = (await login(acct('certificate_provider'))).json.session.access_token;
  const student = (await login(acct('student'))).json.session.access_token;
  const interviewer = (await login(acct('interviewer'))).json.session.access_token;
  check('1.9', 'all three roles obtain tokens', !!(provider && student && interviewer), '3 tokens', 'ok');

  const sess = await api('/auth/v1/session', { token: student });
  check('1.10', 'GET /auth/v1/session resolves a live token', !!sess.json?.session?.user?.id, 'session.user', JSON.stringify(sess.json).slice(0, 60));

  // logout (B13) — use a throwaway session so the main student token survives
  const throwaway = (await login(acct('student'))).json.session.access_token;
  await api('/auth/v1/logout', { method: 'POST', token: throwaway });
  const afterLogout = await api('/auth/v1/session', { token: throwaway });
  check('1.11', 'B13 — logout invalidates that token', afterLogout.json?.session === null, 'session null', JSON.stringify(afterLogout.json));
  const stillOk = await api('/auth/v1/session', { token: student });
  check('1.12', 'B13 — other sessions unaffected (jti uniqueness)', !!stillOk.json?.session, 'session present', JSON.stringify(stillOk.json).slice(0, 40));
  const revokedUse = await q(throwaway, { table: 'certificates', method: 'select', columns: '*', filters: [] });
  check('1.13', 'revoked token rejected by protected routes', revokedUse.status === 401, '401', revokedUse.status);

  const noToken = await q(undefined, { table: 'certificates', method: 'select', columns: '*', filters: [] });
  check('1.14', 'protected route requires a token', noToken.status === 401, '401', noToken.status);

  // ================= 2. CERTIFICATE LIFECYCLE =======================
  section('=== 2. CERTIFICATE LIFECYCLE ===');

  const studentId = (await api('/auth/v1/session', { token: student })).json.session.user.id;

  const up = await upload(provider, STUDENT_UID, 'e2e-cert.pdf');
  check('2.1', 'POST /storage/v1/object/certificates — provider upload', up.status === 200 && !!up.json?.publicUrl, '200 + publicUrl', `${up.status}`);

  const ins = await q(provider, {
    table: 'certificates', method: 'insert',
    data: { student_uid: STUDENT_UID, student_id: studentId, certificate_name: 'E2E Integration Certificate', file_url: up.json.publicUrl, file_type: 'pdf', status: 'issued', issued_at: new Date().toISOString() },
  });
  check('2.2', 'POST /api/query insert certificates — issued', ins.status === 200, '200', `${ins.status} ${ins.json?.error || ''}`);
  const certId = ins.json?.data?.[0]?.id;
  check('2.3', 'certificate id generated', !!certId, 'uuid', certId);

  const own = await q(student, { table: 'certificates', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'student_id', value: studentId }] });
  const mine = (own.json?.data || []).find((c) => c.id === certId);
  check('2.4', 'certificate appears to its owner', !!mine, 'row present', own.status);
  check('2.5', 'SHA-256 fingerprint created server-side',
    !!ins.json?.data?.[0]?.sha256_hash && /^[0-9a-f]{64}$/.test(ins.json.data[0].sha256_hash), '64-hex', String(ins.json?.data?.[0]?.sha256_hash).slice(0, 20));
  check('2.6', 'QR token created server-side', !!mine?.qr_token, 'token', mine?.qr_token);
  check('2.7', 'B1 — owner view excludes ocr/ai/sha256 columns',
    mine && !('certificate_ocr_data' in mine) && !('certificate_ai_analysis' in mine) && !('sha256_hash' in mine),
    'absent', Object.keys(mine || {}).join(','));

  const integ = await api(`/api/certificates/${certId}/verify-integrity`, { token: student });
  check('2.8', 'GET verify-integrity — MATCH against the real file', integ.json?.data?.result === 'MATCH', 'MATCH', JSON.stringify(integ.json?.data));

  const anchor = await api(`/api/certificates/${certId}/blockchain/anchor`, { method: 'POST', token: student });
  check('2.9', 'POST blockchain/anchor — ledger entry created', anchor.status === 200 && !!anchor.json?.data?.txHash, '200 + txHash', `${anchor.status} ${JSON.stringify(anchor.json).slice(0, 80)}`);
  const chain = await api(`/api/certificates/${certId}/blockchain/verify`, { token: student });
  check('2.10', 'GET blockchain/verify — anchor MATCH', chain.json?.data?.result === 'MATCH', 'MATCH', JSON.stringify(chain.json?.data?.result));

  // ================= 3. PUBLIC VERIFICATION =========================
  section('=== 3. PUBLIC VERIFICATION (unauthenticated) ===');
  const tok = mine.qr_token;
  const pub = await api(`/api/verify/${tok}`);
  check('3.1', 'GET /api/verify/:token — VALID', pub.json?.data?.result === 'VALID', 'VALID', pub.json?.data?.result);
  check('3.2', 'integrity verdict reported', pub.json?.data?.integrity?.result === 'MATCH', 'MATCH', JSON.stringify(pub.json?.data?.integrity));
  check('3.3', 'ledger verdict reported', pub.json?.data?.blockchain?.result === 'MATCH', 'MATCH', pub.json?.data?.blockchain?.result);
  check('3.4', 'B15 — no SHA-256 in the public response',
    !/[0-9a-f]{64}/.test(JSON.stringify(pub.json?.data?.integrity)) && !pub.text.includes(ins.json.data[0].sha256_hash), 'no hash', 'see body');
  check('3.5', 'no internal certificate id exposed', !pub.text.includes(certId), 'absent', 'present');
  check('3.6', 'no internal account ids exposed', !pub.text.includes(studentId), 'absent', 'present');
  check('3.7', 'no file_url exposed', !/uploads\//.test(pub.text), 'absent', 'present');

  const bad = await api('/api/verify/nonexistent-token-abcdefghijk');
  check('3.8', 'unknown token -> NOT_FOUND 404', bad.status === 404 && bad.json?.data?.result === 'NOT_FOUND', '404 NOT_FOUND', `${bad.status} ${bad.json?.data?.result}`);
  const long = await api(`/api/verify/${'x'.repeat(300)}`);
  check('3.9', 'over-long token -> INVALID 400', long.status === 400 && long.json?.data?.result === 'INVALID', '400 INVALID', `${long.status} ${long.json?.data?.result}`);

  // ================= 4. SHARING / ACCESS ============================
  section('=== 4. SHARING & ACCESS ===');
  const ivCode = sIntv.json.user.user_code;

  const shareAll = await api('/api/certificates/share', { method: 'POST', token: student, body: { certificateIds: [certId], interviewerUserCode: ivCode, permissions: ['view', 'verify', 'download'] } });
  check('4.1', 'POST /api/certificates/share — full permissions', shareAll.status === 200, '200', `${shareAll.status} ${shareAll.json?.error || ''}`);

  const ivSees = await q(interviewer, { table: 'certificates', method: 'select', columns: '*', filters: [] });
  const ivRow = (ivSees.json?.data || []).find((c) => c.id === certId);
  check('4.2', 'interviewer sees the shared certificate', !!ivRow, 'row present', ivSees.status);
  check('4.3', 'B1 — interviewer row has NO qr_token', ivRow && !('qr_token' in ivRow), 'absent', Object.keys(ivRow || {}).join(','));
  check('4.4', 'B1 — interviewer row has no file_url / student_id', ivRow && !('file_url' in ivRow) && !('student_id' in ivRow), 'absent', Object.keys(ivRow || {}).join(','));

  const acc = await api('/api/certificates/my-access', { token: interviewer });
  const perms = (acc.json?.data || []).find((e) => e.certificateId === certId)?.permissions || [];
  check('4.5', 'GET my-access reports the granted permissions', perms.includes('view') && perms.includes('verify') && perms.includes('download'), 'view,verify,download', perms.join(','));

  const dl = await api(`/api/certificates/${certId}/download`, { token: interviewer, raw: true });
  check('4.6', 'DOWNLOAD permission — file served', dl.status === 200 && dl.buf.slice(0, 5).toString() === '%PDF-', '200 + PDF', `${dl.status}`);
  const inl = await api(`/api/certificates/${certId}/download?disposition=inline`, { token: interviewer, raw: true });
  check('4.7', 'VIEW (inline) — file served', inl.status === 200, '200', inl.status);
  const ivVer = await api(`/api/certificates/${certId}/verify-integrity`, { token: interviewer });
  check('4.8', 'VERIFY permission — integrity check allowed', ivVer.json?.data?.result === 'MATCH', 'MATCH', JSON.stringify(ivVer.json).slice(0, 60));

  // narrow to view-only
  const shareView = await api('/api/certificates/share', { method: 'POST', token: student, body: { certificateIds: [certId], interviewerUserCode: ivCode, permissions: ['view'] } });
  check('4.9', 'B11 — re-share REFRESHES the existing grant', shareView.status === 200, '200', `${shareView.status} ${shareView.json?.error || ''}`);
  const dl2 = await api(`/api/certificates/${certId}/download`, { token: interviewer });
  check('4.10', 'view-only — download DENIED', dl2.status === 403, '403', dl2.status);
  const inl2 = await api(`/api/certificates/${certId}/download?disposition=inline`, { token: interviewer, raw: true });
  check('4.11', 'view-only — inline view still allowed', inl2.status === 200, '200', inl2.status);
  const ver2 = await api(`/api/certificates/${certId}/verify-integrity`, { token: interviewer });
  check('4.12', 'view-only — verify DENIED', ver2.status === 403, '403', ver2.status);

  const shares = await api('/api/certificates/my-shares', { token: student });
  const live = (shares.json?.data || []).filter((s) => s.certificateId === certId && s.active);
  check('4.13', 'B11 — exactly ONE live grant for the pair', live.length === 1, '1', live.length);

  const rev = await api('/api/certificates/revoke-access', { method: 'POST', token: student, body: { grantId: live[0].id } });
  check('4.14', 'POST revoke-access — succeeds', rev.status === 200, '200', rev.status);
  const afterRev = await api(`/api/certificates/${certId}/download?disposition=inline`, { token: interviewer });
  check('4.15', 'after revoke — interviewer access gone', afterRev.status === 403, '403', afterRev.status);
  const ivSees2 = await q(interviewer, { table: 'certificates', method: 'select', columns: '*', filters: [] });
  check('4.16', 'after revoke — certificate no longer listed', !(ivSees2.json?.data || []).some((c) => c.id === certId), 'absent', 'present');

  // access request flow
  section('--- access request flow ---');
  const req = await q(interviewer, { table: 'access_requests', method: 'insert', data: { student_id: studentId, student_uid: STUDENT_UID } });
  check('4.17', 'interviewer files an access request', req.status === 200, '200', `${req.status} ${req.json?.error || ''}`);
  const dupReq = await q(interviewer, { table: 'access_requests', method: 'insert', data: { student_id: studentId, student_uid: STUDENT_UID } });
  check('4.18', 'B10 — duplicate request refused', dupReq.status === 409, '409', `${dupReq.status} ${dupReq.json?.error || ''}`);
  const selfReq = await q(interviewer, { table: 'access_requests', method: 'insert', data: { student_id: sIntv.json.user.id, student_uid: 'x' } });
  check('4.19', 'B10 — self-request refused', selfReq.status === 400, '400', `${selfReq.status} ${selfReq.json?.error || ''}`);

  const reqId = req.json.data[0].id;
  const appr = await q(student, { table: 'access_requests', method: 'update', filters: [{ type: 'eq', column: 'id', value: reqId }], data: { status: 'approved', approved_certificate_ids: [certId] } });
  check('4.20', 'student approves the request', appr.status === 200, '200', `${appr.status} ${appr.json?.error || ''}`);
  check('4.20b', 'responded_at is server-stamped (not client-supplied)', !!appr.json?.data?.[0]?.responded_at, 'ISO timestamp', JSON.stringify(appr.json?.data?.[0]?.responded_at));
  const forgeTs = await q(student, { table: 'access_requests', method: 'update', filters: [{ type: 'eq', column: 'id', value: reqId }], data: { status: 'denied', responded_at: '1970-01-01T00:00:00.000Z' } });
  check('4.20c', 'V8 — a forged responded_at is rejected', forgeTs.status === 403, '403', `${forgeTs.status} ${forgeTs.json?.error || ''}`);

  const acc2 = await api('/api/certificates/my-access', { token: interviewer });
  const p2 = (acc2.json?.data || []).find((e) => e.certificateId === certId)?.permissions || [];
  check('4.21', 'B3 — approval grants View + Verify ONLY', JSON.stringify(p2.sort()) === JSON.stringify(['verify', 'view']), '["verify","view"]', JSON.stringify(p2));
  const dl3 = await api(`/api/certificates/${certId}/download`, { token: interviewer });
  check('4.22', 'B3 — approved request cannot download', dl3.status === 403, '403', dl3.status);
  const ver3 = await api(`/api/certificates/${certId}/verify-integrity`, { token: interviewer });
  check('4.23', 'B3 — approved request CAN verify', ver3.json?.data?.result === 'MATCH', 'MATCH', JSON.stringify(ver3.json).slice(0, 60));

  // revocation of the certificate itself
  section('--- certificate revocation ---');
  const shareDl = await api('/api/certificates/share', { method: 'POST', token: student, body: { certificateIds: [certId], interviewerUserCode: ivCode, permissions: ['view', 'verify', 'download'] } });
  check('4.24', 'restore download permission for the revocation test', shareDl.status === 200, '200', shareDl.status);
  const dlBefore = await api(`/api/certificates/${certId}/download`, { token: interviewer });
  check('4.25', 'download works while the certificate is valid', dlBefore.status === 200, '200', dlBefore.status);

  const revCert = await api(`/api/certificates/${certId}/revoke`, { method: 'POST', token: student });
  check('4.26', 'POST /certificates/:id/revoke — succeeds', revCert.status === 200 && revCert.json?.data?.status === 'revoked', '200 revoked', `${revCert.status}`);
  const dlAfter = await api(`/api/certificates/${certId}/download`, { token: interviewer });
  check('4.27', 'B2 — revoked certificate CANNOT be downloaded', dlAfter.status === 403 && /revoked/i.test(dlAfter.json?.error || ''), '403 + revoked reason', `${dlAfter.status} ${dlAfter.json?.error}`);
  const inlAfter = await api(`/api/certificates/${certId}/download?disposition=inline`, { token: interviewer, raw: true });
  check('4.28', 'B2 — revoked certificate can still be VIEWED inline', inlAfter.status === 200, '200', inlAfter.status);
  const pubRev = await api(`/api/verify/${tok}`);
  check('4.29', 'public verification now reports REVOKED', pubRev.json?.data?.result === 'REVOKED', 'REVOKED', pubRev.json?.data?.result);
  check('4.30', 'REVOKED even though integrity still MATCHes', pubRev.json?.data?.integrity?.result === 'MATCH', 'MATCH', JSON.stringify(pubRev.json?.data?.integrity));

  // ================= 5. ROLE ISOLATION ==============================
  section('=== 5. ROLE ISOLATION ===');
  const studIssue = await q(student, { table: 'certificates', method: 'insert', data: { student_uid: STUDENT_UID, student_id: studentId, certificate_name: 'x', file_url: up.json.publicUrl, file_type: 'pdf' } });
  check('5.1', 'student cannot issue a certificate', studIssue.status === 403, '403', `${studIssue.status} ${studIssue.json?.error || ''}`);
  const studUpload = await upload(student, STUDENT_UID, 'nope.pdf');
  check('5.2', 'student cannot upload to storage', studUpload.status === 403, '403', studUpload.status);
  const studRoles = await q(student, { table: 'user_roles', method: 'update', filters: [{ type: 'eq', column: 'user_id', value: studentId }], data: { role: 'student_admin' } });
  check('5.3', 'B7 — student cannot change roles', studRoles.status === 403, '403', studRoles.status);
  const massRole = await q(student, { table: 'user_roles', method: 'update', filters: [], data: { role: 'student_admin' } });
  check('5.4', 'B7 — unscoped role update refused', massRole.status === 403 || massRole.status === 400, '403/400', massRole.status);
  const otherStud = await q(student, { table: 'certificates', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'student_id', value: 'someone-else' }] });
  check('5.5', "student cannot read another student's certificates", otherStud.status === 403, '403', otherStud.status);
  const ivAll = await q(interviewer, { table: 'certificates', method: 'select', columns: '*', filters: [] });
  const ivIds = (ivAll.json?.data || []).map((c) => c.id);
  check('5.6', 'interviewer sees ONLY granted certificates', ivIds.length === 1 && ivIds[0] === certId, '1 (the granted one)', `${ivIds.length}`);
  const ivProfiles = await q(interviewer, { table: 'profiles', method: 'select', columns: '*', filters: [] });
  check('5.7', 'interviewer cannot enumerate profiles', ivProfiles.status === 403, '403', ivProfiles.status);
  const ivRoles = await q(interviewer, { table: 'user_roles', method: 'select', columns: '*', filters: [] });
  check('5.8', 'interviewer cannot enumerate roles', ivRoles.status === 403, '403', ivRoles.status);
  const provOther = await q(provider, { table: 'certificates', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'provider_id', value: 'someone-else' }] });
  check('5.9', 'provider cannot read another provider’s certificates', provOther.status === 403, '403', provOther.status);
  const del = await q(provider, { table: 'certificates', method: 'delete', filters: [{ type: 'eq', column: 'id', value: certId }] });
  check('5.10', 'certificate deletion is not permitted at all', del.status === 403, '403', del.status);
  const badCols = await q(student, { table: 'profiles', method: 'select', columns: '(SELECT encrypted_password FROM users) AS x', filters: [{ type: 'eq', column: 'id', value: studentId }] });
  check('5.11', 'SQL-expression smuggling in columns refused', badCols.status === 400, '400', badCols.status);

  console.log(`\n----------------------------------------`);
  console.log(`  ${pass} passed, ${fail} failed`);
  console.log(`----------------------------------------`);
  if (failures.length) {
    console.log('\nFAILURES:');
    for (const f of failures) console.log(`  [${f.id}] ${f.name}\n     expected: ${f.expected}\n     actual:   ${f.actual}`);
  }
  console.log(`\nE2E_CERT_ID=${certId}`);
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('DRIVER ERROR', e); process.exit(2); });
