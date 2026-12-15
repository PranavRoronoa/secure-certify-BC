/*
 * E2E part 3 — role isolation. Self-contained accounts.
 * (Part 1 reached these checks but aborted earlier on a driver bug.)
 */
const API = 'http://localhost:3001';
const ORIGIN = 'http://localhost:8081';
let pass = 0, fail = 0; const failures = [];
function check(id, name, cond, expected, actual) {
  if (cond) { pass++; console.log(`  PASS  [${id}] ${name}`); }
  else { fail++; failures.push({ id, name, expected, actual }); console.log(`  FAIL  [${id}] ${name}\n          expected: ${expected}\n          actual:   ${actual}`); }
}
function section(t) { console.log(`\n${t}`); }

async function api(path, { method = 'GET', token, body, raw = false } = {}) {
  const headers = { Origin: ORIGIN };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(`${API}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  if (raw) return { status: res.status, buf: Buffer.from(await res.arrayBuffer()) };
  const text = await res.text(); let json = null; try { json = JSON.parse(text); } catch { /* */ }
  return { status: res.status, json, text };
}
const q = (token, body) => api('/api/query', { method: 'POST', token, body });

const s = Date.now();
const PW = 'integration-test-pw';
const em = (r) => `p3-${r}-${s}@example.com`;
const UID = `P3UID${s}`;
const PDF = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.from('part three '.repeat(30)), Buffer.from('\n%%EOF\n')]);

async function signup(role, extra = {}) {
  return api('/auth/v1/signup', { method: 'POST', body: { email: em(role), password: PW, data: { full_name: `P3 ${role}`, role, ...extra } } });
}
async function tok(role) { return (await api('/auth/v1/login', { method: 'POST', body: { email: em(role), password: PW } })).json.session.access_token; }

(async () => {
  const sp = await signup('certificate_provider');
  const ss = await signup('student', { student_uid: UID });
  const si = await signup('interviewer');
  const s2 = await signup('student2', {});           // no role -> should fail
  const provider = await tok('certificate_provider');
  const student = await tok('student');
  const interviewer = await tok('interviewer');
  const studentId = ss.json.user.id;

  check('5.0', 'invalid role at signup rejected', s2.status === 400, '400', `${s2.status} ${s2.json?.error || ''}`);

  // a certificate to probe against
  const fd = new FormData();
  fd.append('file', new Blob([PDF], { type: 'application/pdf' }), 'p3.pdf');
  const up = await (await fetch(`${API}/storage/v1/object/certificates/${UID}/p3.pdf`, { method: 'POST', headers: { Authorization: `Bearer ${provider}`, Origin: ORIGIN }, body: fd })).json();
  const ins = await q(provider, { table: 'certificates', method: 'insert', data: { student_uid: UID, student_id: studentId, certificate_name: 'P3 Cert', file_url: up.publicUrl, file_type: 'pdf', status: 'issued', issued_at: new Date().toISOString() } });
  const certId = ins.json.data[0].id;

  section('=== 5. ROLE ISOLATION ===');
  section('--- student cannot perform provider/admin operations ---');
  const si1 = await q(student, { table: 'certificates', method: 'insert', data: { student_uid: UID, student_id: studentId, certificate_name: 'x', file_url: up.publicUrl, file_type: 'pdf' } });
  check('5.1', 'student cannot issue a certificate', si1.status === 403, '403', `${si1.status} ${si1.json?.error || ''}`);

  const fd2 = new FormData();
  fd2.append('file', new Blob([PDF], { type: 'application/pdf' }), 'nope.pdf');
  const su = await fetch(`${API}/storage/v1/object/certificates/${UID}/nope.pdf`, { method: 'POST', headers: { Authorization: `Bearer ${student}`, Origin: ORIGIN }, body: fd2 });
  check('5.2', 'student cannot upload to storage', su.status === 403, '403', su.status);

  const sr = await q(student, { table: 'user_roles', method: 'update', filters: [{ type: 'eq', column: 'user_id', value: studentId }], data: { role: 'student_admin' } });
  check('5.3', 'B7 — student cannot change roles', sr.status === 403, '403', sr.status);
  const mass = await q(student, { table: 'user_roles', method: 'update', filters: [], data: { role: 'student_admin' } });
  check('5.4', 'B7 — unscoped mass role update refused', mass.status === 403 || mass.status === 400, '403/400', mass.status);
  const selfEsc = await q(student, { table: 'user_roles', method: 'insert', data: { user_id: studentId, role: 'student_admin' } });
  check('5.5', 'student cannot self-assign admin', selfEsc.status === 403, '403', `${selfEsc.status} ${selfEsc.json?.error || ''}`);
  const allProfiles = await q(student, { table: 'profiles', method: 'select', columns: '*', filters: [] });
  check('5.6', 'student cannot enumerate all profiles', allProfiles.status === 403, '403', allProfiles.status);
  const otherCerts = await q(student, { table: 'certificates', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'student_id', value: 'someone-else' }] });
  check('5.7', "student cannot read another student's certificates", otherCerts.status === 403, '403', otherCerts.status);
  const emailEdit = await q(student, { table: 'profiles', method: 'update', filters: [{ type: 'eq', column: 'id', value: studentId }], data: { email: 'hacker@evil.com' } });
  check('5.8', 'student cannot change their own email', emailEdit.status === 403, '403', emailEdit.status);

  section('--- interviewer cannot reach ungranted certificate data ---');
  const ivList = await q(interviewer, { table: 'certificates', method: 'select', columns: '*', filters: [] });
  check('5.9', 'interviewer with no grants sees nothing', (ivList.json?.data || []).length === 0, '0 rows', (ivList.json?.data || []).length);
  const ivDl = await api(`/api/certificates/${certId}/download`, { token: interviewer });
  check('5.10', 'interviewer cannot download an ungranted certificate', ivDl.status === 403, '403', ivDl.status);
  const ivInl = await api(`/api/certificates/${certId}/download?disposition=inline`, { token: interviewer });
  check('5.11', 'interviewer cannot view an ungranted certificate', ivInl.status === 403, '403', ivInl.status);
  const ivVer = await api(`/api/certificates/${certId}/verify-integrity`, { token: interviewer });
  check('5.12', 'interviewer cannot verify an ungranted certificate', ivVer.status === 403, '403', ivVer.status);
  const ivAna = await api(`/api/certificates/${certId}/analysis`, { token: interviewer });
  check('5.13', 'interviewer cannot run OCR/AI analysis on it', ivAna.status === 403, '403', ivAna.status);
  const ivChain = await api(`/api/certificates/${certId}/blockchain/verify`, { token: interviewer });
  check('5.14', 'interviewer cannot verify its ledger anchor', ivChain.status === 403, '403', ivChain.status);
  const ivAnchor = await api(`/api/certificates/${certId}/blockchain/anchor`, { method: 'POST', token: interviewer });
  check('5.15', 'interviewer cannot anchor it', ivAnchor.status === 403, '403', ivAnchor.status);
  const ivRevoke = await api(`/api/certificates/${certId}/revoke`, { method: 'POST', token: interviewer });
  check('5.16', 'interviewer cannot revoke it', ivRevoke.status === 403, '403', ivRevoke.status);
  const ivShare = await api('/api/certificates/share', { method: 'POST', token: interviewer, body: { certificateIds: [certId], interviewerUserCode: si.json.user.user_code } });
  check('5.17', 'interviewer cannot share someone else’s certificate', ivShare.status === 403, '403', ivShare.status);
  const ivRoles = await q(interviewer, { table: 'user_roles', method: 'select', columns: '*', filters: [] });
  check('5.18', 'interviewer cannot enumerate roles', ivRoles.status === 403, '403', ivRoles.status);

  section('--- verify-by-UID lookup is column-limited ---');
  const uidLookup = await q(interviewer, { table: 'certificates', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'student_uid', value: UID }, { type: 'eq', column: 'status', value: 'issued' }] });
  const row = (uidLookup.json?.data || [])[0];
  check('5.19', 'UID lookup returns only safe columns',
    row && !('qr_token' in row) && !('file_url' in row) && !('sha256_hash' in row) && !('student_id' in row),
    'no qr_token/file_url/sha256/student_id', Object.keys(row || {}).join(','));

  section('--- provider isolation ---');
  const provOther = await q(provider, { table: 'certificates', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'provider_id', value: 'someone-else' }] });
  check('5.20', "provider cannot read another provider's certificates", provOther.status === 403, '403', provOther.status);
  const provShare = await api('/api/certificates/share', { method: 'POST', token: provider, body: { certificateIds: [certId], interviewerUserCode: si.json.user.user_code } });
  check('5.21', 'provider cannot share a student’s certificate', provShare.status === 403, '403', provShare.status);
  const badUid = await q(provider, { table: 'certificates', method: 'insert', data: { student_uid: 'WRONG-UID', student_id: studentId, certificate_name: 'x', file_url: up.publicUrl, file_type: 'pdf' } });
  check('5.22', 'identity binding — mismatched student_uid refused', badUid.status === 400, '400', `${badUid.status} ${badUid.json?.error || ''}`);
  const traversal = await q(provider, { table: 'certificates', method: 'insert', data: { student_uid: UID, student_id: studentId, certificate_name: 'x', file_url: 'http://localhost:3001/uploads/../../../etc/passwd', file_type: 'pdf' } });
  check('5.23', 'path traversal in file_url refused', traversal.status === 400, '400', `${traversal.status} ${traversal.json?.error || ''}`);

  section('--- generic query surface ---');
  const del = await q(provider, { table: 'certificates', method: 'delete', filters: [{ type: 'eq', column: 'id', value: certId }] });
  check('5.24', 'certificate deletion not permitted', del.status === 403, '403', del.status);
  const smuggle = await q(student, { table: 'profiles', method: 'select', columns: '(SELECT encrypted_password FROM users) AS x', filters: [{ type: 'eq', column: 'id', value: studentId }] });
  check('5.25', 'SQL-expression smuggling refused', smuggle.status === 400, '400', smuggle.status);
  const badTable = await q(student, { table: 'users', method: 'select', columns: '*', filters: [] });
  check('5.26', 'unlisted table refused', badTable.status === 400, '400', badTable.status);
  const grantsTable = await q(student, { table: 'certificate_access_grants', method: 'select', columns: '*', filters: [] });
  check('5.27', 'grants table not reachable via /api/query', grantsTable.status === 400, '400', grantsTable.status);
  const writeHash = await q(provider, { table: 'certificates', method: 'insert', data: { student_uid: UID, student_id: studentId, certificate_name: 'x', file_url: up.publicUrl, file_type: 'pdf', sha256_hash: 'f'.repeat(64) } });
  check('5.28', 'client cannot supply sha256_hash', writeHash.status === 400, '400', writeHash.status);
  const writeToken = await q(provider, { table: 'certificates', method: 'insert', data: { student_uid: UID, student_id: studentId, certificate_name: 'x', file_url: up.publicUrl, file_type: 'pdf', qr_token: 'forged-token' } });
  check('5.29', 'client cannot supply qr_token', writeToken.status === 400, '400', writeToken.status);
  const badStatus = await q(provider, { table: 'certificates', method: 'insert', data: { student_uid: UID, student_id: studentId, certificate_name: 'x', file_url: up.publicUrl, file_type: 'pdf', status: 'verified' } });
  check('5.30', 'B11 — invalid certificate status refused', badStatus.status === 400, '400', `${badStatus.status} ${badStatus.json?.error || ''}`);

  console.log(`\n----------------------------------------`);
  console.log(`  ${pass} passed, ${fail} failed`);
  console.log(`----------------------------------------`);
  if (failures.length) { console.log('\nFAILURES:'); for (const f of failures) console.log(`  [${f.id}] ${f.name}\n     expected: ${f.expected}\n     actual:   ${f.actual}`); }
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('DRIVER ERROR', e); process.exit(2); });
