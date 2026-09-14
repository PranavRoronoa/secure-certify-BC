/*
 * E2E part 2 — access-request approval and certificate revocation.
 *
 * Self-contained: creates its own provider/student/interviewer and a fresh
 * certificate, so the interviewer has NO prior direct-share audit row. That is
 * the realistic path a request-approval takes, and the one part 1 could not
 * reach because it had already direct-shared with its interviewer.
 */
const API = 'http://localhost:3001';
const ORIGIN = 'http://localhost:8080';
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
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch { /* */ }
  return { status: res.status, json, text };
}
const q = (token, body) => api('/api/query', { method: 'POST', token, body });

const s = Date.now();
const PW = 'integration-test-pw';
const em = (r) => `p2-${r}-${s}@example.com`;
const UID = `P2UID${s}`;
const PDF = Buffer.concat([Buffer.from('%PDF-1.4\n'), Buffer.from('part two fixture '.repeat(20)), Buffer.from('\n%%EOF\n')]);

async function signup(role, extra = {}) {
  return api('/auth/v1/signup', { method: 'POST', body: { email: em(role), password: PW, data: { full_name: `P2 ${role}`, role, ...extra } } });
}
async function tokenFor(role) { return (await api('/auth/v1/login', { method: 'POST', body: { email: em(role), password: PW } })).json.session.access_token; }

(async () => {
  const sp = await signup('certificate_provider');
  const ss = await signup('student', { student_uid: UID });
  const si = await signup('interviewer');
  const provider = await tokenFor('certificate_provider');
  const student = await tokenFor('student');
  const interviewer = await tokenFor('interviewer');
  const studentId = ss.json.user.id;
  const ivCode = si.json.user.user_code;

  // issue a fresh certificate
  const fd = new FormData();
  fd.append('file', new Blob([PDF], { type: 'application/pdf' }), 'p2.pdf');
  const up = await (await fetch(`${API}/storage/v1/object/certificates/${UID}/p2.pdf`, { method: 'POST', headers: { Authorization: `Bearer ${provider}`, Origin: ORIGIN }, body: fd })).json();
  const ins = await q(provider, { table: 'certificates', method: 'insert', data: { student_uid: UID, student_id: studentId, certificate_name: 'P2 Certificate', file_url: up.publicUrl, file_type: 'pdf', status: 'issued', issued_at: new Date().toISOString() } });
  const certId = ins.json.data[0].id;
  const own = await q(student, { table: 'certificates', method: 'select', columns: '*', filters: [{ type: 'eq', column: 'student_id', value: studentId }] });
  const tok = own.json.data.find((c) => c.id === certId).qr_token;

  section('=== 4B. ACCESS REQUEST -> APPROVAL (fresh interviewer, no prior share) ===');
  const req = await q(interviewer, { table: 'access_requests', method: 'insert', data: { student_id: studentId, student_uid: UID } });
  check('4B.1', 'interviewer files an access request', req.status === 200, '200', `${req.status} ${req.json?.error || ''}`);
  const reqId = req.json?.data?.[0]?.id;
  check('4B.2', 'request stored as pending', req.json?.data?.[0]?.status === 'pending', 'pending', req.json?.data?.[0]?.status);

  const dup = await q(interviewer, { table: 'access_requests', method: 'insert', data: { student_id: studentId, student_uid: UID } });
  check('4B.3', 'B10 — duplicate request refused (409)', dup.status === 409, '409', `${dup.status} ${dup.json?.error || ''}`);

  const beforeApproval = await api(`/api/certificates/${certId}/download?disposition=inline`, { token: interviewer });
  check('4B.4', 'before approval — no access', beforeApproval.status === 403, '403', beforeApproval.status);

  const studentSees = await q(student, { table: 'access_requests', method: 'select', columns: '*', filters: [] });
  check('4B.5', 'student sees the pending request', (studentSees.json?.data || []).some((r) => r.id === reqId), 'present', studentSees.status);

  const appr = await q(student, { table: 'access_requests', method: 'update', filters: [{ type: 'eq', column: 'id', value: reqId }], data: { status: 'approved', approved_certificate_ids: [certId] } });
  check('4B.6', 'student approves the request', appr.status === 200, '200', `${appr.status} ${appr.json?.error || ''}`);
  check('4B.6b', 'V8 — responded_at is server-stamped', !!appr.json?.data?.[0]?.responded_at, 'ISO timestamp', JSON.stringify(appr.json?.data?.[0]?.responded_at));

  const acc = await api('/api/certificates/my-access', { token: interviewer });
  const perms = ((acc.json?.data || []).find((e) => e.certificateId === certId)?.permissions || []).sort();
  check('4B.7', 'B3 — approval grants View + Verify ONLY', JSON.stringify(perms) === JSON.stringify(['verify', 'view']), '["verify","view"]', JSON.stringify(perms));

  const inl = await api(`/api/certificates/${certId}/download?disposition=inline`, { token: interviewer, raw: true });
  check('4B.8', 'approved — VIEW works', inl.status === 200 && inl.buf.slice(0, 5).toString() === '%PDF-', '200 + PDF', inl.status);
  const ver = await api(`/api/certificates/${certId}/verify-integrity`, { token: interviewer });
  check('4B.9', 'approved — VERIFY works', ver.json?.data?.result === 'MATCH', 'MATCH', JSON.stringify(ver.json).slice(0, 60));
  const dl = await api(`/api/certificates/${certId}/download`, { token: interviewer });
  check('4B.10', 'B3 — approved request CANNOT download', dl.status === 403, '403', `${dl.status} ${dl.json?.error || ''}`);

  const ivRow = (await q(interviewer, { table: 'certificates', method: 'select', columns: '*', filters: [] })).json.data.find((c) => c.id === certId);
  check('4B.11', 'B1 — interviewer row still withholds qr_token', ivRow && !('qr_token' in ivRow), 'absent', Object.keys(ivRow || {}).join(','));

  section('=== 4C. CERTIFICATE REVOCATION ===');
  // grant download explicitly so the revocation block is observable
  const shareDl = await api('/api/certificates/share', { method: 'POST', token: student, body: { certificateIds: [certId], interviewerUserCode: ivCode, permissions: ['view', 'verify', 'download'] } });
  check('4C.1', 'student grants download via direct share', shareDl.status === 200, '200', `${shareDl.status} ${shareDl.json?.error || ''}`);
  const liveGrants = (await api('/api/certificates/my-shares', { token: student })).json.data.filter((g) => g.certificateId === certId && g.active);
  check('4C.2', 'B11 — still exactly ONE live grant after re-share', liveGrants.length === 1, '1', liveGrants.length);

  const dlOk = await api(`/api/certificates/${certId}/download`, { token: interviewer, raw: true });
  check('4C.3', 'download works while certificate is valid', dlOk.status === 200, '200', dlOk.status);

  const rev = await api(`/api/certificates/${certId}/revoke`, { method: 'POST', token: student });
  check('4C.4', 'POST /certificates/:id/revoke succeeds', rev.status === 200 && rev.json?.data?.status === 'revoked', '200 revoked', `${rev.status}`);

  const dlBlocked = await api(`/api/certificates/${certId}/download`, { token: interviewer });
  check('4C.5', 'B2 — revoked certificate CANNOT be downloaded', dlBlocked.status === 403 && /revoked/i.test(dlBlocked.json?.error || ''), '403 + revoked reason', `${dlBlocked.status} ${dlBlocked.json?.error}`);
  const inlStill = await api(`/api/certificates/${certId}/download?disposition=inline`, { token: interviewer, raw: true });
  check('4C.6', 'B2 — revoked certificate can still be VIEWED', inlStill.status === 200, '200', inlStill.status);
  const verStill = await api(`/api/certificates/${certId}/verify-integrity`, { token: interviewer });
  check('4C.7', 'B2 — verify still permitted on a revoked certificate', verStill.json?.data?.result === 'MATCH', 'MATCH', JSON.stringify(verStill.json).slice(0, 50));

  const ownerDl = await api(`/api/certificates/${certId}/download`, { token: student, raw: true });
  check('4C.8', 'owner can still download their own revoked certificate', ownerDl.status === 200, '200', ownerDl.status);
  const provDl = await api(`/api/certificates/${certId}/download`, { token: provider, raw: true });
  check('4C.9', 'issuing provider can still download it', provDl.status === 200, '200', provDl.status);

  const pub = await api(`/api/verify/${tok}`);
  check('4C.10', 'public verification reports REVOKED', pub.json?.data?.result === 'REVOKED', 'REVOKED', pub.json?.data?.result);
  check('4C.11', 'integrity still MATCH (file untouched)', pub.json?.data?.integrity?.result === 'MATCH', 'MATCH', JSON.stringify(pub.json?.data?.integrity));
  check('4C.12', 'B15 — still no hash in the public response', !/[0-9a-f]{64}/.test(JSON.stringify(pub.json.data.integrity)), 'no hash', JSON.stringify(pub.json.data.integrity));

  section('=== 4D. SHARE EXPIRY ===');
  const past = await api('/api/certificates/share', { method: 'POST', token: student, body: { certificateIds: [certId], interviewerUserCode: ivCode, expiresAt: '2020-01-01' } });
  check('4D.1', 'past expiry date refused', past.status === 400, '400', `${past.status} ${past.json?.error || ''}`);
  const future = new Date(Date.now() + 86400000).toISOString();
  const withExp = await api('/api/certificates/share', { method: 'POST', token: student, body: { certificateIds: [certId], interviewerUserCode: ivCode, permissions: ['view'], expiresAt: future } });
  check('4D.2', 'future expiry accepted', withExp.status === 200, '200', `${withExp.status} ${withExp.json?.error || ''}`);
  const sh = (await api('/api/certificates/my-shares', { token: student })).json.data.filter((g) => g.certificateId === certId && g.active);
  check('4D.3', 'expiry stored on the grant', sh.length === 1 && !!sh[0].expiresAt, 'expiresAt set', JSON.stringify(sh.map((x) => x.expiresAt)));

  console.log(`\n----------------------------------------`);
  console.log(`  ${pass} passed, ${fail} failed`);
  console.log(`----------------------------------------`);
  if (failures.length) { console.log('\nFAILURES:'); for (const f of failures) console.log(`  [${f.id}] ${f.name}\n     expected: ${f.expected}\n     actual:   ${f.actual}`); }
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('DRIVER ERROR', e); process.exit(2); });
