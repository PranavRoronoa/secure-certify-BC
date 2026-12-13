#!/usr/bin/env node
/*
 * End-to-end test of the Security Intelligence & Verification Center.
 *
 * Nothing is simulated: it starts its own Hardhat node, deploys the contracts,
 * runs the real server from a throwaway copy of server/ against a throwaway
 * database, and drives it over HTTP. Your data, uploads, keys and any chain or
 * server you already have running are untouched.
 *
 *   TEST_MONGO_URI=mongodb://127.0.0.1:27017 npm run test:security-center
 */
import { spawn, spawnSync } from 'child_process';
import crypto from 'crypto';
import fs from 'fs';
import net from 'net';
import os from 'os';
import path from 'path';
import mongoose from 'mongoose';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';

const ROOT = path.resolve(import.meta.dirname, '..');
const MONGO_BASE = process.env.TEST_MONGO_URI || 'mongodb://127.0.0.1:27017';
const DB_NAME = `securecertify_sectest_${process.pid}`;
const [host, query = ''] = MONGO_BASE.split('?');
const MONGO_URI = `${host.replace(/\/$/, '')}/${DB_NAME}${query ? `?${query}` : ''}`;

let passed = 0;
let failed = 0;
function check(name, ok, extra) {
  if (ok) { passed += 1; console.log(`  PASS  ${name}`); } else {
    failed += 1;
    console.log(`  FAIL  ${name}${extra === undefined ? '' : ` :: ${JSON.stringify(extra).slice(0, 600)}`}`);
  }
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => {
    const { port } = s.address();
    s.close(() => resolve(port));
  });
});

const sandbox = fs.mkdtempSync(path.join(os.tmpdir(), 'sc-security-'));
fs.cpSync(path.join(ROOT, 'server'), path.join(sandbox, 'server'), {
  recursive: true, filter: (src) => !src.includes('node_modules'),
});
fs.copyFileSync(path.join(ROOT, 'package.json'), path.join(sandbox, 'package.json'));
fs.symlinkSync(path.join(ROOT, 'node_modules'), path.join(sandbox, 'node_modules'));

const chainPort = await freePort();
const apiPort = await freePort();
const BASE = `http://127.0.0.1:${apiPort}`;
const recovery = ml_kem768.keygen();
const env = {
  ...process.env,
  PORT: String(apiPort),
  MONGO_URI,
  JWT_SECRET: crypto.randomBytes(32).toString('hex'),
  PQC_MASTER_KEY: crypto.randomBytes(32).toString('base64'),
  PQC_RECOVERY_PUBLIC_KEY: Buffer.from(recovery.publicKey).toString('base64'),
  SECURECERTIFY_CHAIN_RPC_URL: `http://127.0.0.1:${chainPort}`,
  SECURECERTIFY_CHAIN_DEPLOYMENT: path.join(sandbox, 'deployment.json'),
  SECURECERTIFY_CHAIN_NETWORK: 'localhost',
  HARDHAT_LOCAL_PORT: String(chainPort),
  AI_SERVICE_DISABLED: 'true',
  SECURECERTIFY_ML_DISABLED: 'true',
};

const children = new Set();
const HARDHAT = path.join(ROOT, 'blockchain', 'node_modules', '.bin', 'hardhat');

async function startChain() {
  const child = spawn(HARDHAT, ['node', '--port', String(chainPort)], { cwd: path.join(ROOT, 'blockchain'), env, stdio: 'ignore' });
  children.add(child);
  for (let i = 0; i < 120; i++) {
    try {
      const res = await fetch(env.SECURECERTIFY_CHAIN_RPC_URL, {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_chainId', params: [] }),
      });
      if (res.ok) return child;
    } catch { /* not up yet */ }
    await sleep(250);
  }
  throw new Error('hardhat node did not start');
}

function deploy() {
  const run = spawnSync(HARDHAT, ['run', 'scripts/deploy-local.js', '--network', 'localhost'],
    { cwd: path.join(ROOT, 'blockchain'), env, encoding: 'utf-8' });
  if (run.status !== 0) throw new Error(`deploy failed: ${run.stderr}`);
}

async function stop(child) {
  // A child ended by a signal has a null exitCode, so check both or this waits forever.
  if (!child || child.exitCode !== null || child.signalCode !== null) return;
  const gone = new Promise((r) => child.once('exit', r));
  child.kill('SIGTERM');
  await gone;
}

let serverLog = '';
async function startServer() {
  const child = spawn(process.execPath, ['server/index.js'], { cwd: sandbox, env });
  children.add(child);
  child.stdout.on('data', (d) => { serverLog += d; });
  child.stderr.on('data', (d) => { serverLog += d; });
  for (let i = 0; i < 120; i++) {
    try { if ((await fetch(`${BASE}/health`)).ok) return child; } catch { /* starting */ }
    await sleep(250);
  }
  throw new Error(`server did not start:\n${serverLog}`);
}

async function api(method, url, { token, body, file } = {}) {
  const headers = token ? { Authorization: `Bearer ${token}` } : {};
  let payload;
  if (file) {
    payload = new FormData();
    payload.append('file', new Blob([file], { type: 'application/pdf' }), 'document.pdf');
  } else if (body) {
    headers['Content-Type'] = 'application/json';
    payload = JSON.stringify(body);
  }
  const res = await fetch(`${BASE}${url}`, { method, headers, body: payload });
  const raw = Buffer.from(await res.arrayBuffer());
  let json = null;
  try { json = JSON.parse(raw); } catch { /* binary */ }
  return { status: res.status, body: json, raw };
}

async function account(role, name) {
  const res = await api('POST', '/auth/v1/signup', {
    body: { email: `${name}-${process.pid}@example.test`, password: 'Test-password-1', data: { role, full_name: name } },
  });
  if (res.status !== 200) throw new Error(`signup ${name}: ${JSON.stringify(res.body)}`);
  return { token: res.body.session.access_token, ...res.body.user };
}

async function issue(provider, student, label) {
  const pdf = Buffer.from(`%PDF-1.4\n% ${label} ${crypto.randomUUID()}\nGrade: B\n%%EOF\n`);
  const form = new FormData();
  form.append('file', new Blob([pdf], { type: 'application/pdf' }), 'certificate.pdf');
  const stored = await fetch(`${BASE}/storage/v1/object/certificates/x`, {
    method: 'POST', headers: { Authorization: `Bearer ${provider.token}` }, body: form,
  }).then((r) => r.json());
  const res = await api('POST', '/api/query', {
    token: provider.token,
    body: {
      table: 'certificates',
      method: 'insert',
      data: {
        student_id: student.id, student_uid: student.student_uid, certificate_name: label,
        file_url: stored.publicUrl, file_type: 'pdf', status: 'issued', issued_at: new Date().toISOString(),
      },
    },
  });
  if (res.status !== 200) throw new Error(`issue ${label}: ${JSON.stringify(res.body)}`);
  const file = stored.publicUrl.split('/uploads/')[1];
  return { id: res.body.data[0].id, pdf, path: path.join(sandbox, 'uploads', file), token: null };
}

let chainNode;
let server;
try {
  chainNode = await startChain();
  deploy();
  server = await startServer();
  await mongoose.connect(MONGO_URI);
  const db = mongoose.connection.db;

  const admin = await account('student_admin', 'coordinator');
  const provider = await account('certificate_provider', 'provider');
  const otherProvider = await account('certificate_provider', 'other-provider');
  const student = await account('student', 'student');
  const interviewer = await account('interviewer', 'interviewer');
  const sec = (method, url, options = {}) => api(method, `/api/security${url}`, { token: admin.token, ...options });
  const verify = async (cert, file) => (await sec('POST', `/documents/${cert.id}/verify`, { file })).body.data;
  const waitConfirmed = async (certId) => {
    for (let i = 0; i < 60; i++) {
      const res = await sec('GET', `/documents/${certId}`);
      if (res.body.data?.attestation?.chain.status === 'CONFIRMED') return res.body.data;
      await sleep(250);
    }
    return (await sec('GET', `/documents/${certId}`)).body.data;
  };

  console.log('\nAuthorization');
  check('anonymous request is 401', (await api('GET', '/api/security/overview')).status === 401);
  for (const [who, user] of [['student', student], ['provider', provider], ['interviewer', interviewer]]) {
    const urls = ['/overview', '/pqc', '/blockchain', '/documents', '/audit', '/alerts', '/demo/documents'];
    const statuses = await Promise.all(urls.map((u) => sec('GET', u, { token: user.token }).then((r) => r.status)));
    check(`${who} is refused on every coordinator view`, statuses.every((s) => s === 403), statuses);
  }
  check('a provider cannot approve itself',
    (await sec('POST', `/issuers/${provider.id}/approve`, { token: provider.token })).status === 403);

  console.log('\nIssuer trust');
  const early = await issue(provider, student, 'Before approval');
  const refused = await sec('POST', `/documents/${early.id}/sign`);
  check('signing is refused for an unapproved issuer', refused.status === 409 && refused.body.code === 'ISSUER_NOT_TRUSTED', refused.body);
  check('a student account cannot be approved as issuer',
    (await sec('POST', `/issuers/${student.id}/approve`)).status === 400);
  const approval = await sec('POST', `/issuers/${provider.id}/approve`);
  check('coordinator approves the issuer and key v1 is created', approval.status === 201 && approval.body.data.version === 1, approval.body);
  check('approving twice is refused', (await sec('POST', `/issuers/${provider.id}/approve`)).status === 409);
  const keyRow = await db.collection('security_issuer_keys').findOne({ issuer_user_id: provider.id });
  check('the database holds only an encrypted seed (no private key field)',
    keyRow.wrapped_seed?.ct && !keyRow.secret_key && !keyRow.private_key && !keyRow.seed, Object.keys(keyRow));
  check('a recovery copy is sealed with ML-KEM-768', keyRow.recovery?.algorithm === 'ML-KEM-768');

  console.log('\nSigning and registration');
  const cert = await issue(provider, student, 'Quantum Computing Diploma');
  const detail = await waitConfirmed(cert.id);
  const att = detail.attestation;
  check('issuing by an approved provider signs and registers automatically', att?.chain.status === 'CONFIRMED', detail);
  check('the signature is ML-DSA-65 sized (3309 bytes)', att?.algorithm === 'ML-DSA-65' && att.signatureBytes === 3309, att);
  check('a real transaction hash and block number are stored', /^0x[0-9a-f]{64}$/.test(att?.chain.txHash) && att.chain.blockNumber > 0);
  const receipt = await fetch(env.SECURECERTIFY_CHAIN_RPC_URL, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'eth_getTransactionReceipt', params: [att.chain.txHash] }),
  }).then((r) => r.json());
  check('the node confirms that transaction', receipt.result?.status === '0x1' && Number(receipt.result.blockNumber) === att.chain.blockNumber);

  const record = (await sec('GET', `/blockchain/records/${att.documentRef}`)).body.data;
  check('the chain record matches hash, signature and issuer key', Object.values(record.matches || {}).every(Boolean) && record.matches !== null, record.matches);

  console.log('\nIdempotency');
  const before = (await sec('GET', '/blockchain')).body.data.network.totalOnChain;
  const repeat = await Promise.all([1, 2, 3, 4].map(() => sec('POST', `/documents/${cert.id}/sign`)));
  repeat.push(await sec('POST', `/documents/${cert.id}/register`, { token: provider.token }));
  const after = (await sec('GET', '/blockchain')).body.data.network.totalOnChain;
  check('repeating sign/register sends no new transaction',
    repeat.every((r) => r.status === 200 && r.body.data.chain.txHash === att.chain.txHash) && before === after, { before, after });
  const second = await issue(provider, student, 'Concurrent');
  await Promise.all([1, 2, 3, 4, 5].map(() => sec('POST', `/documents/${second.id}/sign`)));
  await waitConfirmed(second.id);
  check('concurrent signing yields one attestation and one record',
    await db.collection('security_attestations').countDocuments({ certificate_id: second.id }) === 1
    && (await sec('GET', '/blockchain')).body.data.network.totalOnChain === after + 1);
  check('another provider cannot sign or read this certificate',
    (await sec('POST', `/documents/${cert.id}/sign`, { token: otherProvider.token })).status === 403
    && (await sec('GET', `/documents/${cert.id}`, { token: otherProvider.token })).status === 403);
  check('a provider cannot run coordinator verification',
    (await sec('POST', `/documents/${cert.id}/verify`, { token: provider.token })).status === 403);

  console.log('\nVerification');
  let result = await verify(cert);
  check('the stored original verifies as AUTHENTIC', result.verdict === 'AUTHENTIC', result);
  result = await verify(cert, cert.pdf);
  check('an uploaded copy of the original verifies as AUTHENTIC', result.verdict === 'AUTHENTIC', result);
  const forged = Buffer.from(cert.pdf.toString().replace('Grade: B', 'Grade: A'));
  result = await verify(cert, forged);
  check('a one-byte change is detected as TAMPERED', result.verdict === 'TAMPERED' && result.hashMatches === false, result);
  check('the signature does not verify for the modified file', result.signature === 'NOT_FOR_THIS_FILE', result.signature);
  check('the blockchain fingerprint does not match the modified file', result.blockchain === 'HASH_MISMATCH', result.blockchain);
  check('a non-document upload is rejected', (await sec('POST', `/documents/${cert.id}/verify`, { file: Buffer.from('hello') })).status === 400);
  const sigOnly = (await sec('POST', `/documents/${cert.id}/verify-signature`)).body.data;
  check('signature-only check passes for the original', sigOnly.signature === 'VALID' && sigOnly.issuerTrusted);
  const hashed = (await sec('POST', `/documents/${cert.id}/hash`)).body.data;
  check('hashing returns the SHA-256 of the stored file', hashed.computedHash === crypto.createHash('sha256').update(cert.pdf).digest('hex'));

  console.log('\nTampering with stored data');
  const atts = db.collection('security_attestations');
  const original = await atts.findOne({ certificate_id: cert.id });
  const bytes = Buffer.from(original.signature, 'base64');
  bytes[10] ^= 1;
  await atts.updateOne({ certificate_id: cert.id }, { $set: { signature: bytes.toString('base64') } });
  result = await verify(cert);
  check('an altered stored signature is INVALID_SIGNATURE', result.verdict === 'INVALID_SIGNATURE', result.verdict);
  await atts.updateOne({ certificate_id: cert.id }, { $set: { signature: original.signature } });

  fs.writeFileSync(cert.path, forged);
  result = await verify(cert);
  check('a file replaced on disk is detected', result.verdict === 'TAMPERED', result.verdict);
  const forgedHash = crypto.createHash('sha256').update(forged).digest('hex');
  await atts.updateOne({ certificate_id: cert.id }, { $set: { sha256: forgedHash } });
  await db.collection('certificates').updateOne({ id: cert.id }, { $set: { sha256_hash: forgedHash } });
  result = await verify(cert);
  check('rewriting the file AND both database hashes is still caught',
    result.verdict === 'INVALID_SIGNATURE' && result.blockchain === 'RECORD_CONFLICT', result);
  fs.writeFileSync(cert.path, cert.pdf);
  await atts.updateOne({ certificate_id: cert.id }, { $set: { sha256: original.sha256 } });
  await db.collection('certificates').updateOne({ id: cert.id }, { $set: { sha256_hash: original.sha256 } });
  check('restoring the originals restores AUTHENTIC', (await verify(cert)).verdict === 'AUTHENTIC');

  console.log('\nLive demonstration');
  const demoDoc = (await sec('POST', '/demo/documents')).body.data;
  check('a demo document is signed and registered', demoDoc?.chain.status === 'CONFIRMED' && demoDoc.isDemo, demoDoc);
  const fileOf = async (variant) => (await sec('GET', `/demo/documents/${demoDoc.documentRef}/file?variant=${variant}`)).raw;
  const good = await fileOf('original');
  const bad = await fileOf('tampered');
  check('the tampered copy differs by exactly one byte', good.length === bad.length && good.filter((b, i) => b !== bad[i]).length === 1);
  const demoVerify = (file) => sec('POST', `/demo/documents/${demoDoc.documentRef}/verify`, { file }).then((r) => r.body.data);
  check('Test 1: authentic document passes', (await demoVerify(good)).verdict === 'AUTHENTIC');
  const t2 = await demoVerify(bad);
  check('Test 2: modified document is TAMPERED', t2.verdict === 'TAMPERED' && t2.signature === 'NOT_FOR_THIS_FILE', t2);
  for (const method of ['altered', 'foreign-key']) {
    const t3 = (await sec('POST', `/demo/documents/${demoDoc.documentRef}/invalid-signature`, { body: { method } })).body.data;
    check(`Test 3: ${method} signature is rejected`, t3.verdict === 'INVALID_SIGNATURE' && t3.signature === 'INVALID', t3);
  }
  const alerts = (await sec('GET', '/alerts?includeDemo=true')).body.data.filter((a) => a.documentRef === demoDoc.documentRef);
  check('the demo raises integrity and signature alerts',
    ['INTEGRITY_MISMATCH', 'SIGNATURE_INVALID'].every((t) => alerts.some((a) => a.type === t)), alerts);
  check('demo alerts are excluded from real figures',
    !(await sec('GET', '/alerts')).body.data.some((a) => a.documentRef === demoDoc.documentRef));
  const ack = await sec('POST', `/alerts/${alerts[0].id}/acknowledge`);
  check('an alert can be acknowledged once', ack.status === 200 && (await sec('POST', `/alerts/${alerts[0].id}/acknowledge`)).status === 404);

  console.log('\nDashboard figures and audit trail');
  const overview = (await sec('GET', '/overview')).body.data;
  check('signed and registered counts match the database', overview.stats.signed === 2 && overview.stats.registered === 2, overview.stats);
  check('verified counts distinct authentic documents', overview.stats.verified === 1, overview.stats);
  check('failures are counted from recorded events', overview.stats.signatureFailures > 0 && overview.stats.integrityMismatches > 0, overview.stats);
  check('the unsigned certificate is reported', overview.stats.issuedUnsigned === 1, overview.stats);
  check('the key vault and chain are reported healthy', overview.keyVault.masterKey === 'ok' && overview.network.ready, overview.network);
  const audit = (await sec('GET', '/audit?includeDemo=true&perPage=100')).body.data;
  const actions = new Set((await db.collection('security_audit_events').distinct('action')));
  check('the trail records signing, chain, verification, failures and refusals',
    ['document.signed', 'chain.submitted', 'chain.confirmed', 'document.verified', 'signature.failed', 'integrity.mismatch', 'access.denied', 'issuer.approved'].every((a) => actions.has(a)), [...actions]);
  check('events carry the actor and a timestamp', audit.events.every((e) => e.actor && e.at), audit.events.find((e) => !e.actor));
  check('the audit hash chain is intact', (await sec('GET', '/audit/integrity')).body.data.intact === true);
  const row = await db.collection('security_audit_events').findOne({ action: 'document.verified', result: 'TAMPERED' });
  await db.collection('security_audit_events').updateOne({ _id: row._id }, { $set: { result: 'AUTHENTIC' } });
  const broken = (await sec('GET', '/audit/integrity')).body.data;
  check('editing an audit row is detected', broken.intact === false && broken.brokenAtSeq === row.seq, broken);
  await db.collection('security_audit_events').updateOne({ _id: row._id }, { $set: { result: 'TAMPERED' } });

  console.log('\nExisting verification pages');
  const token = (await db.collection('certificates').findOne({ id: cert.id })).qr_token;
  const publicRes = await api('GET', `/api/verify/${token}`);
  check('public QR verification reports the signature and chain state',
    publicRes.body.data.result === 'VALID' && publicRes.body.data.security.signature === 'VALID' && publicRes.body.data.security.blockchain === 'MATCH', publicRes.body);
  check('public verification leaks no fingerprint or transaction id',
    !publicRes.raw.includes(original.sha256) && !publicRes.raw.includes(att.chain.txHash));
  const uploaded = await api('POST', '/api/certificate-verification/upload', { token: admin.token, file: cert.pdf });
  check('upload verification reports the signed original', uploaded.body.data?.security?.verdict === 'AUTHENTIC', uploaded.body);

  console.log('\nKey lifecycle');
  const rotated = await sec('POST', `/issuers/${provider.id}/rotate`);
  check('rotation creates key v2', rotated.body.data.version === 2, rotated.body);
  check('documents signed with the retired key stay AUTHENTIC', (await verify(cert)).verdict === 'AUTHENTIC');
  const third = await issue(provider, student, 'Signed with v2');
  check('new documents use the new key', (await waitConfirmed(third.id)).attestation.keyVersion === 2);
  check('revoking needs a reason', (await sec('POST', `/keys/${approval.body.data.id}/revoke`, { body: {} })).status === 400);
  await sec('POST', `/keys/${approval.body.data.id}/revoke`, { body: { reason: 'Test compromise' } });
  result = await verify(cert);
  check('a valid signature from a revoked key is UNTRUSTED_ISSUER',
    result.signature === 'VALID' && result.verdict === 'UNTRUSTED_ISSUER', result);
  await api('POST', `/api/certificates/${third.id}/revoke`, { token: admin.token });
  check('a revoked certificate is reported REVOKED', (await verify(third)).verdict === 'REVOKED');

  console.log('\nOwner recovery of signing keys');
  const secretFile = path.join(sandbox, 'recovery-secret.key');
  fs.writeFileSync(secretFile, Buffer.from(recovery.secretKey).toString('base64'), { mode: 0o600 });
  const newMaster = crypto.randomBytes(32).toString('base64');
  const run = spawnSync(process.execPath, ['server/scripts/recoverSigningKeys.js', secretFile],
    { cwd: sandbox, env: { ...env, PQC_MASTER_KEY: newMaster }, encoding: 'utf-8' });
  check('the ML-KEM recovery script re-seals every signing key', run.status === 0 && /Restored \d+ signing key\(s\); 0 had/.test(run.stdout), run.stdout + run.stderr);
  await stop(server);
  env.PQC_MASTER_KEY = newMaster;
  server = await startServer();
  const fourth = await issue(provider, student, 'After recovery');
  check('signing works with the recovered keys', (await waitConfirmed(fourth.id)).attestation?.chain.status === 'CONFIRMED');

  console.log('\nBlockchain outage and reset');
  await stop(chainNode);
  const offline = (await sec('GET', '/overview')).body.data;
  check('the dashboard stays up and reports the node unreachable', offline.network.ready === false && offline.network.code === 'CHAIN_UNREACHABLE', offline.network);
  result = await verify(second);
  check('verification without the chain is never reported as fully authentic',
    result.blockchain === 'UNAVAILABLE' && result.verdict !== 'AUTHENTIC', result);
  const fifth = await issue(provider, student, 'While offline');
  await sleep(1500);
  const offlineDetail = (await sec('GET', `/documents/${fifth.id}`)).body.data.attestation;
  check('issuance still works; registration is FAILED with no transaction id',
    offlineDetail?.chain.status === 'FAILED' && !offlineDetail.chain.txHash, offlineDetail);
  check('a demo cannot be faked while the chain is down', (await sec('POST', '/demo/documents')).status === 503);

  chainNode = await startChain();
  check('an empty restarted chain is reported as not deployed',
    (await sec('GET', '/overview')).body.data.network.code === 'CHAIN_NOT_DEPLOYED');
  deploy();
  result = await verify(second);
  check('a registration lost in a reset is RECORD_MISSING', result.blockchain === 'RECORD_MISSING' && result.verdict !== 'AUTHENTIC', result);
  const again = (await sec('POST', `/documents/${second.id}/register`)).body.data;
  check('it can be registered again, keeping the earlier transaction',
    again.chain.status === 'CONFIRMED' && again.chain.previousRegistrations === 1, again);
  const retried = (await sec('POST', `/documents/${fifth.id}/register`)).body.data;
  check('the failed registration can be retried', retried.chain.status === 'CONFIRMED', retried);
  check('no unhandled errors in the server log', !/unhandled|TypeError|ReferenceError/i.test(serverLog), serverLog.slice(-800));
} catch (err) {
  failed += 1;
  console.error('\nTest run aborted:', err);
  console.error(serverLog.slice(-2000));
} finally {
  for (const child of children) await stop(child);
  if (mongoose.connection.readyState === 1) await mongoose.connection.db.dropDatabase();
  await mongoose.disconnect();
  fs.rmSync(sandbox, { recursive: true, force: true });
}

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
