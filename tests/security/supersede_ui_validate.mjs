/* ESM stub: inert mock for the retired CommonJS require.cache mechanism
   described in the header. Not used by any live import; present solely so
   the historical stub/cache code parses in ESM. */
const require = { cache: Object.create(null), resolve: (spec) => String(spec) };
/*
 * ARCHIVED - security regression documentation (Phase 0A -> Phase 6C, now
 * per-workspace superceding tests/smoke.js).
 *
 * Ported mechanically from CommonJS to ES modules so the repository contains
 * no .cjs anywhere. This file is NOT executable against the current
 * SecureCertify server:
 *   - it was written for the retired single-file CommonJS/SQLite server
 *     (server/*.cjs, backend/, database.sqlite, the sqlite3 driver), which no
 *     longer exists;
 *   - it stubbed modules into the CommonJS require.cache, a mechanism ES
 *     modules do not have;
 *   - several APIs it exercised (chainAdapter, ledger, ocr, ipfsStorage,
 *     mlInference) are now async and live in server/services/.
 * The living equivalents of these invariants run under `npm test`
 * (tests/smoke.js) against the real Express + MongoDB server.
 */
// --- relocation shim ------------------------------------------------------
// Matches the other suites: they resolve server/ and src/ relative to
// __dirname having been written to run from the project root. In CommonJS
// __dirname is a module wrapper parameter, so this is an ordinary local
// assignment.
const __dirname = path.resolve(import.meta.dirname, '..', '..');
// -------------------------------------------------------------------------

/*
 * Phase 6C D5 validation harness — the certificate supersession UI.
 *
 * POST /certificates/:id/blockchain/supersede already existed and already owns
 * every decision that matters: only the owning student, the issuing provider
 * or an admin may call it (never an interviewer holding a grant), the
 * replacement must verifiably match its recorded fingerprint, a certificate
 * cannot supersede itself, and the chain decides whether the transaction is
 * accepted at all. This suite proves the UI added on top of it weakens none of
 * that, and that a certificate is only ever shown as SUPERSEDED once the API
 * confirmed it.
 *
 * It exercises the REAL client and the REAL panel: both are compiled with
 * esbuild (already a vite dependency; nothing new is installed) and evaluated
 * from memory. `fetch` is stubbed, so every backend outcome is scripted
 * exactly as server/certificateAccess.cjs writes it — including the success
 * payload's transaction hash and backend name, so the assertions that neither
 * is surfaced are made against the real payload rather than a sanitised copy.
 *
 * Part A - authorized-role visibility, and an interviewer never sees it
 * Part B - a certificate cannot be selected as its own replacement
 * Part C - an explicit confirmation is required before anything is sent
 * Part D - the existing endpoint receives exactly the existing request shape
 * Part E - success: the confirmed state is what the page acts on
 * Part F - every backend rejection is a safe error state, never a success
 * Part G - a malformed or unexpected response is not a supersession
 * Part H - no transaction internals, paths, hosts or secrets reach the DOM
 * Part I - the backend and the neighbouring features are untouched
 *
 * Writes nothing: no network call leaves the process, no server is started,
 * and database.sqlite is compared byte-for-byte.
 */
import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import Module from 'module';

const PROJECT = __dirname;
const SERVER = path.join(PROJECT, 'backend');
const SRC = path.join(PROJECT, 'frontend', 'src');

let pass = 0;
let fail = 0;
function check(label, condition, detail) {
  if (condition) { pass++; console.log('  PASS  ' + label); }
  else { fail++; console.log('  FAIL  ' + label + (detail ? '  ' + detail : '')); }
}
function section(name) { console.log('\n=== ' + name + ' ==='); }

function sha256File(p) {
  return crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
}
const dbPath = path.join(PROJECT, 'database.sqlite');
const dbBefore = fs.existsSync(dbPath) ? sha256File(dbPath) : null;

// --- compile the real client and the real panel ---------------------------
// Bundled in memory and evaluated through a Module whose resolution paths
// point at the project, so react/react-dom stay external (one copy, the
// project's) and NOTHING is written to disk anywhere.
import esbuild from 'esbuild';

function load(entry, virtualName) {
  const built = esbuild.buildSync({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: 'cjs',
    platform: 'node',
    jsx: 'automatic',
    alias: { '@': SRC },
    external: ['react', 'react-dom', 'react/jsx-runtime'],
    logLevel: 'silent',
  });
  const filename = path.join(SRC, virtualName);
  const mod = new Module(filename, null);
  mod.filename = filename;
  mod.paths = Module._nodeModulePaths(path.dirname(filename));
  mod._compile(built.outputFiles[0].text, filename);
  return { exports: mod.exports, filename };
}

const clientBundle = load(path.join(SRC, 'lib', 'certificateAccess.ts'), 'certificateAccess.supersede.bundle.cjs');
const errorsBundle = load(path.join(SRC, 'lib', 'errors.ts'), 'errors.supersede.bundle.cjs');
const panelBundle = load(path.join(SRC, 'components', 'SupersedePanel.tsx'), 'SupersedePanel.bundle.cjs');

const { supersedeCertificate } = clientBundle.exports;
const { getErrorMessage } = errorsBundle.exports;
const { SupersedePanel, selectableReplacements } = panelBundle.exports;

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

const OLD_ID = '11111111-2222-3333-4444-555555555555';
const NEW_ID = '99999999-8888-7777-6666-555555555555';
const TOKEN = 'test.jwt.token';

// Rows shaped exactly as the page holds them (server/authorize.cjs pins the
// readable column list; these are the columns Certificates.tsx reads).
const OLD_CERT = {
  id: OLD_ID,
  certificate_name: 'BSc Computer Science',
  student_uid: 'STU-0001',
  status: 'issued',
  issued_at: '2025-06-01T00:00:00.000Z',
};
const NEW_CERT = {
  id: NEW_ID,
  certificate_name: 'BSc Computer Science (corrected)',
  student_uid: 'STU-0001',
  status: 'issued',
  issued_at: '2026-02-02T00:00:00.000Z',
};
// A retired pre-Phase-4 row: the page already withholds every action from
// these because no route can resolve a NULL id.
const LEGACY_CERT = {
  id: null,
  certificate_name: 'Legacy record',
  student_uid: 'STU-0001',
  status: 'draft',
  issued_at: null,
};

function render(props) {
  return renderToStaticMarkup(
    React.createElement(SupersedePanel, Object.assign({
      certificate: OLD_CERT,
      certificates: [OLD_CERT, NEW_CERT],
      onSuperseded: () => {},
    }, props)),
  );
}

// Visible text only, with entities decoded — the assertions should describe
// what a person reads, not what the class attributes happen to say.
function text(html) {
  return html
    .replace(/<[^>]*>/g, ' ')
    .replace(/&#x27;|&#39;/g, "'")
    .replace(/&quot;/g, '"')
    .replace(/&amp;/g, '&')
    .replace(/&mdash;/g, '—')
    .replace(/\s+/g, ' ')
    .trim();
}

// --- the browser globals the client reads ---------------------------------
globalThis.localStorage = {
  getItem: (k) => (k === 'supabase.auth.token' ? TOKEN : null),
  setItem: () => {},
  removeItem: () => {},
};

// Every request the client attempts is recorded here. A test that expects no
// request asserts against this list, so "did not supersede" is proved by the
// absence of a call rather than by the absence of a visible success.
let requests = [];
let respond = () => { throw new Error('no response scripted'); };

globalThis.fetch = async (url, init) => {
  requests.push({ url: String(url), init: init || {} });
  return respond(String(url), init || {});
};

function scriptJson(status, body) {
  respond = () => new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}
function scriptRaw(status, body) {
  respond = () => new Response(body, { status });
}

// The server's real success payload (supersedeOnChain() in
// server/certificateChainSync.cjs, returned as `data` by the route). txHash and
// backend are present here precisely because the assertions below are that
// they do NOT come out the other side.
const TX_HASH = '0x' + 'ab12cd34'.repeat(8);
const SUCCESS_PAYLOAD = {
  data: {
    superseded: true,
    txHash: TX_HASH,
    oldCertificateId: OLD_ID,
    newCertificateId: NEW_ID,
    backend: 'ethereum',
  },
};

async function attempt(oldId, newId) {
  requests = [];
  try {
    const value = await supersedeCertificate(oldId, newId);
    return { resolved: true, value };
  } catch (err) {
    // Exactly what the panel puts in its error paragraph.
    return {
      resolved: false,
      message: getErrorMessage(err, 'Failed to supersede this certificate'),
    };
  }
}

const page = fs.readFileSync(path.join(SRC, 'pages', 'Certificates.tsx'), 'utf-8');
const panelSrc = fs.readFileSync(path.join(SRC, 'components', 'SupersedePanel.tsx'), 'utf-8');
const client = fs.readFileSync(path.join(SRC, 'lib', 'certificateAccess.ts'), 'utf-8');
const route = fs.readFileSync(path.join(SERVER, 'routes', 'certificateAccess.js'), 'utf-8');

(async () => {

// ---- Part A: who is offered the action -----------------------------------
section('A. authorized-role visibility');

check('the action is gated on the same actor set the server enforces',
  /const canSupersede = canRevoke;/.test(page)
  && /userRole === "student" \|\|\s*userRole === "certificate_provider" \|\|\s*userRole === "student_admin";/.test(page));
check('the menu entry is rendered only for those actors',
  /\{canSupersede && !isSuperseded && \(\s*<DropdownMenuItem/.test(page));
check('the entry lives in the existing per-certificate actions menu',
  /<DropdownMenuItem onClick=\{\(\) => setSupersedeCert\(cert\)\}>/.test(page));

// The gate is a role allow-list, so "interviewer" can only reach the action by
// being named in it. Comments are stripped first — the prose around the gate
// says why an interviewer is excluded, which is not the same as including one.
const stripComments = (src) => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\r\n]*/g, '');
const gateBlock = stripComments(
  page.slice(page.indexOf('const canRevoke ='), page.indexOf('const isSuperseded =')));
check('an interviewer is not in the actor set that sees the action',
  !/interviewer/.test(gateBlock), gateBlock);
check('the whole actions menu is withheld from rows with no usable id',
  /\{cert\.id && \(\s*<div className="mt-auto flex gap-2 pt-1">/.test(page));

check('the server still restricts the route to owner, provider or admin',
  /const mayAct = \(cert\) => user\.role === 'student_admin'\s*\|\| cert\.student_id === user\.id \|\| cert\.provider_id === user\.id;/.test(route));
check('the server authorises BOTH certificates, not only the one in the path',
  /if \(!mayAct\(oldCert\) \|\| !mayAct\(newCert\)\)/.test(route));
check('the route requires authentication',
  /router\.post\('\/certificates\/:id\/blockchain\/supersede', requireAuth/.test(route));
check('the route is not gated on a grant permission an interviewer could hold',
  !/supersede[\s\S]{0,900}requirePermission|supersede[\s\S]{0,900}'verify'/.test(
    route.slice(route.indexOf("router.post('/certificates/:id/blockchain/supersede'"),
      route.indexOf("router.post('/certificates/:id/blockchain/supersede'") + 900)));

// ---- Part B: a certificate cannot replace itself -------------------------
section('B. self-selection is rejected');

const offered = selectableReplacements([OLD_CERT, NEW_CERT, LEGACY_CERT], OLD_ID);
check('the certificate being superseded is not offered as its own replacement',
  !offered.some((c) => c.id === OLD_ID), JSON.stringify(offered.map((c) => c.id)));
check('another existing certificate is offered', offered.some((c) => c.id === NEW_ID));
check('a row with no usable id is not offered',
  !offered.some((c) => !c.id), JSON.stringify(offered.map((c) => c.id)));
check('nothing else is filtered out, so lifecycle state stays the server’s call',
  offered.length === 1);
check('an empty list is handled without throwing',
  selectableReplacements([], OLD_ID).length === 0
  && selectableReplacements(undefined, OLD_ID).length === 0);

// Scripted to SUCCEED, so the only thing that can stop the request here is the
// client's own refusal.
scriptJson(200, SUCCESS_PAYLOAD);
const self = await attempt(OLD_ID, OLD_ID);
check('self-supersession: the request is never made', requests.length === 0,
  JSON.stringify(requests.map((r) => r.url)));
check('self-supersession: the call fails rather than resolving', self.resolved === false);
check('self-supersession: the message says nothing was sent',
  /cannot supersede itself[\s\S]*Nothing was sent/.test(self.message || ''), self.message);

for (const [label, value] of [['empty', ''], ['undefined', undefined], ['null', null]]) {
  const missing = await attempt(OLD_ID, value);
  check('a ' + label + ' replacement: the request is never made', requests.length === 0);
  check('a ' + label + ' replacement: the message says nothing was sent',
    /Nothing was sent/.test(missing.message || ''), missing.message);
}

check('the panel refuses self-selection independently of the disabled attribute',
  /if \(!replacementId \|\| replacementId === certificate\.id \|\| !confirmed \|\| submitting \|\| done\) \{\s*return;/.test(panelSrc));
check('the server rejects it a third time',
  /if \(newId === oldId\) \{\s*return res\.status\(400\)\.json\(\{ error: 'A certificate cannot supersede itself' \}\);/.test(route));

// ---- Part C: confirmation is required ------------------------------------
section('C. an explicit confirmation is required');

const freshHtml = render({});
const freshText = text(freshHtml);
check('the confirmation box starts unchecked',
  /aria-checked="false"|data-state="unchecked"/.test(freshHtml), freshHtml.slice(0, 400));
check('the submit control starts disabled',
  /<button[^>]*disabled[^>]*>[\s\S]*Supersede certificate/.test(freshHtml));
check('confirmation state is initialised false, never true',
  /const \[confirmed, setConfirmed\] = useState\(false\)/.test(panelSrc)
  && !/useState\(true\)/.test(panelSrc));
check('no replacement is preselected',
  /const \[replacementId, setReplacementId\] = useState\(""\)/.test(panelSrc));
check('the confirmation checkbox only accepts a literal true from the control',
  /onCheckedChange=\{\(checked\) => setConfirmed\(checked === true\)\}/.test(panelSrc));
check('the panel never supersedes on mount or on a schedule', !/useEffect/.test(panelSrc));
check('the supersession is reported only after the await resolves',
  panelSrc.indexOf('await supersedeCertificate') < panelSrc.indexOf('onSuperseded(outcome)'));
check('the dialog remounts the panel on each opening, so nothing carries over',
  /\{supersedeCert && \(\s*<SupersedePanel/.test(page));

// What the confirmation actually says (requirement 7).
check('it says this certificate becomes SUPERSEDED',
  /will be recorded as SUPERSEDED/.test(freshText), freshText.slice(0, 400));
check('it says the selected certificate becomes the replacement',
  /becomes its replacement and stays available/.test(freshText));
check('it says superseding is not revoking, and how they differ',
  /Superseding is not revoking/.test(freshText)
  && /Revoking withdraws a certificate and reports it as invalid/.test(freshText), freshText);
check('it says the action is consequential and cannot be undone',
  /This is a consequential change\./.test(freshText)
  && /This cannot be undone from the app\./.test(freshText));
check('it names the certificate that is about to be superseded',
  freshText.includes(OLD_CERT.certificate_name));
check('it claims nothing before the server confirms it',
  /Nothing is superseded until the server confirms it/.test(freshText)
  && !/has been superseded/.test(freshText), freshText.slice(0, 200));

const noCandidatesText = text(render({ certificates: [OLD_CERT] }));
check('with no other certificate, the panel says a replacement must already exist',
  /A replacement has to be a certificate that already exists here/.test(noCandidatesText));
check('with no other certificate, no replacement identifier is invented',
  !/[0-9a-f]{8}-[0-9a-f]{4}/i.test(noCandidatesText), noCandidatesText.slice(0, 200));

// ---- Part D: the existing endpoint and request shape ---------------------
section('D. the existing endpoint receives the existing request shape');

scriptJson(200, SUCCESS_PAYLOAD);
const ok = await attempt(OLD_ID, NEW_ID);
check('exactly one request is made', requests.length === 1, String(requests.length));
const req = requests[0] || { url: '', init: {} };
check('it is a POST', String(req.init.method || '').toUpperCase() === 'POST', req.init.method);
check('it targets the existing supersede route',
  req.url.endsWith('/api/certificates/' + OLD_ID + '/blockchain/supersede'), req.url);
check("it carries the caller's bearer token",
  (req.init.headers || {}).Authorization === 'Bearer ' + TOKEN);
const sentBody = JSON.parse(req.init.body || '{}');
check('the body carries the field name the server reads',
  sentBody.replacementCertificateId === NEW_ID, req.init.body);
check('the client does not invent extra fields for the server to trust',
  Object.keys(sentBody).length === 1, req.init.body);
check('the replacement is named by the existing certificate id, not a new format',
  sentBody.replacementCertificateId === NEW_CERT.id);
check('the server reads that exact field',
  /const newId = req\.body && req\.body\.replacementCertificateId;/.test(route));

// ---- Part E: the confirmed success state ---------------------------------
section('E. success uses the state the server returned');

check('a confirmed supersession resolves', ok.resolved === true, ok.message);
check('the superseded certificate is the one the server named',
  ok.value.supersededCertificateId === OLD_ID);
check('the replacement is the one the server named',
  ok.value.replacementCertificateId === NEW_ID);
check('the transaction hash is NOT carried out of the client',
  !('txHash' in ok.value), JSON.stringify(Object.keys(ok.value)));
check('the ledger backend name is NOT carried out of the client',
  !('backend' in ok.value), JSON.stringify(Object.keys(ok.value)));

const doneHtml = render({ result: ok.value });
const doneText = text(doneHtml);
check('the panel reports the supersession once the API confirmed it',
  /Superseded/.test(doneText));
check('the panel says the replacement remains available',
  /Its replacement remains available/.test(doneText));
check('the panel stops offering the action once superseded',
  !/>\s*Supersede certificate\s*</.test(doneHtml));
check('the submit control is disabled once superseded',
  /<button[^>]*disabled[^>]*>/.test(doneHtml));
check('the confirmation prompt is not shown again for an already superseded certificate',
  !/This is a consequential change/.test(doneText));

check("the page records a supersession only from the panel's confirmed callback",
  /const handleSuperseded = \(result: SupersedeCertificateResult\) => \{/.test(page)
  && /onSuperseded=\{handleSuperseded\}/.test(page));
check('the page never calls the supersede endpoint itself',
  !/supersedeCertificate\(/.test(page));
check('the old certificate visibly becomes superseded, from the returned ids',
  /c\.id === result\.supersededCertificateId\s*\? \{ \.\.\.c, blockchain_status: "superseded" \}/.test(page));
check('the replacement stays available and is shown as anchored',
  /c\.id === result\.replacementCertificateId\s*\? \{ \.\.\.c, blockchain_status: "anchored" \}/.test(page));
check('the superseded state reuses the existing chain badge vocabulary',
  /\{isSuperseded && <BlockchainBadge result="SUPERSEDED" \/>\}/.test(page));
check('the superseded certificate is not relabelled as revoked',
  /const isSuperseded = cert\.blockchain_status === "superseded";/.test(page)
  && !/isSuperseded[\s\S]{0,120}Revoked/.test(page));
check('success is reported through the existing toast, saying it is not a revocation',
  /title: "Certificate superseded"/.test(page)
  && /superseding is not revoking/.test(page));
check('those are the chain states the server actually persists',
  /UPDATE certificates SET blockchain_status = \?, blockchain_tx_hash = \? WHERE id = \?',\s*\[CHAIN_STATUS\.SUPERSEDED/.test(
    fs.readFileSync(path.join(SERVER, 'services', 'certificateChainSync.js'), 'utf-8')));

// ---- Part F: every backend rejection is a safe error state ---------------
section('F. backend rejections');

const FAILURES = [
  ['an unauthorised actor', 403,
    { error: 'Only the certificate owner, issuing provider, or an admin can supersede this certificate' },
    'Only the certificate owner, issuing provider, or an admin can supersede this certificate'],
  ['an interviewer holding a view/verify grant', 403,
    { error: 'Only the certificate owner, issuing provider, or an admin can supersede this certificate' },
    'Only the certificate owner, issuing provider, or an admin can supersede this certificate'],
  ['an invalid replacement', 404, { error: 'Certificate not found' }, 'Certificate not found'],
  ['a missing replacement id', 400,
    { error: 'replacementCertificateId is required' }, 'replacementCertificateId is required'],
  ['the same certificate, refused server-side', 400,
    { error: 'A certificate cannot supersede itself' }, 'A certificate cannot supersede itself'],
  ['an integrity mismatch on the replacement', 400,
    {
      error: 'The replacement certificate does not verifiably match its recorded fingerprint',
      integrityResult: 'MISMATCH',
    },
    'The replacement certificate does not verifiably match its recorded fingerprint'],
  ['a certificate the chain considers inactive (revoked or superseded)', 400,
    { error: 'Contract rejected the call: NotActive', code: 'CHAIN_NOT_ACTIVE' },
    'Contract rejected the call: NotActive'],
  ['a certificate the chain has never seen', 400,
    { error: 'Contract rejected the call: NotRegistered', code: 'CHAIN_NOT_REGISTERED' },
    'Contract rejected the call: NotRegistered'],
  ['a replacement already registered on-chain', 400,
    { error: 'Contract rejected the call: AlreadyRegistered', code: 'CHAIN_ALREADY_REGISTERED' },
    'Contract rejected the call: AlreadyRegistered'],
  ['a certificate with no verification reference', 400,
    {
      error: 'Both certificates need a verification reference to supersede on-chain',
      code: 'CHAIN_BAD_INPUT',
    },
    'Both certificates need a verification reference to supersede on-chain'],
  ['a ledger that cannot express supersession', 409,
    { error: 'Supersession requires the Ethereum backend; the local ledger cannot express it' },
    'Supersession requires the Ethereum backend; the local ledger cannot express it'],
  ['an issuer not authorised on-chain', 403,
    { error: 'The configured issuer is not authorised to supersede this certificate on-chain' },
    'The configured issuer is not authorised to supersede this certificate on-chain'],
  ['an unreachable node or a failed transaction', 500,
    { error: 'Failed to supersede certificate on the blockchain' },
    'Failed to supersede certificate on the blockchain'],
];

for (const [label, status, body, expected] of FAILURES) {
  scriptJson(status, body);
  const outcome = await attempt(OLD_ID, NEW_ID);
  check(label + ': the call never reports success', outcome.resolved === false,
    JSON.stringify(outcome.value));
  check(label + ": the server's own message is what the panel would show",
    outcome.message === expected, outcome.message);
  check(label + ': the message never claims a supersession happened',
    !/\bsucceed|success\b/i.test(outcome.message)
    && !/has been superseded/i.test(outcome.message), outcome.message);
}

// A dead application server is the most common failure of all, and it must not
// surface as "Failed to fetch".
respond = () => { throw new TypeError('Failed to fetch'); };
const dead = await attempt(OLD_ID, NEW_ID);
check('an unreachable application server is reported in plain language',
  dead.resolved === false && /Cannot reach the SecureCertify server/.test(dead.message), dead.message);

check('the panel shows any of these as an error, never as a superseded state',
  /setError\(getErrorMessage\(err, "Failed to supersede this certificate"\)\)/.test(panelSrc)
  && panelSrc.indexOf('setError(getErrorMessage') > panelSrc.indexOf('onSuperseded(outcome)'));

// ---- Part G: a malformed response is not a supersession ------------------
section('G. malformed or unexpected responses');

const MALFORMED = [
  ['no data block', {}],
  ['a null data block', { data: null }],
  ['data with no superseded flag', { data: { oldCertificateId: OLD_ID, newCertificateId: NEW_ID } }],
  ['a falsy superseded flag', { data: { superseded: false, oldCertificateId: OLD_ID, newCertificateId: NEW_ID } }],
  ['a truthy but non-boolean superseded flag', { data: { superseded: 'yes', oldCertificateId: OLD_ID, newCertificateId: NEW_ID } }],
  ['a different certificate reported as superseded',
    { data: { superseded: true, oldCertificateId: NEW_ID, newCertificateId: OLD_ID } }],
  ['a replacement that is not the one requested',
    { data: { superseded: true, oldCertificateId: OLD_ID, newCertificateId: 'some-other-id' } }],
  ['no identifiers at all', { data: { superseded: true } }],
];
for (const [label, body] of MALFORMED) {
  scriptJson(200, body);
  const outcome = await attempt(OLD_ID, NEW_ID);
  check(label + ': is not treated as a supersession', outcome.resolved === false,
    JSON.stringify(outcome.value));
  check(label + ': the message says the supersession is unconfirmed',
    /not confirmed to have been superseded/.test(outcome.message), outcome.message);
}

scriptRaw(200, 'not json at all');
const notJson = await attempt(OLD_ID, NEW_ID);
check('a non-JSON 200 is not treated as a supersession', notJson.resolved === false);

scriptRaw(500, '<html>Internal Server Error</html>');
const htmlError = await attempt(OLD_ID, NEW_ID);
check('a non-JSON error body does not leak its contents',
  htmlError.resolved === false && !/html|Internal Server Error/i.test(htmlError.message),
  htmlError.message);

// ---- Part H: nothing sensitive reaches the client or the DOM -------------
section('H. no transaction internals, infrastructure detail or secrets');

check('the success payload really did carry a transaction hash, so the omission is the client doing it',
  /^0x[0-9a-f]{64}$/.test(SUCCESS_PAYLOAD.data.txHash));
check('the confirmed result carries only the two certificate identifiers and the flag',
  JSON.stringify(Object.keys(ok.value).sort())
    === JSON.stringify(['replacementCertificateId', 'superseded', 'supersededCertificateId']),
  JSON.stringify(Object.keys(ok.value)));

// The route's 500 branch is what an unreachable node becomes: the adapter's
// own message names the RPC endpoint, and the route replaces it.
check('the server does not pass an unreachable-node message through to the client',
  /res\.status\(500\)\.json\(\{ error: 'Failed to supersede certificate on the blockchain' \}\)/.test(route));
check('the adapter message that names the RPC endpoint is not one the route forwards',
  /The blockchain node at \$\{rpcUrl\(\)\} is not reachable/.test(
    fs.readFileSync(path.join(SERVER, 'services', 'chainAdapter.js'), 'utf-8'))
  && !/CHAIN_UNREACHABLE/.test(
    route.slice(route.indexOf("router.post('/certificates/:id/blockchain/supersede'"),
      route.indexOf("router.post('/certificates/:id/blockchain/supersede'") + 2000)));

const RENDERS = [
  ['the pre-supersession panel', freshHtml],
  ['the superseded panel', doneHtml],
];
for (const [label, html] of RENDERS) {
  check(label + ' renders no transaction hash', !/0x[0-9a-f]{16,}/i.test(html));
  check(label + ' renders no 64-hex digest', !/[0-9a-f]{64}/i.test(html));
  check(label + ' renders no filesystem path',
    !/[A-Za-z]:\\|\/uploads\/|\/home\/|node_modules/.test(html));
  // The icons carry the SVG XML namespace, which is markup, not an endpoint.
  const withoutSvgNamespace = html.replace(/xmlns="[^"]*w3\.org[^"]*"/g, '');
  check(label + ' renders no API endpoint or host',
    !/https?:\/\/|:3001|:8545|127\.0\.0\.1|localhost/.test(withoutSvgNamespace),
    (withoutSvgNamespace.match(/https?:\/\/\S{0,40}/) || [''])[0]);
  check(label + ' renders no environment variable name', !/SECURECERTIFY_|JWT_SECRET/.test(html));
  check(label + ' renders no bearer token', !html.includes(TOKEN));
  check(label + ' names no ledger, network or contract internals',
    !/\b(ethereum|hardhat|contract address|rpc|chainId|nonce|gas)\b/i.test(text(html)),
    text(html).slice(0, 200));
}
// Comments stripped again: the client says in prose that txHash is deliberately
// not copied out, and that sentence must not be mistaken for reading it.
check('the client never reads the transaction hash out of the payload',
  !/txHash|backend/.test(
    stripComments(client.slice(client.indexOf('Certificate supersession')))));
check('the panel never mentions a transaction at all',
  !/txHash|transaction/i.test(text(freshHtml) + text(doneHtml)));

// ---- Part I: nothing else moved -----------------------------------------
section('I. the backend and the neighbouring features are untouched');

check('the server still verifies the replacement fingerprint before committing',
  /const integrity = await computeIntegrityResult\(newCert\);\s*if \(integrity\.result !== 'MATCH'\)/.test(route));
check('the server still calls the chain before writing either row',
  route.indexOf('result = await supersedeOnChain({') < route.indexOf("res.json({ data: result });"));
check('the frontend added no lifecycle or authorization rule of its own',
  !/student_id|provider_id|mayAct/.test(panelSrc)
  && !/student_id|provider_id|mayAct/.test(client.slice(client.indexOf('Certificate supersession'))));
check('supersession never touches revocation',
  !/revoke/i.test(panelSrc));

for (const fn of [
  'openCertificateFile', 'downloadCertificateFile', 'verifyCertificateIntegrity',
  'verifyByQrToken', 'fetchCertificateAnalysis', 'anchorCertificateOnBlockchain',
  'verifyCertificateOnBlockchain', 'revokeCertificate', 'shareCertificates',
  'revokeCertificateAccess', 'publishCertificateToIpfs',
]) {
  check('the existing ' + fn + ' client is still exported',
    new RegExp('export async function ' + fn + '\\b').test(client));
}
for (const entry of [
  'Download file', 'Check file integrity', 'OCR / AI analysis', 'Blockchain anchor',
  'Publish to IPFS', 'Revoke certificate',
]) {
  check('the existing "' + entry + '" action is still offered', page.includes(entry));
}
check('the revoke confirmation is unchanged',
  /<AlertDialogTitle>Revoke this certificate\?<\/AlertDialogTitle>/.test(page));
check('the QR, sharing and analysis dialogs are still present',
  /Certificate Verification QR/.test(page) && /Certificate Analysis/.test(page)
  && /Publish to IPFS/.test(page));
check('no new dependency is imported by the panel',
  panelSrc.match(/^import .* from "([^"]+)";$/gm).every((line) =>
    /"(react|date-fns|lucide-react|@\/)/.test(line)), panelSrc.match(/^import .* from "([^"]+)";$/gm));

// ---- the suite wrote nothing --------------------------------------------
section('the suite touched no persistent state');

check('no request escaped to a real host',
  requests.every((r) => r.url.startsWith('http://localhost:3001/api/')),
  JSON.stringify(requests.map((r) => r.url)));
check('database.sqlite is byte-for-byte unchanged',
  dbBefore === null ? true : sha256File(dbPath) === dbBefore);
for (const b of [clientBundle, errorsBundle, panelBundle]) {
  check('the ' + path.basename(b.filename) + ' bundle exists only in memory',
    !fs.existsSync(b.filename));
}

console.log('\n----------------------------------------');
console.log('  ' + pass + ' passed, ' + fail + ' failed');
console.log('----------------------------------------\n');
process.exit(fail === 0 ? 0 : 1);

})();
