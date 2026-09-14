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
 * Phase 6C validation harness — the IPFS publish / consent UI.
 *
 * server/ipfsStorage.cjs puts publication behind three independent gates: an
 * operator-enabled deployment, an owner/provider/admin actor, and explicit
 * per-request consent. This suite proves the UI added on top of it weakens
 * none of them, and that a CID is only ever shown once the API confirmed one.
 *
 * It exercises the REAL client and the REAL panel: both are compiled with
 * esbuild (already a vite dependency; nothing new is installed) and evaluated
 * from memory. `fetch` is stubbed, so every backend outcome is scripted
 * exactly as server/certificateAccess.cjs writes it — including the response
 * bodies that carry infrastructure detail, so the assertions that none of it
 * is surfaced are made against the real payload rather than a sanitised copy.
 *
 * Part A - consent false: no publish request is made at all
 * Part B - consent true: the existing endpoint receives the existing field
 * Part C - success: the CID is displayed, and nothing else from the payload is
 * Part D - every failure outcome is a safe error state, never a success
 * Part E - a malformed or unexpected response is not a publication
 * Part F - no infrastructure detail reaches the client or the DOM
 * Part G - the panel cannot publish without an explicit consent interaction
 * Part H - the action is offered only where management actions already are
 * Part I - the backend gates and the neighbouring features are untouched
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

const clientBundle = load(path.join(SRC, 'lib', 'certificateAccess.ts'), 'certificateAccess.bundle.cjs');
const errorsBundle = load(path.join(SRC, 'lib', 'errors.ts'), 'errors.bundle.cjs');
const panelBundle = load(path.join(SRC, 'components', 'IpfsPublishPanel.tsx'), 'IpfsPublishPanel.bundle.cjs');

const { publishCertificateToIpfs } = clientBundle.exports;
const { getErrorMessage } = errorsBundle.exports;
const { IpfsPublishPanel } = panelBundle.exports;

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

const CERT_ID = '11111111-2222-3333-4444-555555555555';
const TOKEN = 'test.jwt.token';

function render(props) {
  return renderToStaticMarkup(
    React.createElement(IpfsPublishPanel, Object.assign({
      certificateId: CERT_ID,
      onPublished: () => {},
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
// request asserts against this list, so "did not publish" is proved by the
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

// The server's real success payload (server/ipfsStorage.cjs publishCertificate).
// apiUrl and sha256 are present here precisely because the assertions below
// are that they do NOT come out the other side.
const REAL_CID = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';
const SUCCESS_PAYLOAD = {
  data: {
    cid: REAL_CID,
    bytes: 51234,
    sha256: 'b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9',
    pinned: true,
    publishedAt: '2026-03-04T10:11:12.000Z',
    certificateId: CERT_ID,
    apiUrl: 'https://ipfs-node.internal.example:5001',
    warning:
      'This certificate is now public. Anyone holding the CID can fetch it from '
      + 'any IPFS gateway, and it cannot be recalled.',
  },
};

// The server's real IPFS_DISABLED payload, `backend` block and all. That block
// names the endpoint and reports whether a credential is configured, so it is
// the sharpest test of whether the client narrows what it reads.
const DISABLED_PAYLOAD = {
  error: 'IPFS publication is not enabled in this environment.',
  code: 'IPFS_DISABLED',
  backend: {
    enabled: false,
    apiUrl: 'https://ipfs-node.internal.example:5001',
    credentialConfigured: true,
    publishesPlaintext: true,
    privacyWarning: 'IPFS content is public, permanent and enumerable by CID.',
    encryptionImplemented: false,
    encryptionRequirement: ['Client-side encryption before pinning.'],
  },
};

async function attempt(consent) {
  requests = [];
  try {
    const value = await publishCertificateToIpfs(CERT_ID, consent);
    return { resolved: true, value };
  } catch (err) {
    // Exactly what the panel puts in its error paragraph.
    return {
      resolved: false,
      message: getErrorMessage(err, 'Failed to publish this certificate to IPFS'),
    };
  }
}

(async () => {

// ---- Part A: consent false means no request ------------------------------
section('A. consent false: nothing is sent');

// Scripted to SUCCEED, so the only thing that can stop a publication here is
// the consent gate itself.
scriptJson(200, SUCCESS_PAYLOAD);

for (const [label, value] of [
  ['false', false],
  ['undefined', undefined],
  ['null', null],
  ['the string "true"', 'true'],
  ['1', 1],
]) {
  const outcome = await attempt(value);
  check('consent ' + label + ': the request is never made', requests.length === 0,
    JSON.stringify(requests.map((r) => r.url)));
  check('consent ' + label + ': the call fails rather than resolving', outcome.resolved === false);
  check('consent ' + label + ': the message says nothing was sent',
    /Nothing was sent/.test(outcome.message || ''), outcome.message);
}

// ---- Part B: consent true reaches the existing endpoint ------------------
section('B. consent true: the existing endpoint receives the existing field');

scriptJson(200, SUCCESS_PAYLOAD);
const ok = await attempt(true);
check('exactly one request is made', requests.length === 1, String(requests.length));
const req = requests[0] || { url: '', init: {} };
check('it is a POST', String(req.init.method || '').toUpperCase() === 'POST', req.init.method);
check('it targets the existing publish route',
  req.url.endsWith('/api/certificates/' + CERT_ID + '/ipfs/publish'), req.url);
check("it carries the caller's bearer token",
  (req.init.headers || {}).Authorization === 'Bearer ' + TOKEN);
const sentBody = JSON.parse(req.init.body || '{}');
check('the body carries the field name the server gates on',
  Object.prototype.hasOwnProperty.call(sentBody, 'consentToPublicDisclosure'), req.init.body);
check('the consent value on the wire is the boolean true',
  sentBody.consentToPublicDisclosure === true, req.init.body);
check('the client does not invent extra fields for the server to trust',
  Object.keys(sentBody).length === 1, req.init.body);

// ---- Part C: success shows the CID and nothing else ----------------------
section('C. success: the CID is displayed');

check('a confirmed publication resolves', ok.resolved === true, ok.message);
check('the CID the server returned is what the caller gets', ok.value.cid === REAL_CID);
check('the pinned flag is carried', ok.value.pinned === true);
check('the published timestamp is carried', ok.value.publishedAt === '2026-03-04T10:11:12.000Z');
check("the server's own warning is carried, not paraphrased away",
  ok.value.warning === SUCCESS_PAYLOAD.data.warning);
check('the IPFS endpoint is NOT carried out of the client',
  !('apiUrl' in ok.value), JSON.stringify(Object.keys(ok.value)));
check('the published-object digest is NOT carried out of the client',
  !('sha256' in ok.value), JSON.stringify(Object.keys(ok.value)));

const publishedHtml = render({ result: ok.value });
const publishedText = text(publishedHtml);
check('the panel displays the CID once the API confirmed it',
  publishedText.includes(REAL_CID));
check('the panel labels it as a content identifier, not a token or a secret',
  /Content identifier \(CID\)/.test(publishedText));
check("the panel reproduces the server's warning",
  publishedText.includes('it cannot be recalled'));
check('the panel stops offering to publish once published',
  publishedText.includes('Published to IPFS') && !/>\s*Publish to IPFS\s*</.test(publishedHtml));
check('the publish control is disabled once published',
  /<button[^>]*disabled[^>]*>/.test(publishedHtml));
check('the consent prompt is not shown again for an already published certificate',
  !/This cannot be undone/.test(publishedText));

// ---- Part D: every failure is a safe error state -------------------------
section('D. failure outcomes');

const FAILURES = [
  ['IPFS disabled on this deployment', 503, DISABLED_PAYLOAD,
    'IPFS publication is not enabled in this environment.'],
  ['an unauthorised actor', 403,
    { error: 'Only the certificate owner, issuing provider, or an admin can publish this certificate to IPFS' },
    'Only the certificate owner, issuing provider, or an admin can publish this certificate to IPFS'],
  ['consent refused server-side', 400,
    {
      error: 'Publishing to IPFS makes this certificate permanently public.',
      code: 'IPFS_CONSENT_REQUIRED',
      consequences: ['Anyone holding the CID can fetch the file from any IPFS gateway, without a grant.'],
      howToConfirm: 'Repeat this request with { "consentToPublicDisclosure": true }.',
    },
    'Publishing to IPFS makes this certificate permanently public.'],
  ['the node is unreachable', 503,
    { error: 'The IPFS node is not reachable. Nothing was published.', code: 'IPFS_UNAVAILABLE' },
    'The IPFS node is not reachable. Nothing was published.'],
  ['the node did not respond in time', 503,
    { error: 'The IPFS node did not respond in time. Nothing was published.', code: 'IPFS_TIMEOUT' },
    'The IPFS node did not respond in time. Nothing was published.'],
  ['the node rejected the upload', 400,
    { error: 'The IPFS node rejected the upload. Nothing was published.', code: 'IPFS_API_ERROR' },
    'The IPFS node rejected the upload. Nothing was published.'],
  ['the certificate has no file', 400,
    { error: 'Certificate has no resolvable file to publish' },
    'Certificate has no resolvable file to publish'],
  ['an unhandled server error', 500,
    { error: 'Failed to publish certificate to IPFS' },
    'Failed to publish certificate to IPFS'],
];

for (const [label, status, body, expected] of FAILURES) {
  scriptJson(status, body);
  const outcome = await attempt(true);
  check(label + ': the call never reports success', outcome.resolved === false,
    JSON.stringify(outcome.value));
  check(label + ": the server's own message is what the panel would show",
    outcome.message === expected, outcome.message);
  check(label + ': the message never claims a publication happened',
    !/\bsucceed|success\b/i.test(outcome.message)
    && !/\bis now public\b/i.test(outcome.message), outcome.message);
}

// A dead application server is the most common failure of all, and it must not
// surface as "Failed to fetch".
respond = () => { throw new TypeError('Failed to fetch'); };
const dead = await attempt(true);
check('an unreachable application server is reported in plain language',
  dead.resolved === false && /Cannot reach the SecureCertify server/.test(dead.message), dead.message);

// ---- Part E: a malformed response is not a publication -------------------
section('E. malformed or unexpected responses');

const MALFORMED = [
  ['no data block', {}],
  ['data with no cid', { data: { pinned: true, bytes: 10 } }],
  ['an empty cid', { data: { cid: '' } }],
  ['a non-string cid', { data: { cid: { Hash: REAL_CID } } }],
  ['a null data block', { data: null }],
];
for (const [label, body] of MALFORMED) {
  scriptJson(200, body);
  const outcome = await attempt(true);
  check(label + ': is not treated as a publication', outcome.resolved === false,
    JSON.stringify(outcome.value));
  check(label + ': the message says the publication is unconfirmed',
    /not confirmed to have been published/.test(outcome.message), outcome.message);
}
scriptRaw(200, 'not json at all');
const notJson = await attempt(true);
check('a non-JSON 200 is not treated as a publication', notJson.resolved === false);

scriptRaw(500, '<html>Internal Server Error</html>');
const htmlError = await attempt(true);
check('a non-JSON error body does not leak its contents',
  htmlError.resolved === false && !/html|Internal Server Error/i.test(htmlError.message),
  htmlError.message);

// ---- Part F: no infrastructure detail escapes ----------------------------
section('F. no private infrastructure information');

scriptJson(503, DISABLED_PAYLOAD);
const disabled = await attempt(true);
const SECRETS = [
  ['the IPFS endpoint', 'ipfs-node.internal.example'],
  ['the API port', ':5001'],
  ['whether a credential is configured', 'credentialConfigured'],
];
for (const [label, needle] of SECRETS) {
  check('the disabled-state message does not disclose ' + label,
    !disabled.message.includes(needle), disabled.message);
}
check('the client reads only the error message, so the backend block cannot be rendered',
  !/encryptionRequirement|publishesPlaintext/.test(disabled.message), disabled.message);
check('the source payload really did contain the endpoint, so the omission is the client doing it',
  SUCCESS_PAYLOAD.data.apiUrl.includes('ipfs-node.internal.example')
  && DISABLED_PAYLOAD.backend.apiUrl.includes('ipfs-node.internal.example'));

const RENDERS = [
  ['the pre-publication panel', render({})],
  ['the published panel', publishedHtml],
];
for (const [label, html] of RENDERS) {
  check(label + ' renders no filesystem path',
    !/[A-Za-z]:\\|\/uploads\/|\/home\/|node_modules/.test(html));
  // The icons carry the SVG XML namespace, which is markup, not an endpoint.
  const withoutSvgNamespace = html.replace(/xmlns="[^"]*w3\.org[^"]*"/g, '');
  check(label + ' renders no API endpoint or host',
    !/https?:\/\/|:5001|127\.0\.0\.1|localhost/.test(withoutSvgNamespace),
    (withoutSvgNamespace.match(/https?:\/\/\S{0,40}/) || [''])[0]);
  check(label + ' renders no 64-hex digest', !/[0-9a-f]{64}/i.test(html));
  check(label + ' renders no environment variable name', !/SECURECERTIFY_/.test(html));
  check(label + ' never describes IPFS as private or encrypted storage',
    !/\b(private|encrypted|confidential)\b/i.test(text(html)), text(html).slice(0, 200));
}

// ---- Part G: consent is an explicit interaction --------------------------
section('G. the panel requires an explicit consent interaction');

const freshHtml = render({});
const freshText = text(freshHtml);
check('the consent box starts unchecked',
  /aria-checked="false"|data-state="unchecked"/.test(freshHtml), freshHtml.slice(0, 400));
check('the publish control starts disabled', /<button[^>]*disabled[^>]*>/.test(freshHtml));
check('the panel says publication is irreversible before it is offered',
  freshText.includes('This cannot be undone.'));
check('the panel says the content becomes publicly retrievable',
  /fetch this certificate from any public\s*gateway/.test(freshText), freshText.slice(0, 300));
check('the panel says the published copy is outside this application’s access control',
  /access control and revocation do not reach the published copy/i.test(freshText));
check('the panel says a later revocation would not recall it',
  /revoked later would still be retrievable/.test(freshText));
check('the panel says the file is published unencrypted',
  /without encryption/.test(freshText));
check('the panel claims nothing is published before the API confirms it',
  !freshText.includes(REAL_CID) && !/Content identifier/.test(freshText), freshText.slice(0, 200));
check('the panel states the CID is a public address, not a verification token',
  /public address, not a secret/.test(freshText) && /not a verification token/.test(freshText));
check('the panel keeps the stored certificate as the source for verification',
  /Verification here continues to use the certificate stored by this application/.test(freshText));

const panelSrc = fs.readFileSync(path.join(SRC, 'components', 'IpfsPublishPanel.tsx'), 'utf-8');
check('consent state is initialised false, never true',
  /useState\(false\)/.test(panelSrc) && !/useState\(true\)/.test(panelSrc));
check('the consent checkbox only accepts a literal true from the control',
  /onCheckedChange=\{\(checked\) => setConsent\(checked === true\)\}/.test(panelSrc));
check('the publish handler refuses without consent, independently of the disabled attribute',
  /if \(!consent \|\| publishing \|\| published\) return;/.test(panelSrc));
check('the panel never publishes on mount or on a schedule', !/useEffect/.test(panelSrc));
check('the CID is reported only after the await resolves',
  panelSrc.indexOf('await publishCertificateToIpfs') < panelSrc.indexOf('onPublished(certificateId, outcome)'));

// ---- Part H: the action sits where management actions already sit --------
section('H. placement and role gating');

const page = fs.readFileSync(path.join(SRC, 'pages', 'Certificates.tsx'), 'utf-8');
check('the entry lives in the existing per-certificate actions menu',
  /<DropdownMenuItem onClick=\{\(\) => setIpfsCert\(cert\)\}>/.test(page));
check('it is gated on the same actor set the server enforces',
  /const canPublishToIpfs = canRevoke;/.test(page)
  && /userRole === "student" \|\|\s*userRole === "certificate_provider" \|\|\s*userRole === "student_admin";/.test(page));
check('the menu entry is rendered only for those actors',
  /\{canPublishToIpfs && \(\s*<DropdownMenuItem/.test(page));
check('the dialog reuses the existing Dialog shell',
  /<Dialog open=\{!!ipfsCert\} onOpenChange=\{\(open\) => !open && setIpfsCert\(null\)\}>/.test(page));
check('the published signal reuses the existing Badge vocabulary',
  /<Badge variant="outline" className="gap-1">\s*<Globe className="h-3 w-3" \/>\s*Published to IPFS/.test(page));
check("the page records a publication only from the panel's confirmed callback",
  /const handleIpfsPublished = \(certificateId: string, result: IpfsPublishResult\) => \{/.test(page)
  && /setIpfsResults\(\(prev\) => \(\{ \.\.\.prev, \[certificateId\]: result \}\)\)/.test(page));
check('the page never calls the publish endpoint itself', !/publishCertificateToIpfs/.test(page));
check('nothing publishes automatically anywhere in the frontend',
  !/useEffect[\s\S]{0,400}publishCertificateToIpfs/.test(page + panelSrc));
check('the dialog describes IPFS as complementary to the stored certificate',
  /stays the file it views, verifies, shares and\s*revokes/.test(page));

// ---- Part I: nothing else moved -----------------------------------------
section('I. the backend gates and neighbouring features are untouched');

const route = fs.readFileSync(path.join(SERVER, 'routes', 'certificateAccess.js'), 'utf-8');
check('the server still requires an owner/provider/admin actor',
  /cert\.student_id === user\.id \|\| cert\.provider_id === user\.id/.test(route));
check('the server still requires IPFS to be enabled', /if \(!ipfs\.isEnabled\(\)\)/.test(route));
check('the server still requires explicit consent === true',
  /req\.body\.consentToPublicDisclosure === true/.test(route));
check('the server still records the CID only after a successful publish',
  route.indexOf('await ipfs.publishCertificate({') < route.indexOf('UPDATE certificates SET ipfs_cid'));

const client = fs.readFileSync(path.join(SRC, 'lib', 'certificateAccess.ts'), 'utf-8');
for (const fn of [
  'openCertificateFile', 'downloadCertificateFile', 'verifyCertificateIntegrity',
  'verifyByQrToken', 'fetchCertificateAnalysis', 'anchorCertificateOnBlockchain',
  'verifyCertificateOnBlockchain', 'revokeCertificate', 'shareCertificates',
  'revokeCertificateAccess',
]) {
  check('the existing ' + fn + ' client is still exported',
    new RegExp('export async function ' + fn + '\\b').test(client));
}
check('publication added no encryption or key-management surface',
  !/encrypt|decrypt|privateKey|keyRing/i.test(client.slice(client.indexOf('IPFS publication')))
  && !/encrypt|decrypt|privateKey|keyRing/i.test(panelSrc.replace(/without encryption/g, '')));
check('the CID is never used as a QR token',
  !/qr_token[\s\S]{0,80}\bcid\b|\bcid\b[\s\S]{0,80}qr_token/i.test(page + panelSrc));

// ---- the suite wrote nothing --------------------------------------------
section('the suite touched no persistent state');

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
