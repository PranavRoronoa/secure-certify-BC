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
 * Phase 6C D6 validation harness — the blockchain reconcile / retry UI.
 *
 * POST /certificates/:id/blockchain/reconcile already existed and already owns
 * every decision that matters: only the owning student, the issuing provider
 * or an admin may call it (never an interviewer holding a grant), the chain is
 * asked first, the comparison is the server's, and only the one recoverable
 * direction — REVOKED_OFFCHAIN_ONLY — is ever retried. This suite proves the
 * UI added on top of it weakens none of that, reproduces none of the
 * reconciliation logic, and never reports a synchronisation the backend did
 * not confirm.
 *
 * It exercises the REAL client and the REAL panel: both are compiled with
 * esbuild (already a vite dependency; nothing new is installed) and evaluated
 * from memory. `fetch` is stubbed, so every backend outcome is scripted
 * exactly as server/certificateAccess.cjs, server/certificateChainSync.cjs and
 * server/ledger.cjs write it — including the ERROR branch's reason, which
 * names the RPC endpoint, and the retry payload's transaction hash, so the
 * assertions that neither is surfaced are made against the real payload rather
 * than a sanitised copy.
 *
 * Part A - authorized-role visibility, and an interviewer never sees it
 * Part B - the existing endpoint receives exactly the existing request shape
 * Part C - revoke_pending: local revocation, chain lag and retry are distinct
 * Part D - a successful reconciliation, only from the confirmed state
 * Part E - NOT_ANCHORED claims no on-chain record
 * Part F - every other reconciliation outcome reads safely
 * Part G - ERROR, chain failure, unauthorized and a dead server
 * Part H - a malformed response is not a reconciliation
 * Part I - no transaction internals, endpoints, paths or secrets reach the DOM
 * Part J - the backend and the neighbouring features are untouched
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

const clientBundle = load(path.join(SRC, 'lib', 'certificateAccess.ts'), 'certificateAccess.reconcile.bundle.cjs');
const errorsBundle = load(path.join(SRC, 'lib', 'errors.ts'), 'errors.reconcile.bundle.cjs');
const panelBundle = load(path.join(SRC, 'components', 'ReconcilePanel.tsx'), 'ReconcilePanel.bundle.cjs');

const { reconcileCertificateBlockchain } = clientBundle.exports;
const { getErrorMessage } = errorsBundle.exports;
const { ReconcilePanel, ReconcileOutcome, describeReconcileState } = panelBundle.exports;

import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';

const CERT_ID = '11111111-2222-3333-4444-555555555555';
const TOKEN = 'test.jwt.token';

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

function renderOutcome(result) {
  return renderToStaticMarkup(React.createElement(ReconcileOutcome, { result }));
}
function renderPanel(props) {
  return renderToStaticMarkup(
    React.createElement(ReconcilePanel, Object.assign({
      certificateId: CERT_ID,
      certificateRevoked: true,
      onReconciled: () => {},
    }, props)),
  );
}

// --- the browser globals the client reads ---------------------------------
globalThis.localStorage = {
  getItem: (k) => (k === 'supabase.auth.token' ? TOKEN : null),
  setItem: () => {},
  removeItem: () => {},
};

// Every request the client attempts is recorded here. A test that expects no
// request asserts against this list, so "did not reconcile" is proved by the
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

// --- the payloads the server actually writes ------------------------------
//
// server/chainAdapter.cjs reconcileRevocation() returns these shapes verbatim;
// server/ledger.cjs adds `backend`, and the NOT_SUPPORTED branch is the
// ledger's own. The route wraps them as { data: { reconciliation, retry } }.
const TX_HASH = '0x' + 'ab12cd34'.repeat(8);
const SUPERSEDED_BY = '0x' + 'fe90'.repeat(16);
// The adapter's real unreachable-node message. It names the configured RPC
// endpoint, which is exactly why the client must not carry `reason` out.
const RPC_REASON = 'The blockchain node at http://127.0.0.1:8545 is not reachable';

const RECONCILIATIONS = {
  CONSISTENT_REVOKED: {
    state: 'CONSISTENT', databaseRevoked: true, chainStatus: 'REVOKED', consistent: true,
    backend: 'ethereum',
  },
  CONSISTENT_ACTIVE: {
    state: 'CONSISTENT', databaseRevoked: false, chainStatus: 'ACTIVE', consistent: true,
    backend: 'ethereum',
  },
  NOT_ANCHORED: {
    state: 'NOT_ANCHORED', databaseRevoked: false, chainStatus: 'NONE', consistent: true,
    backend: 'ethereum',
  },
  REVOKED_OFFCHAIN_ONLY: {
    state: 'REVOKED_OFFCHAIN_ONLY', databaseRevoked: true, chainStatus: 'ACTIVE',
    consistent: false,
    remediation: 'Retry revokeCertificate(); the database is correct and the anchor is stale.',
    backend: 'ethereum',
  },
  REVOKED_ONCHAIN_ONLY: {
    state: 'REVOKED_ONCHAIN_ONLY', databaseRevoked: false, chainStatus: 'REVOKED',
    consistent: false,
    remediation: 'The issuer withdrew this on-chain but the application still serves it. '
      + 'Investigate before relying on it.',
    backend: 'ethereum',
  },
  SUPERSEDED_ONCHAIN: {
    state: 'SUPERSEDED_ONCHAIN', databaseRevoked: false, chainStatus: 'SUPERSEDED',
    supersededBy: SUPERSEDED_BY, consistent: false, backend: 'ethereum',
  },
  ERROR: {
    state: 'ERROR', reason: RPC_REASON, databaseRevoked: true, chainStatus: null,
    backend: 'ethereum',
  },
  NOT_SUPPORTED: {
    state: 'NOT_SUPPORTED', backend: 'local', consistent: null,
    reason: 'The local hash-linked ledger does not record revocation; '
      + 'certificates.status is the only revocation state in this configuration.',
  },
};

// retryRevocationSync() outcomes, as certificateChainSync.cjs returns them.
const RETRY_SYNCED = {
  certificateId: CERT_ID, backend: 'ethereum', attempted: true, synced: true,
  txHash: TX_HASH, error: null,
  reconciliation: RECONCILIATIONS.REVOKED_OFFCHAIN_ONLY,
};
const RETRY_ALREADY_REVOKED = {
  synced: true, alreadyRevoked: true, reconciliation: RECONCILIATIONS.CONSISTENT_REVOKED,
};
const RETRY_FAILED = {
  certificateId: CERT_ID, backend: 'ethereum', attempted: true, synced: false, txHash: null,
  error: { code: 'CHAIN_UNREACHABLE', message: RPC_REASON },
  remediation: 'The certificate IS revoked in the application. The on-chain anchor is stale; '
    + 'retry the chain revocation.',
  reconciliation: RECONCILIATIONS.REVOKED_OFFCHAIN_ONLY,
};
const RETRY_NOT_ANCHORED = {
  synced: false, reason: 'not anchored on-chain', reconciliation: RECONCILIATIONS.NOT_ANCHORED,
};
const RETRY_LOCAL_BACKEND = {
  synced: false, backend: 'local', reason: 'local backend',
};

function envelope(reconciliation, retry) {
  return { data: { reconciliation, retry: retry || null } };
}

async function attempt(id, retry) {
  requests = [];
  try {
    const value = await reconcileCertificateBlockchain(id, retry);
    return { resolved: true, value };
  } catch (err) {
    // Exactly what the panel puts in its error paragraph.
    return {
      resolved: false,
      message: getErrorMessage(err, "Failed to check this certificate's blockchain record"),
    };
  }
}

const page = fs.readFileSync(path.join(SRC, 'pages', 'Certificates.tsx'), 'utf-8');
const panelSrc = fs.readFileSync(path.join(SRC, 'components', 'ReconcilePanel.tsx'), 'utf-8');
const badgesSrc = fs.readFileSync(path.join(SRC, 'components', 'CertificateBadges.tsx'), 'utf-8');
const client = fs.readFileSync(path.join(SRC, 'lib', 'certificateAccess.ts'), 'utf-8');
const route = fs.readFileSync(path.join(SERVER, 'routes', 'certificateAccess.js'), 'utf-8');
const chainSync = fs.readFileSync(path.join(SERVER, 'services', 'certificateChainSync.js'), 'utf-8');

const stripComments = (src) => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\r\n]*/g, '');
// The reconcile route's own body, for assertions about what it does and does
// not do.
const ROUTE_START = route.indexOf("router.post('/certificates/:id/blockchain/reconcile'");
// Bounded at the next route's banner rather than by a character count, so the
// "no grant permission" assertion below cannot accidentally read the IPFS
// route's comment about the 'verify' permission.
const routeBlock = route.slice(ROUTE_START, route.indexOf('// --- IPFS publication', ROUTE_START));

(async () => {

// ---- Part A: who is offered the action -----------------------------------
section('A. authorized-role visibility');

check('the action is gated on the same actor set the server enforces',
  /const canReconcile = canRevoke;/.test(page)
  && /userRole === "student" \|\|\s*userRole === "certificate_provider" \|\|\s*userRole === "student_admin";/.test(page));
check('the menu entry is rendered only for those actors',
  /\{canReconcile && cert\.blockchain_status && \(\s*<DropdownMenuItem/.test(page));
check('the entry lives in the existing per-certificate actions menu',
  /<DropdownMenuItem onClick=\{\(\) => setReconcileCert\(cert\)\}>/.test(page));

// The gate is a role allow-list, so "interviewer" can only reach the action by
// being named in it. Comments are stripped first — the prose around the gate
// says why an interviewer is excluded, which is not the same as including one.
const gateBlock = stripComments(
  page.slice(page.indexOf('const canRevoke ='), page.indexOf('const chainSyncPending =')));
check('an interviewer is not in the actor set that sees the action',
  !/interviewer/.test(gateBlock), gateBlock);
check('the whole actions menu is withheld from rows with no usable id',
  /\{cert\.id && \(\s*<div className="mt-auto flex gap-2 pt-1">/.test(page));
check('the action is offered only where a chain state exists to reconcile',
  /canReconcile && cert\.blockchain_status/.test(page));

check('the server still restricts the route to owner, provider or admin',
  /const authorized = user\.role === 'student_admin'\s*\|\| cert\.student_id === user\.id \|\| cert\.provider_id === user\.id;/.test(routeBlock));
check('the route requires authentication',
  /router\.post\('\/certificates\/:id\/blockchain\/reconcile', requireAuth/.test(route));
check('the route is not gated on a grant permission an interviewer could hold',
  !/requirePermission|'verify'/.test(routeBlock), routeBlock.slice(0, 200));
check('the route answers an unauthorised actor with 403 and no chain data',
  /return res\.status\(403\)\.json\(\{ error: 'Only the certificate owner, issuing provider, or an admin can reconcile this certificate' \}\);/.test(routeBlock));

// ---- Part B: the existing endpoint and request shape ---------------------
section('B. the existing endpoint receives the existing request shape');

scriptJson(200, envelope(RECONCILIATIONS.CONSISTENT_REVOKED));
const read = await attempt(CERT_ID, false);
check('exactly one request is made', requests.length === 1, String(requests.length));
const req = requests[0] || { url: '', init: {} };
check('it is a POST', String(req.init.method || '').toUpperCase() === 'POST', req.init.method);
check('it targets the existing reconcile route',
  req.url.endsWith('/api/certificates/' + CERT_ID + '/blockchain/reconcile'), req.url);
check("it carries the caller's bearer token",
  (req.init.headers || {}).Authorization === 'Bearer ' + TOKEN);
const readBody = JSON.parse(req.init.body || '{}');
check('the body carries the field name the server reads',
  Object.prototype.hasOwnProperty.call(readBody, 'retry'), req.init.body);
check('the client does not invent extra fields for the server to trust',
  Object.keys(readBody).length === 1, req.init.body);
check('opening the dialog asks for a read-only comparison', readBody.retry === false, req.init.body);

scriptJson(200, envelope(RECONCILIATIONS.REVOKED_OFFCHAIN_ONLY, RETRY_SYNCED));
await attempt(CERT_ID, true);
check('a retry sends the literal true the route gates on',
  JSON.parse((requests[0] || { init: {} }).init.body || '{}').retry === true,
  (requests[0] || { init: {} }).init.body);
check('the server reads that exact field, as a literal true',
  /if \(req\.body && req\.body\.retry === true && state\.state === 'REVOKED_OFFCHAIN_ONLY'\)/.test(routeBlock));
check('the server retries ONLY the recoverable direction',
  /state\.state === 'REVOKED_OFFCHAIN_ONLY'/.test(routeBlock)
  && !/REVOKED_ONCHAIN_ONLY'\s*\)\s*\{[\s\S]{0,80}retryRevocationSync/.test(routeBlock));

check('the client refuses to send a request with no certificate',
  (await attempt('', false)).resolved === false && requests.length === 0);
check('that refusal says nothing was sent',
  /Nothing was sent/.test((await attempt(undefined, false)).message || ''));

// ---- Part C: revoke_pending is three distinct facts ----------------------
section('C. revoke_pending: local revocation, chain lag, retry in progress');

check('the page reads the existing stored status, inventing none',
  /const chainSyncPending = cert\.blockchain_status === "revoke_pending";/.test(page));
check('that is the value the server actually writes on a failed chain write',
  /REVOKE_PENDING: 'revoke_pending'/.test(chainSync)
  && /UPDATE certificates SET blockchain_status = \? WHERE id = \?',\s*\[CHAIN_STATUS\.REVOKE_PENDING/.test(chainSync));
check('the card shows the pending badge BESIDE the revoked badge, not instead of it',
  /\{isRevoked && \([\s\S]{0,200}Revoked[\s\S]{0,200}\)\}/.test(page)
  && /\{chainSyncPending && <ChainSyncBadge state="REVOKE_PENDING" \/>\}/.test(page)
  && page.indexOf('{isRevoked && (') < page.indexOf('{chainSyncPending && <ChainSyncBadge'));
check('the revoked badge is not made conditional on the chain state',
  !/\{isRevoked && chainSyncPending|\{isRevoked && !chainSyncPending/.test(page));
check('the pending state makes the card render its signals row',
  /isSuperseded \|\|\s*chainSyncPending \|\|/.test(page));
check('the menu entry is named for a retry when the row says a write is outstanding',
  /\{chainSyncPending \? "Retry blockchain sync" : "Reconcile blockchain"\}/.test(page));

const PENDING_RESULT = {
  state: 'REVOKED_OFFCHAIN_ONLY', databaseRevoked: true, consistent: false,
  retryRequested: false, retrySynced: false,
};
const pendingText = text(renderOutcome(PENDING_RESULT));
check('the pending outcome says the blockchain record is what is behind',
  /Blockchain synchronisation is still pending/.test(pendingText), pendingText);
check('the pending outcome does not suggest the revocation failed',
  !/revocation failed|not revoked/i.test(pendingText), pendingText);
check('the pending outcome offers the retry as a re-send by the server',
  /Retrying asks the server to send that update again/.test(pendingText));

const revokedPanel = text(renderPanel({ certificateRevoked: true }));
check('the panel states plainly that the certificate IS revoked here',
  /This certificate is revoked\./.test(revokedPanel), revokedPanel);
check('the panel states the revocation already applies to every verification',
  /already reports this certificate as revoked/.test(revokedPanel));
check('the panel states only the blockchain record is in question',
  /Only the separate blockchain record is being checked/.test(revokedPanel));
check('a certificate that is not revoked gets no revocation block',
  !/This certificate is revoked\./.test(text(renderPanel({ certificateRevoked: false }))));
check('the panel says a check is under way while it is under way',
  /Checking the blockchain record/.test(revokedPanel));
check('the panel claims nothing about the chain before the server answers',
  !/in sync|updated|synchronised\b/i.test(
    revokedPanel.replace(/Only the separate blockchain record is being checked below\./, '')
      .replace(/Nothing is reported as synchronised until it confirms it\./, '')),
  revokedPanel);

// The retry-in-progress wording lives in the panel and is distinct from both
// the revocation statement and any outcome.
check('a retry in progress is announced as its own state',
  /Retrying the blockchain synchronisation\.\.\./.test(panelSrc)
  && /\{retrying \? "Retrying\.\.\." : "Retry blockchain sync"\}/.test(panelSrc));
check('the previous outcome is not shown while a retry is running',
  /\{result && !retrying && <ReconcileOutcome result=\{result\} \/>\}/.test(panelSrc));

// ---- Part D: a successful reconciliation --------------------------------
section('D. success is only ever the state the server confirmed');

scriptJson(200, envelope(RECONCILIATIONS.REVOKED_OFFCHAIN_ONLY, RETRY_SYNCED));
const synced = await attempt(CERT_ID, true);
check('a confirmed retry resolves', synced.resolved === true, synced.message);
check('it reports the retry as synced', synced.value.retrySynced === true);
check('the transaction hash is NOT carried out of the client',
  !('txHash' in synced.value), JSON.stringify(Object.keys(synced.value)));
check('the ledger backend name is NOT carried out of the client',
  !('backend' in synced.value), JSON.stringify(Object.keys(synced.value)));

const syncedText = text(renderOutcome(synced.value));
check('the outcome reports the blockchain record as updated',
  /The blockchain record has been updated/.test(syncedText), syncedText);
check('it does not still read as pending, though the route returned the pre-retry state',
  !/still pending/.test(syncedText) && synced.value.state === 'REVOKED_OFFCHAIN_ONLY',
  syncedText);
check('it says the certificate was already revoked here, so nothing new was withdrawn',
  /already revoked in SecureCertify/.test(syncedText));
check('the badge reports the two records as in sync',
  /Blockchain in sync/.test(syncedText));
check('the retry control is withdrawn once the server confirmed the sync',
  describeReconcileState(synced.value).canRetry === false);

// The chain already having the revocation is also a confirmed sync.
scriptJson(200, envelope(RECONCILIATIONS.REVOKED_OFFCHAIN_ONLY, RETRY_ALREADY_REVOKED));
const already = await attempt(CERT_ID, true);
check('a chain that was already revoked counts as synced', already.value.retrySynced === true);
check('and reads as an updated record, not as a new revocation',
  /The blockchain record has been updated/.test(text(renderOutcome(already.value))));

check('the page updates the row only from a confirmed sync',
  /const handleReconciled = \(certificateId: string, result: BlockchainReconcileResult\) => \{\s*if \(!result\.retrySynced\) return;/.test(page));
check('the row moves to the state the server persisted',
  /\{ \.\.\.c, blockchain_status: "revoked" \}/.test(
    page.slice(page.indexOf('const handleReconciled'), page.indexOf('// Called by IpfsPublishPanel'))));
check('that is the state retryRevocationSync actually writes',
  /UPDATE certificates SET blockchain_status = \? WHERE id = \?',\s*\[CHAIN_STATUS\.REVOKED, certificate\.id\]/.test(chainSync));
check('success is reported through the existing toast',
  /title: "Blockchain record updated"/.test(page));
check('the toast does not claim the certificate was revoked by this action',
  /this only brought the blockchain record into line/.test(page));
check('the page never calls the reconcile endpoint itself',
  !/reconcileCertificateBlockchain\(/.test(page));
check('the panel reports a sync only after the await resolves',
  panelSrc.indexOf('await reconcileCertificateBlockchain(certificateId, true)')
    < panelSrc.indexOf('onReconciled(certificateId, outcome)'));

// A retry that was never requested can never be reported as one.
scriptJson(200, envelope(RECONCILIATIONS.CONSISTENT_REVOKED, RETRY_SYNCED));
const unrequested = await attempt(CERT_ID, false);
check('a retry payload on a read-only call is not reported as a retry',
  unrequested.value.retryRequested === false && unrequested.value.retrySynced === false,
  JSON.stringify(unrequested.value));
check('a read-only call renders no synchronisation claim',
  !/has been updated/.test(text(renderOutcome(unrequested.value))));

// ---- Part E: NOT_ANCHORED ------------------------------------------------
section('E. NOT_ANCHORED claims no on-chain record');

scriptJson(200, envelope(RECONCILIATIONS.NOT_ANCHORED));
const notAnchored = await attempt(CERT_ID, false);
check('the state is carried through as the server reported it',
  notAnchored.value.state === 'NOT_ANCHORED');
const notAnchoredText = text(renderOutcome(notAnchored.value));
check('it says there is no blockchain record for this certificate',
  /has no record on the blockchain/.test(notAnchoredText), notAnchoredText);
check('it never claims a record exists, was found, or was updated',
  !/record (exists|was found|has been updated)|anchored on the blockchain|is recorded on/i
    .test(notAnchoredText), notAnchoredText);
check('it does not present the absence as a chain failure',
  !/error|failed|unreachable/i.test(notAnchoredText), notAnchoredText);
check('it says the certificate status here is unaffected',
  /Its status here is unaffected/.test(notAnchoredText));
check('no retry is offered for a certificate with no record',
  describeReconcileState(notAnchored.value).canRetry === false);
check('the badge says not anchored, reusing the existing wording',
  /Not anchored/.test(notAnchoredText)
  && /case "NOT_ANCHORED":\s*return <Badge variant="secondary">Not anchored<\/Badge>;/.test(badgesSrc));

// The server's own retry path reports the same thing rather than sending a
// transaction into the void.
check('the server refuses to retry what was never anchored',
  /if \(state\.state === 'NOT_ANCHORED'\) \{\s*return \{ synced: false, reason: 'not anchored on-chain'/.test(chainSync));
scriptJson(200, envelope(RECONCILIATIONS.NOT_ANCHORED, RETRY_NOT_ANCHORED));
const retryNotAnchored = await attempt(CERT_ID, true);
check('a retry against an unanchored certificate is never reported as synced',
  retryNotAnchored.value.retrySynced === false);
check('and it reads as a failed retry, not as a synchronisation',
  /could not be updated/.test(text(renderOutcome(retryNotAnchored.value))));

// ---- Part F: every other outcome reads safely ----------------------------
section('F. the remaining reconciliation outcomes');

const OUTCOMES = [
  ['CONSISTENT (revoked both sides)', RECONCILIATIONS.CONSISTENT_REVOKED,
    /revoked here, and the blockchain record shows it as revoked/, false],
  ['CONSISTENT (active both sides)', RECONCILIATIONS.CONSISTENT_ACTIVE,
    /active here, and the blockchain record agrees/, false],
  ['REVOKED_OFFCHAIN_ONLY', RECONCILIATIONS.REVOKED_OFFCHAIN_ONLY,
    /Blockchain synchronisation is still pending/, true],
  ['REVOKED_ONCHAIN_ONLY', RECONCILIATIONS.REVOKED_ONCHAIN_ONLY,
    /The two records disagree and need review/, false],
  ['SUPERSEDED_ONCHAIN', RECONCILIATIONS.SUPERSEDED_ONCHAIN,
    /shows a replacement/, false],
  ['ERROR', RECONCILIATIONS.ERROR, /could not be checked/, false],
  ['NOT_SUPPORTED', RECONCILIATIONS.NOT_SUPPORTED,
    /does not record revocation on a blockchain/, false],
  ['NOT_ANCHORED', RECONCILIATIONS.NOT_ANCHORED, /No blockchain record/, false],
];

for (const [label, reconciliation, expected, retryable] of OUTCOMES) {
  scriptJson(200, envelope(reconciliation));
  const outcome = await attempt(CERT_ID, false);
  check(label + ': the call resolves with the state the server reported',
    outcome.resolved === true && outcome.value.state === reconciliation.state, outcome.message);
  const rendered = text(renderOutcome(outcome.value));
  check(label + ': it is described in the words for that state', expected.test(rendered), rendered);
  check(label + ': a retry is offered only for the recoverable direction',
    describeReconcileState(outcome.value).canRetry === retryable);
  check(label + ': nothing is reported as synchronised',
    !/has been updated|Blockchain in sync/.test(rendered) || reconciliation.state === 'CONSISTENT',
    rendered);
}

// REVOKED_ONCHAIN_ONLY specifically: the direction the server refuses to heal.
scriptJson(200, envelope(RECONCILIATIONS.REVOKED_ONCHAIN_ONLY));
const onChainOnly = await attempt(CERT_ID, false);
const onChainOnlyText = text(renderOutcome(onChainOnly.value));
check('a chain-only revocation is flagged for review, not silently resolved',
  /review it before relying on this certificate/.test(onChainOnlyText), onChainOnlyText);
check('it does not offer to "fix" it in either direction',
  /not resolved automatically in either direction/.test(onChainOnlyText));
check('the server refuses to auto-heal that direction too',
  /REVOKED_ONCHAIN_ONLY is NOT/.test(routeBlock));

// NOT_SUPPORTED: the default local backend.
scriptJson(200, envelope(RECONCILIATIONS.NOT_SUPPORTED));
const notSupported = await attempt(CERT_ID, false);
const notSupportedText = text(renderOutcome(notSupported.value));
check('the local backend is reported as having no blockchain record to compare',
  /no separate blockchain record to compare it against/.test(notSupportedText), notSupportedText);
check('it still says revocation here is what verification reports',
  /that is what every verification reports/.test(notSupportedText));
check('consistent:null is not flattened into false', notSupported.value.consistent === null,
  JSON.stringify(notSupported.value));
check('the local backend is not named in the UI',
  !/\blocal\b/i.test(notSupportedText), notSupportedText);
check('the ledger reports NOT_SUPPORTED rather than inventing agreement',
  /state: 'NOT_SUPPORTED'/.test(fs.readFileSync(path.join(SERVER, 'services', 'ledger.js'), 'utf-8')));

// SUPERSEDED_ONCHAIN must not be relabelled as a revocation.
scriptJson(200, envelope(RECONCILIATIONS.SUPERSEDED_ONCHAIN));
const superseded = await attempt(CERT_ID, false);
const supersededText = text(renderOutcome(superseded.value));
check('a superseded chain record is not called a revocation',
  /That is not a revocation/.test(supersededText), supersededText);
check('the on-chain replacement reference is not carried out of the client',
  !('supersededBy' in superseded.value), JSON.stringify(Object.keys(superseded.value)));
check('and it is not rendered', !supersededText.includes(SUPERSEDED_BY));

// A state this build has never heard of.
scriptJson(200, envelope({ state: 'SOMETHING_NEW', databaseRevoked: true, consistent: false }));
const unknown = await attempt(CERT_ID, false);
const unknownText = text(renderOutcome(unknown.value));
check('an unrecognised state is carried, not coerced', unknown.value.state === 'SOMETHING_NEW');
check('an unrecognised state claims nothing',
  /could not be determined/.test(unknownText) && /Nothing was changed/.test(unknownText),
  unknownText);
check('an unrecognised state offers no retry',
  describeReconcileState(unknown.value).canRetry === false);
check('an unrecognised state is not echoed into the page',
  !unknownText.includes('SOMETHING_NEW'), unknownText);

// ---- Part G: rejections, chain failure and a dead server -----------------
section('G. backend rejections and chain failure');

const FAILURES = [
  ['an unauthorised actor', 403,
    { error: 'Only the certificate owner, issuing provider, or an admin can reconcile this certificate' },
    'Only the certificate owner, issuing provider, or an admin can reconcile this certificate'],
  ['an interviewer holding a view/verify grant', 403,
    { error: 'Only the certificate owner, issuing provider, or an admin can reconcile this certificate' },
    'Only the certificate owner, issuing provider, or an admin can reconcile this certificate'],
  ['a certificate that does not exist', 404, { error: 'Certificate not found' },
    'Certificate not found'],
  ['a missing or invalid session', 401, { error: 'Authentication required' },
    'Authentication required'],
  ['the route failing outright', 500,
    { error: 'Failed to reconcile certificate blockchain state' },
    'Failed to reconcile certificate blockchain state'],
];

for (const [label, status, body, expected] of FAILURES) {
  scriptJson(status, body);
  const outcome = await attempt(CERT_ID, false);
  check(label + ': the call never reports success', outcome.resolved === false,
    JSON.stringify(outcome.value));
  check(label + ": the server's own message is what the panel would show",
    outcome.message === expected, outcome.message);
  check(label + ': the message never claims a synchronisation happened',
    !/synchronised|in sync|updated/i.test(outcome.message), outcome.message);
}

// The chain being unreachable is an ERROR *state*, not an HTTP failure: the
// route answers 200 and reports it, and the reason names the RPC endpoint.
scriptJson(200, envelope(RECONCILIATIONS.ERROR));
const chainError = await attempt(CERT_ID, false);
const chainErrorText = text(renderOutcome(chainError.value));
check('a chain failure is reported as a state, not swallowed',
  chainError.resolved === true && chainError.value.state === 'ERROR');
check('it says the comparison could not be made',
  /could not be consulted, so the two records could not be compared/.test(chainErrorText),
  chainErrorText);
check('it says nothing was changed and nothing is claimed',
  /Nothing was changed, and nothing is claimed/.test(chainErrorText));
check('it claims no verdict about the blockchain record',
  !/in sync|revoked on the blockchain|has been updated/.test(chainErrorText), chainErrorText);
check("the adapter's reason is not carried out of the client",
  !('reason' in chainError.value), JSON.stringify(Object.keys(chainError.value)));
check('and the RPC endpoint it names is not rendered',
  !chainErrorText.includes('8545') && !/127\.0\.0\.1/.test(chainErrorText), chainErrorText);
check('no retry is offered when the chain could not be read',
  describeReconcileState(chainError.value).canRetry === false);

// A retry whose chain write fails.
scriptJson(200, envelope(RECONCILIATIONS.REVOKED_OFFCHAIN_ONLY, RETRY_FAILED));
const retryFailed = await attempt(CERT_ID, true);
const retryFailedText = text(renderOutcome(retryFailed.value));
check('a failed retry is never reported as synced', retryFailed.value.retrySynced === false);
check('it says the blockchain record could not be updated',
  /The blockchain record could not be updated/.test(retryFailedText), retryFailedText);
check('it restates that the certificate is still revoked here',
  /still revoked here and every verification still reports it as revoked/.test(retryFailedText));
check("the chain error's message is not carried out of the client",
  !JSON.stringify(retryFailed.value).includes('8545'), JSON.stringify(retryFailed.value));
check('the retry stays available after a failure',
  describeReconcileState(retryFailed.value).canRetry === true);

// The local backend answering a retry.
scriptJson(200, envelope(RECONCILIATIONS.NOT_SUPPORTED, RETRY_LOCAL_BACKEND));
const retryLocal = await attempt(CERT_ID, true);
check('a retry on a deployment with no chain is never reported as synced',
  retryLocal.value.retrySynced === false);
check('and it names no backend', !JSON.stringify(retryLocal.value).includes('local'),
  JSON.stringify(retryLocal.value));

// A dead application server is the most common failure of all, and it must not
// surface as "Failed to fetch".
respond = () => { throw new TypeError('Failed to fetch'); };
const dead = await attempt(CERT_ID, false);
check('an unreachable application server is reported in plain language',
  dead.resolved === false && /Cannot reach the SecureCertify server/.test(dead.message), dead.message);

check('the panel shows any of these as an error, never as a synchronised state',
  /setError\(getErrorMessage\(err, "Failed to retry the blockchain synchronisation"\)\)/.test(panelSrc)
  && panelSrc.indexOf('setError(getErrorMessage(err, "Failed to retry')
    > panelSrc.indexOf('onReconciled(certificateId, outcome)'));

// ---- Part H: a malformed response is not a reconciliation ----------------
section('H. malformed or unexpected responses');

const MALFORMED = [
  ['no data block', {}],
  ['a null data block', { data: null }],
  ['no reconciliation block', { data: { retry: null } }],
  ['a null reconciliation block', { data: { reconciliation: null } }],
  ['a reconciliation with no state', { data: { reconciliation: { databaseRevoked: true } } }],
  ['an empty state', { data: { reconciliation: { state: '' } } }],
  ['a non-string state', { data: { reconciliation: { state: 42 } } }],
  ['a state that is an object', { data: { reconciliation: { state: { value: 'CONSISTENT' } } } }],
];
for (const [label, body] of MALFORMED) {
  scriptJson(200, body);
  const outcome = await attempt(CERT_ID, false);
  check(label + ': is not treated as a reconciliation', outcome.resolved === false,
    JSON.stringify(outcome.value));
  check(label + ': the message says nothing is known about the blockchain record',
    /nothing is\s+known about this certificate's blockchain record/.test(outcome.message),
    outcome.message);
}

// A retry flag with no state behind it must not become a success either.
scriptJson(200, { data: { retry: { synced: true, txHash: TX_HASH } } });
const retryNoState = await attempt(CERT_ID, true);
check('a retry reported with no reconciliation state is not a synchronisation',
  retryNoState.resolved === false, JSON.stringify(retryNoState.value));

for (const [label, retry] of [
  ['a non-boolean synced flag', { synced: 'yes' }],
  ['a missing synced flag', { attempted: true, txHash: TX_HASH }],
  ['a null retry block', null],
]) {
  scriptJson(200, envelope(RECONCILIATIONS.REVOKED_OFFCHAIN_ONLY, retry));
  const outcome = await attempt(CERT_ID, true);
  check(label + ': is not reported as synced', outcome.value.retrySynced === false,
    JSON.stringify(outcome.value));
  check(label + ': and renders as a failed retry',
    /could not be updated/.test(text(renderOutcome(outcome.value))));
}

scriptRaw(200, 'not json at all');
const notJson = await attempt(CERT_ID, false);
check('a non-JSON 200 is not treated as a reconciliation', notJson.resolved === false);

scriptRaw(500, '<html>Internal Server Error</html>');
const htmlError = await attempt(CERT_ID, false);
check('a non-JSON error body does not leak its contents',
  htmlError.resolved === false && !/html|Internal Server Error/i.test(htmlError.message),
  htmlError.message);

// ---- Part I: nothing sensitive reaches the client or the DOM -------------
section('I. no transaction internals, infrastructure detail or secrets');

check('the retry payload really did carry a transaction hash, so the omission is the client doing it',
  /^0x[0-9a-f]{64}$/.test(RETRY_SYNCED.txHash));
check('the ERROR payload really did name the RPC endpoint, likewise',
  /8545/.test(RECONCILIATIONS.ERROR.reason));
check('the confirmed result carries only the five narrowed fields',
  JSON.stringify(Object.keys(synced.value).sort())
    === JSON.stringify(['consistent', 'databaseRevoked', 'retryRequested', 'retrySynced', 'state']),
  JSON.stringify(Object.keys(synced.value)));

const RENDERS = [
  ['the loading panel', renderPanel({})],
  ['the synced outcome', renderOutcome(synced.value)],
  ['the pending outcome', renderOutcome(PENDING_RESULT)],
  ['the failed-retry outcome', renderOutcome(retryFailed.value)],
  ['the chain-error outcome', renderOutcome(chainError.value)],
  ['the not-anchored outcome', renderOutcome(notAnchored.value)],
  ['the not-supported outcome', renderOutcome(notSupported.value)],
  ['the superseded outcome', renderOutcome(superseded.value)],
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
    !/\b(ethereum|hardhat|contract address|rpc|chainId|nonce|gas|tx hash|txhash)\b/i.test(text(html)),
    text(html).slice(0, 200));
}

// Comments stripped: the client says in prose which fields it deliberately
// does not copy, and that sentence must not be mistaken for reading them.
const clientReconcileBlock = stripComments(client.slice(client.indexOf('Blockchain reconciliation')));
check('the client never reads the transaction hash out of the payload',
  !/txHash/.test(clientReconcileBlock));
check('the client never reads the ERROR reason out of the payload',
  !/\breason\b/.test(clientReconcileBlock), clientReconcileBlock.slice(0, 200));
check('the client never reads the backend name or the chain error message',
  !/\bbackend\b/.test(clientReconcileBlock) && !/\.error\b/.test(clientReconcileBlock));
check('the client never reads the on-chain replacement reference',
  !/supersededBy/.test(clientReconcileBlock));
check('the panel never mentions a transaction at all',
  !/txHash|transaction/i.test(panelSrc.replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\r\n]*/g, '')));
check('the server does not pass the adapter message through as an HTTP error',
  /res\.status\(500\)\.json\(\{ error: 'Failed to reconcile certificate blockchain state' \}\)/
    .test(routeBlock));

// ---- Part J: nothing else moved -----------------------------------------
section('J. the backend and the neighbouring features are untouched');

check('no backend file was changed for this UI: the route already existed',
  /router\.post\('\/certificates\/:id\/blockchain\/reconcile', requireAuth/.test(route)
  && /async function reconcile\(certificate\)/.test(chainSync));
check('the reconcile route is still a read plus the one guarded retry',
  /const state = await reconcile\(cert\);/.test(routeBlock)
  && /res\.json\(\{ data: \{ reconciliation: state, retry \} \}\);/.test(routeBlock));
check('reconcile() itself still writes nothing',
  /Pure read; writes nothing\./.test(chainSync));
check('the frontend added no reconciliation logic of its own',
  !/chainStatus|databaseStatus|qr_token|verify\(/.test(panelSrc));
check('the frontend added no authorization rule of its own',
  !/student_id|provider_id|authorized/.test(panelSrc)
  && !/student_id|provider_id/.test(clientReconcileBlock));
check('revocation behaviour is unchanged: the page still revokes through the same client',
  /const result = await revokeCertificate\(cert\.id\);/.test(page)
  && /<AlertDialogTitle>Revoke this certificate\?<\/AlertDialogTitle>/.test(page));
check('the revoke row update still records only what the server wrote',
  /chain\?\.attempted !== true\s*\? undefined/.test(page));

for (const fn of [
  'openCertificateFile', 'downloadCertificateFile', 'verifyCertificateIntegrity',
  'verifyByQrToken', 'fetchCertificateAnalysis', 'anchorCertificateOnBlockchain',
  'verifyCertificateOnBlockchain', 'revokeCertificate', 'shareCertificates',
  'revokeCertificateAccess', 'publishCertificateToIpfs', 'supersedeCertificate',
]) {
  check('the existing ' + fn + ' client is still exported',
    new RegExp('export async function ' + fn + '\\b').test(client));
}
for (const entry of [
  'Download file', 'Check file integrity', 'OCR / AI analysis', 'Blockchain anchor',
  'Publish to IPFS', 'Supersede certificate', 'Revoke certificate',
]) {
  check('the existing "' + entry + '" action is still offered', page.includes(entry));
}
check('the QR, analysis, IPFS and supersede dialogs are still present',
  /Certificate Verification QR/.test(page) && /Certificate Analysis/.test(page)
  && /Publish to IPFS/.test(page) && /Supersede Certificate/.test(page));
check('the existing badge vocabulary is reused, not replaced',
  /export const BlockchainBadge/.test(badgesSrc) && /export const IntegrityBadge/.test(badgesSrc)
  && /export const CertificateStatusBadge/.test(badgesSrc));
check('the new badge uses only the existing Badge variants',
  (badgesSrc.slice(badgesSrc.indexOf('export const ChainSyncBadge')).match(/variant="(\w+)"/g) || [])
    .every((v) => /"(success|secondary|destructive|outline|warning)"/.test(v)));
check('no new dependency is imported by the panel',
  panelSrc.match(/^import .* from "([^"]+)";$/gm).every((line) =>
    /"(react|lucide-react|@\/)/.test(line)), panelSrc.match(/^import .* from "([^"]+)";$/gm));
check('the panel reuses the existing Button and Badge components',
  /from "@\/components\/ui\/button"/.test(panelSrc)
  && /from "@\/components\/CertificateBadges"/.test(panelSrc));
check('the dialog reuses the existing Dialog shell',
  /<Dialog open=\{!!reconcileCert\}/.test(page)
  && /<DialogContent className="sm:max-w-md">/.test(
    page.slice(page.indexOf('<Dialog open={!!reconcileCert}'))));
// No extra confirmation UI: the read is a read, and the retry only re-sends a
// write for a revocation the user already confirmed through the AlertDialog
// that still guards revocation itself.
check('no confirmation AlertDialog was added for the reconcile action',
  !/<AlertDialog\b[\s\S]{0,600}reconcileCert/.test(page)
  && (page.match(/<AlertDialogTitle>/g) || []).length === 2,
  String((page.match(/<AlertDialogTitle>/g) || []).length));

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
