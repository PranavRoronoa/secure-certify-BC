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
// --- relocation shim -------------------------------------------------------
// Matches the other suites: they resolve server/ and src/ relative to
// __dirname having been written to run from the project root.
const __dirname = path.resolve(import.meta.dirname, '..', '..');
// ----------------------------------------------------------------------------

/*
 * Phase 6C D7 validation harness — the interviewer Download UX fix.
 *
 * server/certificateAccess.cjs already authorized /certificates/:id/download
 * correctly: an interviewer without the 'download' grant permission gets a
 * 403. The defect was purely presentational — src/pages/Certificates.tsx
 * rendered an enabled "Download file" action for every actor regardless of
 * whether they actually held that permission, so a view-only interviewer saw
 * a control that could only ever fail.
 *
 * The fix reuses the existing GET /api/certificates/my-access endpoint (the
 * same one VerifyCertificate.tsx already relies on for this exact purpose)
 * to learn which permissions the caller holds per certificate, and hides the
 * Download menu entry for an interviewer who lacks 'download' on that
 * certificate. Owner/provider/admin are authorized by ownership, not by a
 * grant, and are left unconditional. No backend route was touched.
 *
 * This suite proves:
 *   A. the Download entry is source-gated behind the new canDownload() check
 *   B. canDownload()'s ACTUAL expression (extracted from the page source, not
 *      reimplemented) evaluates correctly across every actor/permission case
 *   C. the server's authorization for the download route is unchanged —
 *      still requires 'download' specifically, still 403s a view/verify-only
 *      interviewer, still leaves owner/provider/admin unconditional
 *   D. no other action in the dropdown, and no other route, moved
 */
import fs from 'fs';
import path from 'path';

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

const page = fs.readFileSync(path.join(SRC, 'pages', 'Certificates.tsx'), 'utf-8');
const client = fs.readFileSync(path.join(SRC, 'lib', 'certificateAccess.ts'), 'utf-8');
const route = fs.readFileSync(path.join(SERVER, 'routes', 'certificateAccess.js'), 'utf-8');

const stripComments = (src) => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/[^\r\n]*/g, '');

// Bounded at the next route's banner, mirroring the reconcile suite's
// technique, so assertions about this route cannot accidentally read a
// neighbouring route's text.
const DOWNLOAD_ROUTE_START = route.indexOf("router.get('/certificates/:id/download'");
const downloadRouteBlock = route.slice(
  DOWNLOAD_ROUTE_START,
  route.indexOf("router.post('/certificates/share'", DOWNLOAD_ROUTE_START),
);

(async () => {

// ---- Part A: the Download entry is gated in the page ---------------------
section('A. the Download action is gated on a real permission check');

check('fetchMyAccess is imported from the existing certificateAccess client',
  /import \{[\s\S]*?\bfetchMyAccess\b[\s\S]*?\} from "@\/lib\/certificateAccess";/.test(page));
check('an accessMap is populated only for the interviewer role',
  /useEffect\(\(\) => \{\s*if \(!user \|\| userRole !== "interviewer"\) return;\s*fetchMyAccess\(\)/.test(page));
check('a failed load fails closed to an empty map, not to full access',
  /\.catch\(\(\) => setAccessMap\(\{\}\)\);/.test(page));
check('canDownload is defined once, next to the effect that feeds it',
  (page.match(/const canDownload = \(certId: string\) =>/g) || []).length === 1);
check('the Download menu entry is now conditional on canDownload',
  /\{canDownload\(cert\.id\) && \(\s*<DropdownMenuItem\s*\n\s*disabled=\{downloadingId === cert\.id\}\s*\n\s*onClick=\{\(\) => handleDownloadFile\(cert\)\}/.test(page));
check('the conditional wraps the whole entry, including its label branches',
  /\{canDownload\(cert\.id\) && \([\s\S]{0,650}Download file[\s\S]{0,60}<\/DropdownMenuItem>\s*\)\}/.test(page));

// ---- Part B: canDownload's real expression, exercised directly -----------
section("B. canDownload's actual logic, not a reimplementation of it");

// Extracted from the page source itself: this proves the test is exercising
// what actually ships, not a hand-written stand-in that could silently drift
// from it.
const canDownloadMatch = page.match(
  /const canDownload = \(certId: string\) =>\s*\n\s*(.+);\r?\n/,
);
check('the canDownload expression was found in the page source', !!canDownloadMatch);
const canDownloadBody = canDownloadMatch ? canDownloadMatch[1] : null;
check('it references both the role gate and the access map',
  !!canDownloadBody && /userRole/.test(canDownloadBody) && /accessMap/.test(canDownloadBody)
    && /"download"/.test(canDownloadBody),
  canDownloadBody);

let canDownloadFn = null;
if (canDownloadBody) {
  // eslint-disable-next-line no-new-func
  canDownloadFn = new Function('certId', 'userRole', 'accessMap', 'return ' + canDownloadBody + ';');
}

const CASES = [
  // [label, userRole, accessMap, certId, expected]
  ['interviewer with no grant entry at all', 'interviewer', {}, 'c1', false],
  ['interviewer holding only view', 'interviewer', { c1: ['view'] }, 'c1', false],
  ['interviewer holding view + verify but not download', 'interviewer', { c1: ['view', 'verify'] }, 'c1', false],
  ['interviewer holding download', 'interviewer', { c1: ['view', 'verify', 'download'] }, 'c1', true],
  ['interviewer holding download on a different certificate only', 'interviewer', { c2: ['download'] }, 'c1', false],
  ['interviewer with an accessMap that failed to load (fail-closed)', 'interviewer', {}, 'c1', false],
  ['student, no accessMap entry needed', 'student', {}, 'c1', true],
  ['certificate_provider, no accessMap entry needed', 'certificate_provider', {}, 'c1', true],
  ['student_admin, no accessMap entry needed', 'student_admin', {}, 'c1', true],
];

if (canDownloadFn) {
  for (const [label, role, map, certId, expected] of CASES) {
    const result = canDownloadFn(certId, role, map);
    check(label, result === expected, `got ${result}, expected ${expected}`);
  }
} else {
  check('canDownload could not be extracted, so its behaviour could not be exercised', false);
}

// ---- Part C: the server side is unchanged and still authoritative --------
section('C. backend authorization for the download route is untouched');

check('the download route still exists exactly where it did',
  /router\.get\('\/certificates\/:id\/download', requireAuth/.test(route));
check('an interviewer\'s attachment download still requires the download permission specifically',
  /const canDownload = grants\.some\(\(g\) => hasPermission\(g, 'download'\)\);/.test(downloadRouteBlock));
check('view/verify alone still do not satisfy the attachment (non-inline) path',
  /authorized = canDownload && !isRevoked;/.test(downloadRouteBlock));
check('the inline/view path is still a strictly weaker, separate check',
  /const canView = grants\.some\(\s*\(g\) => hasPermission\(g, 'view'\) \|\| hasPermission\(g, 'download'\)\s*\);/.test(downloadRouteBlock));
check('an unauthorized request still gets 403, not a silent empty success',
  /if \(!authorized\) \{/.test(downloadRouteBlock)
  && /return res\.status\(403\)\.json\(\{/.test(downloadRouteBlock));
check('owner/provider/admin are still authorized unconditionally, unrelated to any grant',
  /if \(user\.role === 'student_admin'\) authorized = true;/.test(downloadRouteBlock)
  && /else if \(cert\.student_id === user\.id\) authorized = true; \/\/ owner/.test(downloadRouteBlock)
  && /else if \(cert\.provider_id === user\.id\) authorized = true; \/\/ issuing provider/.test(downloadRouteBlock));
check('this UI fix touches no authorization code: no student_id/provider_id/hasPermission logic in the page',
  !/hasPermission/.test(page) && !/student_id === user/.test(page));
check('the client-side accessMap is documented as presentation-only, matching my-access\'s own contract',
  /Display\s*\n\s*\/\/ only/.test(page) || /re-checks download authorization on/.test(page));
check("the existing my-access route this reuses is unmodified: still interviewer-only, still presentation data",
  /if \(user\.role !== 'interviewer'\) \{[\s\S]{0,120}return res\.json\(\{ data: \[\] \}\);/.test(route));

// ---- Part D: nothing else moved -------------------------------------------
section('D. no other action or route was touched');

for (const entry of [
  'Download file', 'Check file integrity', 'OCR / AI analysis', 'Blockchain anchor',
  'Publish to IPFS', 'Supersede certificate', 'Revoke certificate',
]) {
  check('the existing "' + entry + '" action is still offered', page.includes(entry));
}
check('only the Download entry gained a new conditional; the neighbouring items are unconditional siblings',
  /\{canDownload\(cert\.id\) && \([\s\S]{0,650}<\/DropdownMenuItem>\s*\)\}\s*<DropdownMenuItem\s*\n\s*disabled=\{integrityCheckingId === cert\.id\}/.test(page));
check('handleDownloadFile itself is unchanged: it still calls the existing download client with no new checks',
  /const handleDownloadFile = async \(cert: Certificate\) => \{\s*if \(downloadingId\) return;\s*setDownloadingId\(cert\.id\);\s*try \{\s*const safeName = /.test(page));
check('downloadCertificateFile is still exported and still hits the same endpoint',
  /export async function downloadCertificateFile/.test(client)
  && /\/api\/certificates\/\$\{certificateId\}\/download/.test(client));
check('fetchMyAccess itself is untouched: still typed as presentation data only, never an authorization decision',
  /Never an authorization decision: every action route re-checks/.test(client));
check('no ML, blockchain, IPFS or AI route text was touched by this change',
  !/blockchain\/anchor|blockchain\/verify|blockchain\/reconcile|blockchain\/supersede|ipfs\/publish/.test(
    page.slice(page.indexOf('const canDownload = (certId'), page.indexOf('const loadShares'))));

console.log('\n----------------------------------------');
console.log('  ' + pass + ' passed, ' + fail + ' failed');
console.log('----------------------------------------\n');
process.exit(fail === 0 ? 0 : 1);

})();
