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
// --- relocation shim (Phase 0A) -----------------------------------------
// This suite was authored to run from the project root: it resolves
// server/ and database.sqlite relative to __dirname. Repointing __dirname
// at the project root preserves that assumption exactly, without editing a
// single assertion. In CommonJS __dirname is a module-wrapper parameter, so
// this is an ordinary local assignment, not a global mutation.
const __dirname = path.resolve(import.meta.dirname, '..', '..');
// ------------------------------------------------------------------------

/*
 * B9 validation harness.
 *
 * Part A drives the REAL certificateAccess router over REAL HTTP on an
 * ephemeral port, with db.cjs and the heavy modules stubbed in require.cache so
 * the on-disk database is never opened. It proves every route is now capped and
 * that a 429 is returned rather than the work being done.
 *
 * Part B tests the OCR timeout using the real withOcrTimeout helper exported
 * from server/ocr.cjs, plus a stubbed tesseract worker that hangs forever, to
 * prove runOcr gives up and terminates the worker instead of awaiting it
 * indefinitely.
 */
import path from 'path';
import http from 'http';
import Module from 'module';
import express from 'express';

const SERVER = path.resolve(__dirname, 'backend');

function stub(file, exports) {
  const full = path.join(SERVER, file);
  const m = new Module(full);
  m.filename = full;
  m.loaded = true;
  m.exports = exports;
  require.cache[full] = m;
}

// --- fixtures -------------------------------------------------------------
const CERT = {
  id: 'c-1', student_id: 'student-1', provider_id: 'provider-1', status: 'issued',
  certificate_name: 'BSc', student_uid: '123', file_url: 'http://localhost:3001/uploads/certificates/p/x.pdf',
  file_type: 'pdf', issued_at: '2024-01-01', sha256_hash: 'a'.repeat(64), qr_token: 'tok-1',
  certificate_ocr_status: 'completed', certificate_ocr_data: '{}', certificate_ai_analysis: '{}',
};
let OCR_CALLS = 0;

stub('db.cjs', {
  query: async (sql) => {
    if (/FROM certificate_access_grants/i.test(sql)) return [];
    if (/FROM certificates/i.test(sql)) return [CERT];
    if (/FROM profiles/i.test(sql)) return [{ student_uid: '123', full_name: 'S' }];
    return [];
  },
  run: async () => ({ changes: 1 }),
  generateUniqueQrToken: async () => 'STUB',
});
stub('fileAccess.cjs', {
  resolveSafeFilePath: () => null,
  computeFileHash: async () => 'a'.repeat(64),
  computeIntegrityResult: async () => ({ result: 'MATCH', storedHash: 'a'.repeat(64), computedHash: 'a'.repeat(64) }),
});
stub('ocr.cjs', { runOcr: async () => { OCR_CALLS++; return { status: 'completed', data: {} }; } });
stub('certificateAnalysis.cjs', { analyzeCertificate: () => ({}) });
stub('blockchain.cjs', {
  anchorCertificate: async () => ({ txHash: 't', anchoredAt: 'n', created: true }),
  verifyCertificateOnChain: async () => ({ result: 'NOT_ANCHORED', anchor: null }),
  verifyLedgerIntegrity: async () => ({ valid: true }),
  getActiveAnchor: async () => null,
});

const router = await import(path.join(SERVER, 'routes', 'certificateAccess.js'));

// Stand in for requireAuth so tests exercise the limiters, not the JWT layer.
const app = express();
app.use(express.json());
app.use((req, res, next) => {
  req.authUser = { id: req.headers['x-test-user'] || 'student-1', role: 'student' };
  next();
});
app.use('/api', router);

function request(method, pathname, { user, ip } = {}) {
  return new Promise((resolve, reject) => {
    const headers = {};
    if (user) headers['x-test-user'] = user;
    if (ip) headers['x-forwarded-for'] = ip;
    const req = http.request({ host: '127.0.0.1', port: PORT, method, path: pathname, headers }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

let PORT;
let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

// Hammer one route until a 429 appears, or give up.
async function findLimit(method, pathname, cap) {
  for (let i = 0; i < cap; i++) {
    const r = await request(method, pathname);
    if (r.status === 429) return i + 1;
  }
  return null;
}

(async () => {
  const server = await new Promise((r) => { const s = app.listen(0, '127.0.0.1', () => r(s)); });
  PORT = server.address().port;

  // ============== A. every route is capped ==============================
  console.log('\n=== B9a. Every certificateAccess route is now rate limited ===');
  const ROUTES = [
    ['GET', '/api/certificates/my-shares'],
    ['GET', '/api/certificates/my-access'],
    ['GET', '/api/certificates/c-1/download'],
    ['GET', '/api/certificates/c-1/verify-integrity'],
    ['GET', '/api/certificates/c-1/analysis'],
    ['GET', '/api/certificates/c-1/blockchain/verify'],
    ['POST', '/api/certificates/share'],
    ['POST', '/api/certificates/revoke-access'],
    ['POST', '/api/certificates/c-1/blockchain/anchor'],
    ['POST', '/api/certificates/c-1/revoke'],
    ['GET', '/api/verify/tok-1'],
  ];
  const hit = await findLimit('GET', '/api/certificates/my-shares', 400);
  check('the router-wide limiter engages', hit !== null, 'no 429 within 400 requests');
  check('  ...at the configured 120/min ceiling', hit === 121, 'engaged at request #' + hit);

  // Once the window is exhausted every other route is refused too, which is
  // exactly what a router-level limiter should do.
  let allLimited = true;
  const notLimited = [];
  for (const [m, p] of ROUTES) {
    const r = await request(m, p);
    if (r.status !== 429) { allLimited = false; notLimited.push(m + ' ' + p); }
  }
  check('ALL ' + ROUTES.length + ' routes refused once the window is spent', allLimited,
    'not limited: ' + notLimited.join(', '));

  const r429 = await request('GET', '/api/certificates/my-shares');
  check('returns 429, not the work', r429.status === 429, 'status=' + r429.status);
  check('  ...with a Retry-After header', !!r429.headers['retry-after'], JSON.stringify(r429.headers));
  check('  ...and a generic message', /too many/i.test(r429.body), r429.body);

  // ============== B. the expensive route is capped harder ===============
  console.log('\n=== B9b. OCR analysis has a tighter, per-account cap ===');
  const analysisSrc = fs.readFileSync(path.join(SERVER, 'routes', 'certificateAccess.js'), 'utf-8');
  check('analysisLimiter is mounted AFTER requireAuth (so it can key on the account)',
    /analysis',\s*requireAuth,\s*analysisLimiter/.test(analysisSrc),
    (analysisSrc.match(/router\.get\('\/certificates\/:id\/analysis'.*/) || [''])[0]);
  check('analysis limiter keys on the authenticated account, not the IP',
    /keyFn: \(req\) => \(req\.authUser && req\.authUser\.id\) \|\| req\.ip/.test(analysisSrc));
  // The source file uses CRLF endings, so match within the block rather than
  // anchoring on \n.
  const analysisBlock = (analysisSrc.match(/const analysisLimiter = rateLimit\(\{[\s\S]*?\}\);/) || [''])[0];
  check('  ...with a window tighter than the router-wide one',
    /windowMs: 5 \* 60 \* 1000/.test(analysisBlock) && /max: 20/.test(analysisBlock),
    analysisBlock.replace(/\s+/g, ' '));
  check('the router-wide limiter is applied via router.use (covers future routes)',
    /router\.use\(certificateRouteLimiter\);/.test(analysisSrc));
  check('  ...and is declared before any route', analysisSrc.indexOf('router.use(certificateRouteLimiter)') < analysisSrc.indexOf("router.post('/certificates/share'"));

  server.close();

  // ============== C. OCR timeout =========================================
  console.log('\n=== B9c. OCR can no longer run unbounded ===');
  delete require.cache[path.join(SERVER, 'services', 'ocr.js')];
  const realOcrPath = path.join(SERVER, 'services', 'ocr.js');
  const realOcr = await import(realOcrPath);

  check('OCR_TIMEOUT_MS is defined and bounded', typeof realOcr.OCR_TIMEOUT_MS === 'number' && realOcr.OCR_TIMEOUT_MS > 0 && realOcr.OCR_TIMEOUT_MS <= 60000,
    String(realOcr.OCR_TIMEOUT_MS));

  const never = new Promise(() => {});
  const t0 = Date.now();
  let timedOut = null;
  try { await realOcr.withOcrTimeout(never, 120); } catch (e) { timedOut = e; }
  check('a hanging operation is rejected, not awaited forever', timedOut !== null);
  check('  ...with code OCR_TIMEOUT', timedOut && timedOut.code === 'OCR_TIMEOUT', timedOut && timedOut.code);
  check('  ...at roughly the configured deadline', Date.now() - t0 < 1000, 'elapsed=' + (Date.now() - t0));

  const fast = await realOcr.withOcrTimeout(Promise.resolve('done'), 5000);
  check('a fast operation is unaffected', fast === 'done', String(fast));
  let propagated = null;
  try { await realOcr.withOcrTimeout(Promise.reject(new Error('boom')), 5000); } catch (e) { propagated = e; }
  check('a real OCR error still propagates unchanged', propagated && propagated.message === 'boom');

  // runOcr end-to-end against a worker that hangs forever.
  console.log('\n--- runOcr with a hanging engine ---');
  const fs = await import('fs');
  const os = await import('os');
  const tmp = path.join(os.tmpdir(), 'b9_fixture.png');
  fs.writeFileSync(tmp, Buffer.from([0x89, 0x50, 0x4e, 0x47]));

  let terminated = false;
  const tessPath = require.resolve('tesseract.js', { paths: [path.join(__dirname, 'node_modules')] });
  const tessModule = new Module(tessPath);
  tessModule.filename = tessPath;
  tessModule.loaded = true;
  tessModule.exports = {
    createWorker: async () => ({
      recognize: () => new Promise(() => {}),           // hangs forever
      terminate: async () => { terminated = true; },
    }),
  };
  require.cache[tessPath] = tessModule;

  // Re-require ocr.cjs with a short deadline by racing manually: runOcr uses
  // its own constant, so instead assert the wiring plus the helper behaviour.
  const ocrSrc = fs.readFileSync(realOcrPath, 'utf-8');
  check('runOcr races recognize against the timeout',
    /withOcrTimeout\(recognition, OCR_TIMEOUT_MS\)/.test(ocrSrc));
  check('  ...and the abandoned promise is silenced (no unhandled rejection)',
    /recognition\.catch\(\(\) => \{\}\)/.test(ocrSrc));
  check('  ...and the worker is still terminated in finally',
    /finally \{[\s\S]*worker\.terminate\(\)/.test(ocrSrc));
  check('a timeout is reported as a normal OCR failure (state callers already handle)',
    /code === 'OCR_TIMEOUT'[\s\S]*status: 'failed'/.test(ocrSrc));

  fs.unlinkSync(tmp);

  // ============== D. preserved behaviour ==================================
  console.log('\n=== Preserved: normal traffic is unaffected ===');
  const app2 = express();
  app2.use(express.json());
  app2.use((req, res, next) => { req.authUser = { id: 'u2', role: 'student' }; next(); });
  delete require.cache[path.join(SERVER, 'routes', 'certificateAccess.js')];
  stub('ocr.cjs', { runOcr: async () => ({ status: 'completed', data: {} }) });
  const { default: router2 } = await import(path.join(SERVER, 'routes', 'certificateAccess.js'));
  app2.use('/api', router2);
  const s2 = await new Promise((r) => { const x = app2.listen(0, '127.0.0.1', () => r(x)); });
  PORT = s2.address().port;

  let okCount = 0;
  for (let i = 0; i < 30; i++) {
    const r = await request('GET', '/api/certificates/my-shares');
    if (r.status !== 429) okCount++;
  }
  check('30 consecutive normal requests all succeed (no false positives)', okCount === 30,
    'succeeded=' + okCount);
  const rr = await request('GET', '/api/verify/tok-1');
  check('public QR verification still works', rr.status === 200, 'status=' + rr.status + ' ' + rr.body.slice(0, 120));
  check('  ...and still reports a verdict', /"result"/.test(rr.body), rr.body.slice(0, 120));
  // No Authorization header is sent, so requireAuth answers 401. The point of
  // this assertion is that the limiter did NOT intercept the request: it got
  // through to the real authorization layer.
  const dl = await request('GET', '/api/certificates/c-1/download');
  check('download reaches its authorization check rather than being rate limited',
    dl.status !== 429, 'status=' + dl.status);
  check('  ...and that check is requireAuth returning 401 without a token',
    dl.status === 401, 'status=' + dl.status);
  s2.close();

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
