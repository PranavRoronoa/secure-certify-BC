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
 * B8 validation harness.
 *
 * Mounts the REAL cors options from server/corsOptions.cjs on a throwaway
 * express app bound to an ephemeral port, and makes real HTTP requests —
 * including a real OPTIONS preflight — asserting on the actual response
 * headers a browser would see. Requiring corsOptions.cjs has no side effects:
 * it does not open the database or start a server.
 *
 * It also asserts statically that server/index.cjs actually uses the policy,
 * so these tests cannot pass while the server still calls bare cors().
 */
import fs from 'fs';
import path from 'path';
import http from 'http';
import { execFileSync } from 'child_process';
import express from 'express';
import cors from 'cors';

const SERVER = path.resolve(__dirname, 'backend');
const { corsOptions, ALLOWED_ORIGINS, isAllowedOrigin } = await import(path.join(SERVER, 'corsOptions.cjs'));

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

// --- throwaway app using the real policy ---------------------------------
const app = express();
app.use(cors(corsOptions));
app.get('/api/ping', (req, res) => res.json({ ok: true }));
app.post('/api/query', (req, res) => res.json({ ok: true }));

function request({ method = 'GET', pathname = '/api/ping', origin, extraHeaders = {} }, port) {
  return new Promise((resolve, reject) => {
    const headers = { ...extraHeaders };
    if (origin) headers.Origin = origin;
    const req = http.request({ host: '127.0.0.1', port, method, path: pathname, headers }, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
    });
    req.on('error', reject);
    req.end();
  });
}

(async () => {
  const server = await new Promise((resolve) => {
    const s = app.listen(0, '127.0.0.1', () => resolve(s));
  });
  const port = server.address().port;

  // ---- the vulnerability: wildcard is gone -----------------------------
  console.log('\n=== B8. Wildcard Access-Control-Allow-Origin is GONE ===');
  let r = await request({ origin: 'https://evil.example.com' }, port);
  check('hostile origin gets NO Access-Control-Allow-Origin',
    r.headers['access-control-allow-origin'] === undefined,
    'acao=' + r.headers['access-control-allow-origin']);
  check('  ...and specifically never "*"',
    r.headers['access-control-allow-origin'] !== '*');

  for (const bad of [
    'http://evil.com',
    'https://localhost:8080',                 // wrong scheme
    'http://localhost:8081',                  // wrong port
    'http://localhost',                       // no port
    'http://localhost:8080.evil.com',         // suffix trick
    'http://evil.com/http://localhost:8080',  // path trick
    'http://xlocalhost:8080',
    'null',
  ]) {
    r = await request({ origin: bad }, port);
    check(`origin "${bad}" refused`, r.headers['access-control-allow-origin'] === undefined,
      'acao=' + r.headers['access-control-allow-origin']);
  }

  // ---- allowed origins still work --------------------------------------
  console.log('\n=== Allowed origins still work (frontend keeps functioning) ===');
  for (const good of ALLOWED_ORIGINS) {
    r = await request({ origin: good }, port);
    check(`origin "${good}" allowed and echoed back`,
      r.headers['access-control-allow-origin'] === good,
      'acao=' + r.headers['access-control-allow-origin']);
  }
  check('the real Vite dev origin is allowed', isAllowedOrigin('http://localhost:8080'));

  // ---- preflight -------------------------------------------------------
  console.log('\n=== Preflight (OPTIONS) behaves correctly ===');
  r = await request({
    method: 'OPTIONS', pathname: '/api/query', origin: 'http://localhost:8080',
    extraHeaders: { 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'authorization,content-type' },
  }, port);
  check('allowed origin preflight succeeds', r.status === 204 || r.status === 200, 'status=' + r.status);
  check('  ...echoes the origin', r.headers['access-control-allow-origin'] === 'http://localhost:8080');
  check('  ...permits the Authorization header',
    /authorization/i.test(r.headers['access-control-allow-headers'] || ''),
    r.headers['access-control-allow-headers']);
  check('  ...permits POST',
    /POST/i.test(r.headers['access-control-allow-methods'] || ''),
    r.headers['access-control-allow-methods']);

  r = await request({
    method: 'OPTIONS', pathname: '/api/query', origin: 'https://evil.example.com',
    extraHeaders: { 'Access-Control-Request-Method': 'POST', 'Access-Control-Request-Headers': 'authorization' },
  }, port);
  check('hostile preflight gets no allow-origin',
    r.headers['access-control-allow-origin'] === undefined,
    'acao=' + r.headers['access-control-allow-origin']);

  // ---- non-browser clients unaffected ----------------------------------
  console.log('\n=== Non-browser clients (no Origin header) still work ===');
  r = await request({}, port);
  check('request with no Origin succeeds', r.status === 200, 'status=' + r.status);
  check('  ...and returns the real body', JSON.parse(r.body).ok === true, r.body);
  r = await request({ method: 'POST', pathname: '/api/query' }, port);
  check('POST with no Origin succeeds (curl / scripts)', r.status === 200, 'status=' + r.status);

  // ---- correctness details ---------------------------------------------
  console.log('\n=== Policy details ===');
  r = await request({ origin: 'http://localhost:8080' }, port);
  check('Vary: Origin is set (cache correctness)',
    /origin/i.test(r.headers.vary || ''), 'vary=' + r.headers.vary);
  check('Access-Control-Allow-Credentials is NOT sent (Bearer auth, no cookies)',
    r.headers['access-control-allow-credentials'] === undefined,
    r.headers['access-control-allow-credentials']);
  check('a refused origin still gets a normal response, not a 500',
    (await request({ origin: 'http://evil.com' }, port)).status === 200);

  server.close();

  // ---- the server actually uses this policy ----------------------------
  console.log('\n=== server/index.cjs actually applies the policy ===');
  const indexSrc = fs.readFileSync(path.join(SERVER, 'index.cjs'), 'utf-8');
  check('index.cjs no longer calls bare cors()', !/app\.use\(cors\(\)\)/.test(indexSrc));
  check('index.cjs applies cors(corsOptions)', /app\.use\(cors\(corsOptions\)\)/.test(indexSrc));
  check('index.cjs imports the policy module', /require\('\.\/corsOptions\.cjs'\)/.test(indexSrc));

  // ---- env override -----------------------------------------------------
  console.log('\n=== CORS_ALLOWED_ORIGINS override ===');
  const probe = [
    "const { ALLOWED_ORIGINS, isAllowedOrigin } = require('./backend/corsOptions.cjs');",
    'console.log(JSON.stringify({ list: ALLOWED_ORIGINS, ok: isAllowedOrigin("https://certs.example.edu"), def: isAllowedOrigin("http://localhost:8080") }));',
  ].join('\n');
  const probePath = path.join(__dirname, 'b8_env_probe.cjs');
  fs.writeFileSync(probePath, probe);
  const out = JSON.parse(execFileSync(process.execPath, [probePath], {
    cwd: __dirname,
    env: { ...process.env, CORS_ALLOWED_ORIGINS: 'https://certs.example.edu, https://admin.example.edu' },
    encoding: 'utf-8',
  }));
  fs.unlinkSync(probePath);
  check('env override replaces the defaults',
    JSON.stringify(out.list) === JSON.stringify(['https://certs.example.edu', 'https://admin.example.edu']),
    JSON.stringify(out.list));
  check('  ...configured origin is allowed', out.ok === true);
  check('  ...and the dev default is no longer allowed', out.def === false);

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
