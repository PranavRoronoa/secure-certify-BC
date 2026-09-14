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
 * B14 validation harness.
 *
 * B14 is a secret-exposure finding whose primary remediation is external
 * (rotate/delete the Supabase project). What is testable here is the repo-side
 * half: the dead credentials are gone from the working tree, nothing depended
 * on them, JWT_SECRET still loads, and the build cannot re-inline them.
 *
 * The exposed identifiers are referenced only by the fragments below, never
 * reproduced in full, so this file does not itself become a copy of the leak.
 */
import fs from 'fs';
import path from 'path';
import { execFileSync } from 'child_process';

const PROJECT = __dirname;
const SERVER = path.join(PROJECT, 'backend');

// Distinctive fragments of the exposed values, enough to detect a reappearance
// without restating the credential.
const PROJECT_REF = 'kepcmlijxtp';
const KEY_PREFIX = 'eyJhbGciOiJ';
const SUPABASE_VAR = 'VITE_SUPABASE_';

let pass = 0, fail = 0;
function check(name, cond, detail) {
  if (cond) { pass++; console.log('  PASS  ' + name); }
  else { fail++; console.log('  FAIL  ' + name + (detail ? '\n          ' + detail : '')); }
}

function walk(dir, skip = new Set(['node_modules', '.git', 'dist'])) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (skip.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walk(full, skip));
    else out.push(full);
  }
  return out;
}

(async () => {
  // ============ 1. the dead credentials are gone from .env =============
  console.log('\n=== B14a. Dead Supabase config removed from the working .env ===');
  const envPath = path.join(PROJECT, '.env');
  const env = fs.readFileSync(envPath, 'utf-8');

  check('.env no longer defines any VITE_SUPABASE_* variable',
    !env.includes(SUPABASE_VAR), 'still present');
  check('  ...the project ref is gone', !env.includes(PROJECT_REF));
  check('  ...the publishable key is gone', !env.includes(KEY_PREFIX));

  // ============ 2. JWT_SECRET survived intact =========================
  console.log('\n=== B14b. JWT_SECRET is untouched and still loads ===');
  check('.env still defines JWT_SECRET', /^JWT_SECRET=/m.test(env));

  // Load it exactly the way the server does, in a clean process so an ambient
  // JWT_SECRET in this shell cannot mask a broken .env.
  const probe = path.join(PROJECT, 'b14_env_probe.cjs');
  fs.writeFileSync(probe, [
    "delete process.env.JWT_SECRET;",
    "const { loadEnvFile } = require('./backend/env.cjs');",
    'loadEnvFile();',
    "console.log(JSON.stringify({",
    "  hasSecret: typeof process.env.JWT_SECRET === 'string' && process.env.JWT_SECRET.length > 0,",
    "  secretLen: (process.env.JWT_SECRET || '').length,",
    "  supabaseVars: Object.keys(process.env).filter((k) => k.startsWith('VITE_SUPABASE')),",
    '}));',
  ].join('\n'));
  const loaded = JSON.parse(execFileSync(process.execPath, [probe], { cwd: PROJECT, encoding: 'utf-8' }).trim());
  fs.unlinkSync(probe);

  check('env.cjs still loads JWT_SECRET from .env', loaded.hasSecret === true, JSON.stringify(loaded));
  check('  ...and it is a non-trivial value', loaded.secretLen >= 32, 'length=' + loaded.secretLen);
  check('  ...no VITE_SUPABASE_* variable is loaded any more',
    loaded.supabaseVars.length === 0, JSON.stringify(loaded.supabaseVars));

  // auth.cjs exits the process when JWT_SECRET is missing, so booting it is a
  // direct check that the removal did not break authentication startup.
  const authProbe = path.join(PROJECT, 'b14_auth_probe.cjs');
  fs.writeFileSync(authProbe, [
    "delete process.env.JWT_SECRET;",
    "const path = require('path');",
    "const Module = require('module');",
    "const full = path.join(__dirname, 'backend', 'db.cjs');",
    'const m = new Module(full); m.filename = full; m.loaded = true;',
    'm.exports = { query: async () => [], run: async () => ({}), generateUniqueUserCode: async () => "x", generateUniqueQrToken: async () => "x" };',
    'require.cache[full] = m;',
    "const auth = require('./backend/auth.cjs');",
    "console.log(JSON.stringify({ booted: true, hasSecret: typeof auth.JWT_SECRET === 'string' && auth.JWT_SECRET.length > 0 }));",
  ].join('\n'));
  const authOut = JSON.parse(execFileSync(process.execPath, [authProbe], { cwd: PROJECT, encoding: 'utf-8' }).trim());
  fs.unlinkSync(authProbe);
  check('auth.cjs still boots (it exits(1) without JWT_SECRET)', authOut.booted === true);
  check('  ...with a usable signing secret', authOut.hasSecret === true);

  // ============ 3. nothing in the codebase wanted them =================
  console.log('\n=== B14c. Nothing in the codebase reads Supabase config ===');
  const files = walk(PROJECT).filter((f) => /\.(ts|tsx|js|jsx|cjs|mjs|html|json)$/.test(f));
  const readers = files.filter((f) => {
    if (path.basename(f) === path.basename(__filename)) return false;
    const src = fs.readFileSync(f, 'utf-8');
    return src.includes(SUPABASE_VAR) || src.includes('import.meta.env');
  });
  check('no source file references VITE_SUPABASE_* or import.meta.env',
    readers.length === 0, readers.map((f) => path.relative(PROJECT, f)).join(', '));

  const leaks = files.filter((f) => {
    if (path.basename(f) === path.basename(__filename)) return false;
    return fs.readFileSync(f, 'utf-8').includes(PROJECT_REF);
  });
  check('the project ref appears in no source file',
    leaks.length === 0, leaks.map((f) => path.relative(PROJECT, f)).join(', '));

  // ============ 4. the build cannot re-inline them =====================
  console.log('\n=== B14d. The built bundle carries no Supabase credential ===');
  const dist = path.join(PROJECT, 'dist');
  if (fs.existsSync(dist)) {
    const built = walk(dist, new Set());
    const withRef = built.filter((f) => fs.readFileSync(f, 'utf-8').includes(PROJECT_REF));
    const withKey = built.filter((f) => fs.readFileSync(f, 'utf-8').includes(KEY_PREFIX));
    check('no built asset contains the project ref', withRef.length === 0,
      withRef.map((f) => path.relative(PROJECT, f)).join(', '));
    check('no built asset contains a JWT-shaped key', withKey.length === 0,
      withKey.map((f) => path.relative(PROJECT, f)).join(', '));
    const withSecret = built.filter((f) => fs.readFileSync(f, 'utf-8').includes(process.env.JWT_SECRET || ' nope'));
    check('no built asset contains JWT_SECRET', withSecret.length === 0,
      withSecret.map((f) => path.relative(PROJECT, f)).join(', '));
  } else {
    check('dist/ present to inspect', false, 'run npm run build first');
  }

  // ============ 5. recurrence guards ===================================
  console.log('\n=== B14e. Recurrence guards ===');
  const gi = fs.readFileSync(path.join(PROJECT, '.gitignore'), 'utf-8');
  check('.gitignore excludes .env', /^\.env$/m.test(gi));

  const tracked = execFileSync('git', ['ls-files'], { cwd: PROJECT, encoding: 'utf-8' }).split('\n');
  check('.env is not tracked in the local repository',
    !tracked.some((f) => f === '.env' || f.endsWith('/.env')),
    tracked.filter((f) => f.includes('.env')).join(', '));

  // The exposure itself is historical and cannot be closed from the working
  // tree; asserted here so the report's claim is checked, not assumed.
  const inHistory = execFileSync('git', ['log', '--all', '--oneline', '--', '.env', 'secure-certify-main/.env'],
    { cwd: PROJECT, encoding: 'utf-8' }).trim();
  check('the exposure is still present in git history (external fix required)',
    inHistory.length > 0, '(none found - unexpected)');
  console.log('          history entries: ' + inHistory.split('\n').length);

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  process.exit(fail === 0 ? 0 : 1);
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
