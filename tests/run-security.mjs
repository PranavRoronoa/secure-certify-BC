#!/usr/bin/env node
/*
 * SecureCertify — security regression runner.
 *
 * Executes the B1-B15 suites in tests/security/ and aggregates their results.
 *
 * Each suite runs in its OWN child process, deliberately. They are not
 * independent in-process: several stub modules into require.cache, one freezes
 * Math.random, and one boots a copy of the server. Sharing a process would let
 * them contaminate each other and the pass counts would stop meaning anything.
 *
 * Suites that need a writable sandbox (they copy server/ and database.sqlite
 * somewhere disposable) read a directory from an env var. The runner creates
 * one temporary directory per run under the OS temp dir and removes it
 * afterwards, so nothing is written inside the repository.
 *
 * None of these suites write to the live database. Several assert that
 * explicitly, comparing database.sqlite byte-for-byte before and after.
 *
 * Usage:  npm test
 *         node tests/run-security.mjs           (all suites)
 *         node tests/run-security.mjs b1 b15    (only the named suites)
 */
import fs from 'fs';
import os from 'os';
import path from 'path';
import { spawnSync } from 'child_process';

const TESTS_DIR = import.meta.dirname;
const PROJECT_ROOT = path.resolve(TESTS_DIR, '..');
const SECURITY_DIR = path.join(TESTS_DIR, 'security');

// Order mirrors the audit findings B1-B15 so a failure reads as "B7 broke",
// not "suite 7 of 15 broke".
const SUITES = [
  ['b1', 'b1_validate.mjs', 'Column allowlist — qr_token withheld from view-only interviewers'],
  ['b2', 'b2_validate.mjs', 'Revoked certificates cannot be downloaded'],
  ['b3', 'b3_validate.mjs', 'Access-request approval grants View+Verify only'],
  ['b45', 'b45_validate.mjs', 'Password policy + email normalization'],
  ['b5idx', 'b5idx_validate.mjs', 'Case-insensitive email uniqueness index'],
  ['b6', 'b6_validate.mjs', 'student_uid uniqueness migration is fail-closed'],
  ['b7', 'b7_validate.mjs', 'Role updates require scope and a valid value'],
  ['b8', 'b8_validate.mjs', 'CORS restricted to an exact-match allowlist'],
  ['b9', 'b9_validate.mjs', 'Rate limiting + OCR timeout'],
  ['b10', 'b10_validate.mjs', 'Access-request duplicate/self/target guards'],
  ['b11', 'b11_validate.mjs', 'One live grant per pair + certificate status validation'],
  ['b12', 'b12_validate.mjs', 'Identifiers use the CSPRNG, not Math.random'],
  ['b13', 'b13_validate.mjs', 'Logout survives restart and is bounded'],
  ['b14', 'b14_validate.mjs', 'No Supabase credentials in the working tree'],
  ['b15', 'b15_validate.mjs', 'Public verification withholds SHA-256'],
  // Phase 3A. Not a B-numbered audit finding: it guards the advisory ML layer
  // that was integrated after the B1-B15 hardening, so it keeps its own name.
  ['ml', 'ml_inference_validate.mjs', 'ML inference is advisory, bounded and non-authoritative'],
  // Phase 4C. Live-chain assertions SKIP (and say so) when no Hardhat node is
  // running, so npm test stays green on a machine without one.
  ['chain', 'chain_adapter_validate.mjs', 'Blockchain adapter defaults to the local ledger and never downgrades silently'],
  ['chainlife', 'chain_lifecycle_validate.mjs', 'Certificate lifecycle mirrors to chain database-first, drift reported'],
  // Phase 4E. Runs a mock Kubo API on loopback so the real HTTP path is
  // exercised without an IPFS node and without touching public infrastructure.
  ['ipfs', 'ipfs_storage_validate.mjs', 'IPFS publication is opt-in, authorized, consented and never automatic'],
  // Phase 4F. The end-to-end suite: real routes, real JWTs, real SHA-256, a
  // live Hardhat chain and a loopback mock Kubo. Chain assertions SKIP when no
  // node is running, so this stays green without one.
  ['e2e', 'e2e_lifecycle_validate.mjs', 'Full lifecycle: issue, anchor, publish, verify, revoke, supersede'],
  // Phase 5A. The audit suite: an authorization matrix over every certificate
  // route crossed with every kind of actor, plus the provider/student/
  // interviewer/public workflows and the AI/chain/IPFS invariants.
  ['audit', 'workflow_audit_validate.mjs', 'Workflow audit: route x actor authorization matrix and lifecycle invariants'],
  // Phase 5B. What happens when a dependency does not work: mistyped config, a
  // dead RPC endpoint, a rejected transaction, an IPFS node that refuses, a
  // model process that crashes. Asserts stable outcomes and a clean error
  // surface rather than happy-path behaviour.
  ['failure', 'failure_hardening_validate.mjs', 'Failure handling: stable errors, no leaks, no false MATCH, no silent fallback'],
  // Phase 6C. The only suite that renders a React component: it compiles the
  // advisory panel in memory with esbuild (a vite dependency already present)
  // and asserts what a reviewer actually reads, against the real summariser
  // output rather than a hand-written copy of it.
  ['aiui', 'ai_advisory_ui_validate.mjs', 'AI advisory UI: advisory-only, missing is not zero, no model internals'],
  // Phase 6C D4. Same technique as the suite above: the real publish client
  // and the real consent panel, compiled in memory, driven against the
  // response bodies server/certificateAccess.mjs actually writes. No network
  // call leaves the process and no IPFS node is contacted.
  ['ipfsui', 'ipfs_publish_ui_validate.mjs', 'IPFS publish UI: explicit consent, confirmed CID only, no infrastructure detail'],
  // Phase 6C D5. The same technique once more, over the supersession UI: the
  // real client and the real panel compiled in memory and driven against the
  // response bodies the existing supersede route actually writes. No chain is
  // contacted and no transaction is sent.
  ['supersedeui', 'supersede_ui_validate.mjs', 'Supersession UI: authorized roles only, no self-supersession, confirmed state only'],
  // Phase 6C D6. The same technique over the blockchain reconcile/retry UI:
  // the real client and the real panel compiled in memory and driven against
  // every outcome server/chainAdapter.mjs reconcileRevocation() can report,
  // plus the retry payloads certificateChainSync.mjs writes. No chain is
  // contacted and no transaction is sent.
  ['reconcileui', 'reconcile_ui_validate.mjs', 'Reconcile UI: authorized roles only, backend-confirmed sync only, no chain internals'],
  // Phase 6C D7. The interviewer Download UX fix: hides the Download action
  // for a view-only interviewer instead of showing a control that would only
  // ever 403. Asserts the page-level gate, exercises canDownload()'s real
  // extracted expression across every actor/permission case, and confirms the
  // backend download route's authorization is byte-for-byte unchanged.
  ['d7dl', 'd7_download_ux_validate.mjs', 'Download UX: view-only interviewer never sees an enabled Download action'],
  // AI-assisted upload verification. Pure matching/verdict logic and the
  // extraction bridge's advisory-only contract, all in-process — no server,
  // MongoDB, Python or network — so it stays green anywhere.
  ['aiverify', 'ai_upload_verification_validate.mjs', 'AI upload verification: AI extracts only; records + SHA-256 + ledger + lifecycle decide'],
];

// Suites that copy the server and/or database somewhere disposable. Each reads
// its directory from its own env var (they were written independently).
const SCRATCH_VARS = ['B5_SCRATCH', 'B6_SCRATCH', 'B11_SCRATCH', 'B12_SCRATCH', 'B13_SCRATCH'];

const filter = process.argv.slice(2).filter((a) => !a.startsWith('-'));
const selected = filter.length
  ? SUITES.filter(([id]) => filter.includes(id))
  : SUITES;

if (!selected.length) {
  console.error(`No suite matched: ${filter.join(', ')}`);
  console.error(`Available: ${SUITES.map(([id]) => id).join(', ')}`);
  process.exit(2);
}

const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'securecertify-tests-'));

const env = { ...process.env };
for (const v of SCRATCH_VARS) env[v] = scratch;
// Two suites sign tokens. They already default this themselves; setting it
// here keeps the run deterministic and independent of the developer's shell.
// It never reaches .env and never touches the real signing secret.
env.JWT_SECRET = env.JWT_SECRET || 'securecertify-test-runner-secret';

console.log('SecureCertify — security regression suite');
console.log(`  project : ${PROJECT_ROOT}`);
console.log(`  suites  : ${selected.length}`);
console.log(`  scratch : ${scratch}`);
console.log('');

let totalPassed = 0;
let totalFailed = 0;
const failedSuites = [];
const started = Date.now();

for (const [id, file, description] of selected) {
  const suitePath = path.join(SECURITY_DIR, file);
  if (!fs.existsSync(suitePath)) {
    console.log(`  MISSING  ${id.padEnd(6)} ${file}`);
    failedSuites.push({ id, reason: 'file not found' });
    totalFailed++;
    continue;
  }

  const run = spawnSync(process.execPath, [suitePath], {
    cwd: PROJECT_ROOT,
    env,
    encoding: 'utf-8',
    maxBuffer: 32 * 1024 * 1024,
  });

  const output = `${run.stdout || ''}${run.stderr || ''}`;
  // Every suite prints a single "N passed, M failed" summary line.
  const summary = output.match(/(\d+) passed, (\d+) failed/);
  const passed = summary ? Number(summary[1]) : 0;
  const failed = summary ? Number(summary[2]) : 0;

  totalPassed += passed;
  totalFailed += failed;

  const ok = run.status === 0 && failed === 0 && summary;
  if (!ok) {
    failedSuites.push({
      id,
      reason: summary ? `${failed} assertion(s) failed` : `exit ${run.status}, no summary line`,
      output,
    });
  }

  console.log(
    `  ${ok ? 'PASS' : 'FAIL'}  ${id.padEnd(6)} ${String(passed).padStart(3)} passed` +
      `${failed ? `, ${failed} failed` : '           '}  ${description}`
  );
}

// Clean up the sandbox copies. Never touches anything in the repository.
try {
  fs.rmSync(scratch, { recursive: true, force: true });
} catch (err) {
  console.log(`\n  note: could not remove scratch dir ${scratch}: ${err.message}`);
}

const seconds = ((Date.now() - started) / 1000).toFixed(1);
console.log('');
console.log('  ' + '-'.repeat(58));
console.log(`  ${totalPassed} assertions passed, ${totalFailed} failed` +
  `  across ${selected.length} suites in ${seconds}s`);
console.log('  ' + '-'.repeat(58));

if (failedSuites.length) {
  console.log('\nFAILURES\n');
  for (const f of failedSuites) {
    console.log(`  [${f.id}] ${f.reason}`);
    if (f.output) {
      const lines = f.output.split(/\r?\n/).filter((l) => /FAIL|Error|error:/i.test(l));
      for (const l of lines.slice(0, 12)) console.log(`      ${l.trim()}`);
    }
  }
  console.log('');
  process.exit(1);
}

process.exit(0);
