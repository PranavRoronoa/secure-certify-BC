#!/usr/bin/env node
/*
 * Backfill Student UIDs on accounts created before they were issued
 * automatically.
 *
 * The server runs this itself on startup (see the bootstrap in server/index.js),
 * so in normal operation there is nothing left to do. This script exists for
 * the cases the automatic pass does not cover: inspecting a production database
 * before a deploy, re-running after a partial failure, or asserting coverage.
 *
 * It is additive by construction — a profile that already carries a UID in the
 * canonical shape is never selected, so it cannot renumber an account and
 * detach the certificates already issued against it. See services/studentUids.js
 * for the full set of invariants.
 *
 * Note that this script imports server/db.js for its connection and index
 * bootstrap, and db.js deliberately does NOT run the backfill itself. If it
 * did, the repair would happen at import time and --dry-run and --verify would
 * always report a clean database no matter what state it started in.
 *
 * Usage:
 *   node server/scripts/migrateStudentUids.js            # backfill
 *   node server/scripts/migrateStudentUids.js --dry-run  # report only
 *   node server/scripts/migrateStudentUids.js --verify   # assert full coverage
 *
 * Exit code is 0 on success, 1 on a failed write or (in --verify) a database
 * that still has gaps or duplicates, so it can gate a deploy.
 */

import mongoose from 'mongoose';
import { MONGO_URI, ready } from '../db.js';
import {
  backfillMissingStudentUids,
  auditStudentUidCoverage,
} from '../services/studentUids.js';

const DRY_RUN = process.argv.includes('--dry-run');
const VERIFY_ONLY = process.argv.includes('--verify');

async function main() {
  console.log(`MongoDB: ${MONGO_URI.replace(/\/\/[^@]*@/, '//***@')}`);
  if (VERIFY_ONLY) console.log('Mode: verify only');
  else if (DRY_RUN) console.log('Mode: dry run (no writes)');

  await ready;

  if (VERIFY_ONLY) {
    const audit = await auditStudentUidCoverage();
    console.log('\n--- coverage ---');
    console.log(`student accounts      : ${audit.totalStudents}`);
    console.log(`without a Student UID : ${audit.missing}`);
    console.log(`duplicate UIDs        : ${audit.duplicates.length}`);

    if (audit.missingIds.length > 0) {
      console.log('\naccounts still missing a UID:');
      for (const id of audit.missingIds) console.log(`  ${id}`);
    }
    for (const dup of audit.duplicates) {
      console.log(`\nDUPLICATE ${dup._id} shared by ${dup.ids.length} accounts:`);
      for (const id of dup.ids) console.log(`  ${id}`);
    }

    // A duplicate is the more serious of the two findings: the unique index
    // should make it impossible, so its presence means the index is missing
    // rather than failing (a database created before it existed, or one where
    // index creation is disabled). No backfill can repair that.
    const ok = audit.missing === 0 && audit.duplicates.length === 0;
    console.log(`\nresult: ${ok ? 'OK' : 'PROBLEMS FOUND'}`);
    await mongoose.disconnect();
    process.exit(ok ? 0 : 1);
  }

  const result = await backfillMissingStudentUids({ dryRun: DRY_RUN });
  console.log('\n--- backfill ---');
  console.log(`student accounts scanned : ${result.scanned}`);
  console.log(`UIDs ${DRY_RUN ? 'that would be assigned' : 'assigned'} : ${result.assigned}`);
  console.log(`failed                    : ${result.failed}`);
  for (const failure of result.failures) {
    console.log(`  ${failure.id}: ${failure.error}`);
  }

  await mongoose.disconnect();
  process.exit(result.failed > 0 ? 1 : 0);
}

main().catch((err) => {
  console.error('Backfill failed:', err);
  mongoose.disconnect().finally(() => process.exit(1));
});
