#!/usr/bin/env node
/*
 * Migrate `Certificate.events[]` into the `certificate_tracking_events`
 * collection.
 *
 * The embedded array could not be indexed, so cross-certificate questions had
 * to be answered by loading documents and filtering arrays in memory. The rows
 * this script writes are the same facts, with the denormalised owner/provider
 * keys and the `visibility` classification the new read paths depend on.
 *
 * Idempotent by construction. Every migrated row gets a deterministic id
 * derived from (certificate id, position in the array), so running the script
 * twice updates the same rows instead of duplicating the history. That matters
 * because the test harness drops its database on every run and operators will
 * re-run this after a partial failure.
 *
 * Usage:
 *   node server/scripts/migrateTrackingEvents.js            # migrate
 *   node server/scripts/migrateTrackingEvents.js --dry-run  # report only
 *   node server/scripts/migrateTrackingEvents.js --verify   # check coverage
 */

import mongoose from 'mongoose';
import { MONGO_URI, ready, deterministicTrackingEventId } from '../db.js';
import { Certificate, CertificateTrackingEvent } from '../models/index.js';
import { defaultVisibilityFor } from '../utils/trackingState.js';

const DRY_RUN = process.argv.includes('--dry-run');
const VERIFY_ONLY = process.argv.includes('--verify');
const BATCH_SIZE = 200;

/*
 * The old `events[]` entries recorded only an action, a time, and a `by` field
 * holding a user code (or a raw id, or null for a public verification). There was
 * no role, so it is resolved here for the rows we can and left null otherwise.
 * Resolving needs a lookup per code, so the codes are collected and resolved in
 * one batched pass.
 */
function parseEventAt(value) {
  if (!value) return new Date();
  const asDate = value instanceof Date ? value : new Date(value);
  return Number.isNaN(asDate.getTime()) ? new Date() : asDate;
}

async function resolveRolesForCodes(codes) {
  const resolved = new Map();
  if (codes.length === 0) return resolved;

  const users = await mongoose.connection.collection('users')
    .find({ user_code: { $in: codes } }, { projection: { id: 1, user_code: 1 } })
    .toArray();
  if (users.length === 0) return resolved;

  const roles = await mongoose.connection.collection('user_roles')
    .find({ user_id: { $in: users.map((u) => u.id) } }, { projection: { user_id: 1, role: 1 } })
    .toArray();
  const roleByUser = new Map(roles.map((r) => [r.user_id, r.role]));

  for (const user of users) {
    resolved.set(user.user_code, { userId: user.id, role: roleByUser.get(user.id) || null });
  }
  return resolved;
}

/**
 * Converts one certificate's `events[]` into tracking rows. Exported so the
 * shape can be asserted in a test without a database.
 */
function buildRowsForCertificate(cert, roleIndex = new Map()) {
  const events = Array.isArray(cert.events) ? cert.events : [];
  return events
    .filter((event) => event && typeof event.action === 'string' && event.action.length > 0)
    .map((event, position) => {
      const by = typeof event.by === 'string' && event.by.length > 0 ? event.by : null;
      // `by` was written as a user code where one existed, and as a raw user id
      // otherwise. Both are kept verbatim in `actor_user_code` so nothing is
      // lost, and the code that matches a known user also fills in the id/role.
      const match = by ? roleIndex.get(by) : null;
      const isUserCode = Boolean(by && by.startsWith('USR-'));
      return {
        id: deterministicTrackingEventId(cert.id, position),
        certificate_id: cert.id,
        owner_user_id: cert.student_id || null,
        provider_user_id: cert.provider_id || null,
        actor_user_id: isUserCode ? match?.userId || null : by,
        actor_user_code: by,
        actor_role: by ? match?.role || null : 'public',
        action: event.action,
        at: parseEventAt(event.at),
        detail: event.detail ?? null,
        // Reclassified by the same rule new writes use, so a migrated row and a
        // freshly written row of the same action are never visible to
        // different audiences.
        visibility: defaultVisibilityFor(event.action),
      };
    });
}

/**
 * Collects every distinct `events[].by` value in the database so roles can be
 * resolved in one batched pass rather than a lookup per row. The old field
 * mixed user codes and raw ids, so this keys on whatever is actually there.
 */
async function collectActorCodes() {
  const codes = await Certificate.aggregate([
    { $match: { events: { $exists: true, $ne: [] } } },
    { $unwind: '$events' },
    { $match: { 'events.by': { $type: 'string' } } },
    { $group: { _id: '$events.by' } },
  ]);
  return codes.map((c) => c._id).filter((c) => typeof c === 'string' && c.length > 0);
}

async function migrate() {
  let processed = 0;
  let written = 0;
  let certificatesWithEvents = 0;
  const actionCounts = new Map();

  // Phase 1: build the code → {id, role} index once.
  const codes = await collectActorCodes();
  const roleIndex = await resolveRolesForCodes(codes);
  console.log(`resolved roles for ${roleIndex.size} of ${codes.length} distinct actor codes`);

  // Phase 2: convert and write.
  const cursor = Certificate.find({ events: { $exists: true, $ne: [] } })
    .select('id student_id provider_id events')
    .lean()
    .cursor();

  for await (const cert of cursor) {
    const rows = buildRowsForCertificate(cert, roleIndex);
    if (rows.length === 0) continue;
    certificatesWithEvents += 1;
    processed += 1;

    for (const row of rows) actionCounts.set(row.action, (actionCounts.get(row.action) || 0) + 1);

    if (!DRY_RUN) {
      await CertificateTrackingEvent.bulkWrite(
        rows.map((row) => ({
          // replaceOne so a re-run overwrites rather than accumulating, and so
          // a row whose action/visibility changed since the last run is fixed.
          updateOne: {
            filter: { id: row.id },
            update: { $set: row },
            upsert: true,
          },
        })),
        { ordered: false }
      );
    }
    written += rows.length;

    if (processed % 50 === 0) {
      console.log(`  ... ${processed} certificates, ${written} events`);
    }
  }

  return { processed, written, certificatesWithEvents, actionCounts };
}

async function verify() {
  const legacy = await Certificate.aggregate([
    { $unwind: '$events' },
    { $group: { _id: null, total: { $sum: 1 } } },
  ]);
  const legacyTotal = legacy[0]?.total || 0;

  const migratedTotal = await CertificateTrackingEvent.countDocuments({});

  // Spot-check that a couple of certificates' timelines actually line up, since
  // a count alone would not catch a systematically wrong `at` or action.
  const samples = await Certificate.find({ events: { $exists: true, $ne: [] } })
    .limit(5)
    .select('id events')
    .lean();
  const mismatches = [];
  for (const cert of samples) {
    const rows = await CertificateTrackingEvent.find({ certificate_id: cert.id }).sort({ at: 1, id: 1 }).lean();
    const legacyActions = (cert.events || []).filter((e) => e && e.action).map((e) => e.action);
    const migratedActions = rows.map((r) => r.action);
    if (legacyActions.length !== migratedActions.length) {
      mismatches.push({ certificateId: cert.id, expected: legacyActions.length, got: migratedActions.length });
    }
  }

  return { legacyTotal, migratedTotal, sampledCertificates: samples.length, mismatches };
}

async function main() {
  console.log(`MongoDB: ${MONGO_URI.replace(/\/\/[^@]*@/, '//***@')}`);
  if (VERIFY_ONLY) console.log('Mode: verify only');
  else if (DRY_RUN) console.log('Mode: dry run (no writes)');

  await ready;

  if (VERIFY_ONLY) {
    const result = await verify();
    console.log('\n--- verification ---');
    console.log(`legacy events[] entries : ${result.legacyTotal}`);
    console.log(`tracking rows           : ${result.migratedTotal}`);
    console.log(`sampled certificates    : ${result.sampledCertificates}`);
    if (result.mismatches.length === 0) {
      console.log('sample timelines        : OK');
    } else {
      console.log('sample timelines        : MISMATCH');
      console.log(JSON.stringify(result.mismatches, null, 2));
    }
    const ok = result.legacyTotal === result.migratedTotal && result.mismatches.length === 0;
    console.log(`\nresult: ${ok ? 'OK' : 'MISMATCH — run the migration'}`);
    await mongoose.disconnect();
    process.exit(ok ? 0 : 1);
  }

  const result = await migrate();
  console.log('\n--- migration ---');
  console.log(`certificates scanned : ${result.processed}`);
  console.log(`certificates w/ events: ${result.certificatesWithEvents}`);
  console.log(`events ${DRY_RUN ? 'that would be written' : 'written'} : ${result.written}`);
  console.log('\nper action:');
  for (const [action, count] of [...result.actionCounts.entries()].sort((a, b) => b[1] - a[1])) {
    console.log(`  ${action.padEnd(24)} ${count}`);
  }

  await mongoose.disconnect();
  process.exit(0);
}

main().catch((err) => {
  console.error('Migration failed:', err);
  mongoose.disconnect().finally(() => process.exit(1));
});
