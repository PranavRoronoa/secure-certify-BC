#!/usr/bin/env node
/*
 * One-off repair: drop Mongo indexes whose name collides with an index the
 * current Mongoose schema declares, but whose options differ.
 *
 * MongoDB requires index names to be unique within a collection, and Mongoose
 * auto-generates the name from the key ("registration_number_1"). So a database
 * created by an older schema that had a plain, non-unique index on a key which
 * is now declared `unique`/`sparse` cannot be upgraded: Model.init() fails with
 * "An existing index has the same name as the requested index" and the server
 * will not start.
 *
 * This drops ONLY indexes that conflict by name, and only after reporting
 * exactly what it would remove. Indexes the schema no longer declares are left
 * untouched — removing those is a different, riskier decision.
 *
 * Usage: node scripts/fixIndexConflicts.js <mongodb-uri> [--apply]
 */
import mongoose from 'mongoose';

const uri = process.argv[2];
const apply = process.argv.includes('--apply');

if (!uri) {
  console.error('Usage: node scripts/fixIndexConflicts.js <mongodb-uri> [--apply]');
  process.exit(1);
}

// Declared options that must match for two indexes to be interchangeable.
const RELEVANT = ['unique', 'sparse', 'partialFilterExpression', 'expireAfterSeconds', 'collation'];

const sameOptions = (a, b) => RELEVANT.every((k) => JSON.stringify(a?.[k]) === JSON.stringify(b?.[k]));

const { Certificate, AccessRequest, CertificateAccessGrant, CertificateBlockchainLedger, CertificateTrackingEvent, User, Profile, UserRole } =
  await import('../server/models/index.js');

const MODELS = [User, Profile, UserRole, Certificate, AccessRequest, CertificateAccessGrant, CertificateBlockchainLedger, CertificateTrackingEvent];

await mongoose.connect(uri, { serverSelectionTimeoutMS: 8000 });
const db = mongoose.connection.db;
console.log(`Connected. ${apply ? 'APPLYING' : 'DRY RUN — pass --apply to drop'}\n`);

let dropped = 0;
let conflicts = 0;
let kept = 0;

for (const Model of MODELS) {
  const collection = Model.collection.collectionName;
  const existing = await db.collection(collection).indexes().catch(() => []);
  const existingByName = new Map(existing.map((ix) => [ix.name, ix]));

  for (const [fields, options] of Model.schema.indexes()) {
    const wantedName = options.name || Object.entries(fields).map(([k, v]) => `${k}_${v}`).join('_');
    const current = existingByName.get(wantedName);
    if (!current) continue;

    const keyMatches = JSON.stringify(current.key) === JSON.stringify(fields);
    if (keyMatches && sameOptions(current, options)) {
      kept += 1;
      continue;
    }

    console.log(`  ${collection}.${wantedName}`);
    console.log(`    current : ${JSON.stringify(current.key)} unique=${!!current.unique} sparse=${!!current.sparse}`);
    console.log(`    declared: ${JSON.stringify(fields)} unique=${!!options.unique} sparse=${!!options.sparse}`);
    conflicts += 1;
    if (apply) {
      await db.collection(collection).dropIndex(wantedName);
      console.log('    -> dropped; the model recreates it on next start');
      dropped += 1;
    }
  }
}

console.log(`\nmatching indexes left alone: ${kept}`);
console.log(apply ? `indexes dropped: ${dropped}` : `indexes that would be dropped: ${conflicts}`);

await mongoose.disconnect();
process.exit(0);
