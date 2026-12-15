#!/usr/bin/env node
/*
 * Disaster recovery: the master key was lost. Opens each signing seed with the
 * offline ML-KEM secret key and re-encrypts it under the current master key.
 *
 *   1. node server/scripts/securityInit.js        (creates a new master key)
 *   2. node server/scripts/recoverSigningKeys.js <path to recovery-secret.key>
 */
import fs from 'fs';
import mongoose from 'mongoose';
import { ready } from '../db.js';
import { IssuerKey } from '../models/index.js';
import { openRecovery, wrapSeed } from '../services/security/keyVault.js';

const file = process.argv[2];
if (!file) {
  console.error('Usage: node server/scripts/recoverSigningKeys.js <recovery-secret.key>');
  process.exit(1);
}
const secretKey = Buffer.from(fs.readFileSync(file, 'utf-8').trim(), 'base64');

await ready;
let restored = 0;
let skipped = 0;
for (const key of await IssuerKey.find().lean()) {
  if (!key.recovery) {
    skipped += 1;
    continue;
  }
  const seed = openRecovery(key.recovery, secretKey, key.issuer_user_id, key.key_version);
  await IssuerKey.updateOne({ id: key.id }, { $set: { wrapped_seed: wrapSeed(seed, key.issuer_user_id, key.key_version) } });
  seed.fill(0);
  restored += 1;
}
secretKey.fill(0);
console.log(`Restored ${restored} signing key(s); ${skipped} had no recovery copy.`);
await mongoose.disconnect();
