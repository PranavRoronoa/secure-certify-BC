#!/usr/bin/env node
/*
 * One-time setup for the Security Center.
 *
 *   node server/scripts/securityInit.js              create the master key file
 *   node server/scripts/securityInit.js --recovery <dir>
 *        also create an ML-KEM-768 recovery key pair in <dir> (move it offline)
 *
 * Existing files are never overwritten: replacing the master key would make
 * every stored signing key unreadable.
 */
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';
import { keyFilePath } from '../services/security/keyVault.js';

function writeSecret(file, contents) {
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, contents, { mode: 0o600, flag: 'wx' });
}

const master = keyFilePath();
if (process.env.PQC_MASTER_KEY) {
  console.log('PQC_MASTER_KEY is set in the environment; no key file needed.');
} else if (fs.existsSync(master)) {
  console.log(`Master key already present: ${master}`);
} else {
  writeSecret(master, `${crypto.randomBytes(32).toString('base64')}\n`);
  console.log(`Master key created: ${master}`);
  console.log('Back it up. Without it the stored signing keys cannot be used.');
}

const at = process.argv.indexOf('--recovery');
if (at !== -1) {
  const dir = path.resolve(process.argv[at + 1] || '');
  if (!process.argv[at + 1]) {
    console.error('Usage: --recovery <directory outside the project>');
    process.exit(1);
  }
  const { publicKey, secretKey } = ml_kem768.keygen();
  writeSecret(path.join(dir, 'recovery-secret.key'), `${Buffer.from(secretKey).toString('base64')}\n`);
  writeSecret(path.join(dir, 'recovery-public.key'), `${Buffer.from(publicKey).toString('base64')}\n`);
  console.log(`Recovery key pair written to ${dir}`);
  console.log('Move recovery-secret.key offline, then add to .env:');
  console.log(`PQC_RECOVERY_PUBLIC_KEY=${Buffer.from(publicKey).toString('base64')}`);
}
