import fs from 'fs';
import path from 'path';
import crypto from 'crypto';

const UPLOADS_ROOT = path.resolve(import.meta.dirname, '..', '..', 'uploads');
const PUBLIC_UPLOADS_PREFIX = 'http://localhost:3001/uploads/';

function resolveSafeFilePath(fileUrl) {
  if (typeof fileUrl !== 'string' || !fileUrl.startsWith(PUBLIC_UPLOADS_PREFIX)) return null;
  const relative = fileUrl.slice(PUBLIC_UPLOADS_PREFIX.length);
  if (!relative || relative.includes('..') || relative.includes('\0')) return null;

  const resolved = path.resolve(UPLOADS_ROOT, relative);
  if (resolved !== UPLOADS_ROOT && !resolved.startsWith(UPLOADS_ROOT + path.sep)) return null;
  return resolved;
}

function computeFileHash(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('error', reject);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

async function computeIntegrityResult(cert) {
  if (!cert.sha256_hash) {
    return { result: 'NO_FINGERPRINT', storedHash: null, computedHash: null };
  }

  const filePath = resolveSafeFilePath(cert.file_url);
  if (!filePath || !fs.existsSync(filePath)) {
    return { result: 'FILE_MISSING', storedHash: cert.sha256_hash, computedHash: null };
  }

  let computedHash;
  try {
    computedHash = await computeFileHash(filePath);
  } catch (err) {
    return { result: 'FILE_MISSING', storedHash: cert.sha256_hash, computedHash: null };
  }

  const result = computedHash.toLowerCase() === cert.sha256_hash.toLowerCase() ? 'MATCH' : 'MISMATCH';
  return { result, storedHash: cert.sha256_hash, computedHash };
}

export {
  resolveSafeFilePath,
  computeFileHash,
  computeIntegrityResult,
  UPLOADS_ROOT,
  PUBLIC_UPLOADS_PREFIX,
};