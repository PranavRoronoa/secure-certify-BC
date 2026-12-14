/*
 * A small SIMULATED chain of fictional student records, for showing what
 * tampering does. It has nothing to do with Bitcoin or with the application's
 * own records, and the page labels it as a simulation.
 *
 * The server holds the honest chain. A request only says what was edited and
 * which blocks were re-mined, so a client cannot supply its own hashes.
 */
import crypto from 'crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

const DIFFICULTY = '0000';
const MAX_ATTEMPTS = 5_000_000;
const ZERO_HASH = '0'.repeat(64);
const FIELDS = ['student', 'certificate', 'grade'];
const CONTEXT = Buffer.from('securecertify/blockchain-demo/v1');
const HONEST_COPIES = 3;

const SAMPLES = [
  ['Sample Student A', 'B.Sc. Computer Science', 'A'],
  ['Sample Student B', 'Diploma in Data Analytics', 'B+'],
  ['Sample Student C', 'B.Tech Information Technology', 'B'],
  ['Sample Student D', 'Certificate in Network Security', 'A-'],
  ['Sample Student E', 'M.Sc. Cyber Security', 'A'],
];

const recordBytes = (record) => Buffer.from(JSON.stringify(FIELDS.map((f) => record[f])));

/** The exact text that is hashed, shown on the page so nothing is hidden. */
const hashedText = (b) => JSON.stringify([b.index, b.timestamp, ...FIELDS.map((f) => b.record[f]), b.previousHash, b.nonce]);
const blockHash = (b) => crypto.createHash('sha256').update(hashedText(b)).digest('hex');

/** Proof of work: try numbers until the hash starts with enough zeros. */
function mine(block) {
  for (let nonce = 0; nonce < MAX_ATTEMPTS; nonce++) {
    const hash = blockHash({ ...block, nonce });
    if (hash.startsWith(DIFFICULTY)) return { nonce, hash, attempts: nonce + 1 };
  }
  throw new Error('mining did not finish');
}

let honest;
function honestChain() {
  if (honest) return honest;
  // A demonstration key that exists only in memory for this server run.
  const { publicKey, secretKey } = ml_dsa65.keygen(crypto.randomBytes(ml_dsa65.lengths.seed));
  const blocks = [];
  SAMPLES.forEach(([student, certificate, grade], index) => {
    const block = {
      index,
      timestamp: new Date(Date.UTC(2026, 0, 5 + index, 10, 0, 0)).toISOString(),
      record: { student, certificate, grade },
      previousHash: index ? blocks[index - 1].hash : ZERO_HASH,
    };
    const { nonce, hash } = mine(block);
    const signature = ml_dsa65.sign(recordBytes(block.record), secretKey, { context: CONTEXT });
    blocks.push({ ...block, nonce, hash, signature });
  });
  secretKey.fill(0);
  honest = { blocks, publicKey };
  return honest;
}

const clean = (value) => (typeof value === 'string' ? value.slice(0, 60) : undefined);

function evaluate({ edits, remined } = {}) {
  const { blocks, publicKey } = honestChain();
  const again = new Set((Array.isArray(remined) ? remined : [])
    .filter((i) => Number.isInteger(i) && i >= 0 && i < blocks.length));

  const out = [];
  let brokenAt = null;
  for (const original of blocks) {
    const { index } = original;
    const record = { ...original.record };
    for (const field of FIELDS) {
      const value = clean(edits?.[index]?.[field]);
      if (value !== undefined) record[field] = value;
    }
    const previous = out[index - 1];
    const expectedPrevious = previous ? previous.computedHash : ZERO_HASH;
    const block = { index, timestamp: original.timestamp, record, previousHash: original.previousHash, nonce: original.nonce };
    let storedHash = original.hash;
    let attempts = null;
    if (again.has(index)) {
      block.previousHash = expectedPrevious;
      const mined = mine(block);
      block.nonce = mined.nonce;
      storedHash = mined.hash;
      attempts = mined.attempts;
    }
    const computedHash = blockHash(block);
    const checks = {
      hash: computedHash === storedHash,
      link: block.previousHash === expectedPrevious,
      signature: ml_dsa65.verify(original.signature, recordBytes(record), publicKey, { context: CONTEXT }),
    };
    const ownOk = checks.hash && checks.link && checks.signature;
    if (!ownOk && brokenAt === null) brokenAt = index;
    out.push({
      ...block,
      storedHash,
      computedHash,
      expectedPrevious,
      hashedText: hashedText(block),
      checks,
      edited: FIELDS.some((f) => record[f] !== original.record[f]),
      remined: again.has(index),
      attempts,
      status: !ownOk ? 'invalid' : brokenAt === null ? 'valid' : 'untrusted',
    });
  }

  const honestTip = blocks[blocks.length - 1].hash;
  const yourTip = out[out.length - 1].storedHash;
  return {
    simulated: true,
    difficulty: DIFFICULTY,
    signatureAlgorithm: 'ML-DSA-65',
    blocks: out,
    chainValid: brokenAt === null,
    brokenAt,
    network: {
      honestCopies: HONEST_COPIES,
      honestTip,
      yourTip,
      accepted: brokenAt === null && yourTip === honestTip,
    },
  };
}

export { evaluate, FIELDS };
