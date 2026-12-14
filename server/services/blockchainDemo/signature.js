/*
 * Verifies the ECDSA signature on one real Bitcoin transaction.
 *
 * Covers the most common modern input type, P2WPKH with SIGHASH_ALL (BIP-143),
 * using only Node's crypto. The transaction ID is recomputed from the same
 * fields and looked up in the block's transaction list, which ties the signed
 * data to the block header.
 */
import crypto from 'crypto';
import {
  NETWORK, dsha256, sha256, merkleRoot, requireHeight, loadBlock, txidsFor, transactionsFor,
} from './bitcoin.js';

const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n >>> 0); return b; };
const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
function varint(n) {
  if (n < 0xfd) return Buffer.from([n]);
  if (n <= 0xffff) { const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(n, 1); return b; }
  const b = Buffer.alloc(5); b[0] = 0xfe; b.writeUInt32LE(n, 1); return b;
}
const hex = (h) => Buffer.from(h || '', 'hex');
const withLength = (buffer) => Buffer.concat([varint(buffer.length), buffer]);
const outpoint = (input) => Buffer.concat([hex(input.txid).reverse(), u32(input.vout)]);
const output = (o) => Buffer.concat([u64(o.value), withLength(hex(o.scriptpubkey))]);

/** The transaction ID covers everything except the signatures (the witness). */
function transactionId(tx) {
  const body = Buffer.concat([
    u32(tx.version),
    varint(tx.vin.length),
    ...tx.vin.map((i) => Buffer.concat([outpoint(i), withLength(hex(i.scriptsig)), u32(i.sequence)])),
    varint(tx.vout.length),
    ...tx.vout.map(output),
    u32(tx.locktime),
  ]);
  return dsha256(body).reverse().toString('hex');
}

/** The first input this module can check, or -1. */
function checkableInput(tx) {
  return tx.vin.findIndex((i) => !i.is_coinbase
    && i.prevout?.scriptpubkey_type === 'v0_p2wpkh'
    && Array.isArray(i.witness) && i.witness.length === 2
    && i.witness[0].endsWith('01') && /^0[23][0-9a-f]{64}$/.test(i.witness[1]));
}

// DER wrapper that lets Node read a 33-byte compressed secp256k1 public key.
const SPKI_PREFIX = hex('3036301006072a8648ce3d020106052b8104000a032200');

function verifyInput(tx, index) {
  const input = tx.vin[index];
  const [signatureHex, publicKeyHex] = input.witness;
  const keyHash = hex(input.prevout.scriptpubkey).subarray(2);
  const preimage = Buffer.concat([
    u32(tx.version),
    dsha256(Buffer.concat(tx.vin.map(outpoint))),
    dsha256(Buffer.concat(tx.vin.map((i) => u32(i.sequence)))),
    outpoint(input),
    hex('1976a914'), keyHash, hex('88ac'),
    u64(input.prevout.value),
    u32(input.sequence),
    dsha256(Buffer.concat(tx.vout.map(output))),
    u32(tx.locktime),
    u32(1),
  ]);
  const key = crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, hex(publicKeyHex)]), format: 'der', type: 'spki' });
  const owner = crypto.createHash('ripemd160').update(sha256(hex(publicKeyHex))).digest();
  return {
    // Node hashes once more while verifying, giving Bitcoin's double SHA-256.
    signatureValid: crypto.verify('sha256', sha256(preimage), key, hex(signatureHex).subarray(0, -1)),
    keyMatchesOwner: owner.equals(keyHash),
    signedDigest: dsha256(preimage).toString('hex'),
  };
}

async function findSigned(hash) {
  for (const start of [0, 25, 50]) {
    const page = (await transactionsFor(hash, start)).value;
    for (const tx of page) {
      const index = checkableInput(tx);
      if (index !== -1) return { tx, index };
    }
    if (page.length < 25) break;
  }
  return null;
}

async function checkSignature(value, tamper) {
  const { height, tip } = await requireHeight(value);
  const loaded = await loadBlock(height, tip);
  const found = await findSigned(loaded.reportedHash);
  if (!found) {
    return {
      network: NETWORK,
      height,
      available: false,
      reason: 'This block has no transaction of the type this page can check. Try a recent block.',
    };
  }
  const tx = structuredClone(found.tx);
  const change = tamper
    ? { field: 'Amount of the first output', before: tx.vout[0].value, after: tx.vout[0].value + 1 }
    : null;
  if (change) tx.vout[0].value = change.after;

  const ids = (await txidsFor(loaded.reportedHash)).value;
  const computedId = transactionId(tx);
  const input = tx.vin[found.index];
  return {
    network: NETWORK,
    height,
    available: true,
    tampered: Boolean(tamper),
    change,
    algorithm: 'ECDSA on secp256k1',
    txid: found.tx.txid,
    computedTxid: computedId,
    txidMatches: computedId === found.tx.txid,
    inBlock: ids.includes(computedId),
    blockMerkleMatches: merkleRoot(ids) === loaded.block.merkleRoot,
    inputNumber: found.index + 1,
    spender: String(input.prevout.scriptpubkey_address || '').slice(0, 100),
    amountSats: input.prevout.value,
    publicKey: input.witness[1],
    signature: input.witness[0],
    ...verifyInput(tx, found.index),
  };
}

export { transactionId, checkableInput, verifyInput, checkSignature };
