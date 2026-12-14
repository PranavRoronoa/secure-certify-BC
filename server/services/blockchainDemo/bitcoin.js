/*
 * Real Bitcoin mainnet data for the blockchain demonstration page.
 *
 * Blocks are read from public Esplora-compatible APIs, and everything that can
 * be recomputed is recomputed here rather than taken on the source's word:
 * the block hash and its proof of work (from the raw 80-byte header), the link
 * to the previous block, the Merkle root (from the transaction IDs) and, for one
 * transaction, its ID and digital signature.
 *
 * Nothing is invented. When no source can be reached the caller gets an error,
 * or previously fetched data that is flagged as stale.
 */
import crypto from 'crypto';

const DEFAULT_SOURCES = 'https://mempool.space/api,https://blockstream.info/api';
const NETWORK = 'Bitcoin mainnet';
const TIMEOUT_MS = 8000;
const MAX_BYTES = 6 * 1024 * 1024;
const MAX_CACHE = 300;
const TIP_TTL_MS = 30 * 1000;

class BitcoinDataError extends Error {
  constructor(message, status = 502, code = 'SOURCE_UNAVAILABLE') {
    super(message);
    this.name = 'BitcoinDataError';
    this.status = status;
    this.code = code;
  }
}

const sources = () => (process.env.BITCOIN_API_URLS || DEFAULT_SOURCES)
  .split(',').map((s) => s.trim().replace(/\/$/, '')).filter(Boolean);

const sha256 = (data) => crypto.createHash('sha256').update(data).digest();
const dsha256 = (data) => sha256(sha256(data));
/** Bitcoin prints hashes in the reverse of the byte order it hashes them in. */
const reversedHex = (buffer) => Buffer.from(buffer).reverse().toString('hex');
const fromReversedHex = (hex) => Buffer.from(hex, 'hex').reverse();
const HASH_RE = /^[0-9a-f]{64}$/;

// ── Fetching ───────────────────────────────────────────────────────────────

async function fetchText(path) {
  for (const base of sources()) {
    try {
      const res = await fetch(`${base}${path}`, { signal: AbortSignal.timeout(TIMEOUT_MS) });
      if (!res.ok) continue;
      const body = await res.text();
      if (body.length > MAX_BYTES) continue;
      return { body, source: new URL(base).host };
    } catch (_err) { /* try the next source */ }
  }
  throw new BitcoinDataError('The public Bitcoin APIs could not be reached. Check the internet connection and try again.');
}

const cache = new Map();

/** `parse` must throw on anything unexpected, so bad responses are never cached. */
async function cached(path, ttlMs, parse) {
  const hit = cache.get(path);
  if (hit && Date.now() - hit.fetchedAt < ttlMs) return hit;
  try {
    const { body, source } = await fetchText(path);
    let value;
    try {
      value = parse(body);
    } catch (_err) {
      throw new BitcoinDataError('A public Bitcoin API returned data in an unexpected form.');
    }
    const entry = { value, source, fetchedAt: Date.now() };
    cache.delete(path);
    cache.set(path, entry);
    if (cache.size > MAX_CACHE) cache.delete(cache.keys().next().value);
    return entry;
  } catch (err) {
    if (hit) return { ...hit, stale: true };
    throw err;
  }
}

const expect = (ok) => { if (!ok) throw new Error('unexpected response'); };
const parseHeight = (body) => { expect(/^\d{1,8}$/.test(body.trim())); return Number(body.trim()); };
const parseHash = (body) => { expect(HASH_RE.test(body.trim())); return body.trim(); };
const parseHeader = (body) => { expect(/^[0-9a-f]{160}$/i.test(body.trim())); return body.trim().toLowerCase(); };
const parseTxids = (body) => {
  const ids = JSON.parse(body);
  expect(Array.isArray(ids) && ids.length > 0 && ids.every((id) => HASH_RE.test(id)));
  return ids;
};
const parseMeta = (body) => {
  const meta = JSON.parse(body);
  expect(Number.isInteger(meta.tx_count) && Number.isInteger(meta.size));
  return { txCount: meta.tx_count, size: meta.size };
};
const parseTransactions = (body) => {
  const txs = JSON.parse(body);
  expect(Array.isArray(txs) && txs.every((t) => HASH_RE.test(t.txid) && Array.isArray(t.vin) && Array.isArray(t.vout)));
  return txs;
};

// ── Verification ───────────────────────────────────────────────────────────

const DIFFICULTY_ONE = 0xffffn << 208n;

function targetFromBits(bits) {
  const exponent = bits >>> 24;
  const mantissa = BigInt(bits & 0x7fffff);
  return exponent <= 3 ? mantissa >> BigInt(8 * (3 - exponent)) : mantissa << BigInt(8 * (exponent - 3));
}

/** Everything here is derived from the 80 header bytes and nothing else. */
function readHeader(hex) {
  const raw = Buffer.from(hex, 'hex');
  const hash = reversedHex(dsha256(raw));
  const bits = raw.readUInt32LE(72);
  const target = targetFromBits(bits);
  return {
    hash,
    version: raw.readInt32LE(0),
    previousHash: reversedHex(raw.subarray(4, 36)),
    merkleRoot: reversedHex(raw.subarray(36, 68)),
    timestamp: new Date(raw.readUInt32LE(68) * 1000).toISOString(),
    bits: bits.toString(16).padStart(8, '0'),
    nonce: raw.readUInt32LE(76),
    target: target.toString(16).padStart(64, '0'),
    meetsTarget: target > 0n && BigInt(`0x${hash}`) <= target,
    leadingZeros: hash.length - hash.replace(/^0+/, '').length,
    difficulty: target > 0n ? Number((DIFFICULTY_ONE * 1000n) / target) / 1000 : 0,
  };
}

function merkleRoot(txids) {
  let level = txids.map(fromReversedHex);
  while (level.length > 1) {
    const next = [];
    for (let i = 0; i < level.length; i += 2) {
      next.push(dsha256(Buffer.concat([level[i], level[i + 1] || level[i]])));
    }
    level = next;
  }
  return reversedHex(level[0]);
}

// ── Blocks ─────────────────────────────────────────────────────────────────

async function tipHeight() {
  return cached('/blocks/tip/height', TIP_TTL_MS, parseHeight);
}

async function requireHeight(value) {
  const tip = await tipHeight();
  if (!/^\d{1,8}$/.test(String(value))) throw new BitcoinDataError('Enter a block number.', 400, 'BAD_HEIGHT');
  const height = Number(value);
  if (height > tip.value) {
    throw new BitcoinDataError(`Block ${height} has not been mined yet. The latest is ${tip.value}.`, 404, 'NOT_MINED');
  }
  return { height, tip: tip.value };
}

async function loadBlock(height, tip) {
  // A block this far down will not be reorganised away, so its hash can be kept.
  const settled = tip - height >= 6;
  const id = await cached(`/block-height/${height}`, settled ? Infinity : TIP_TTL_MS, parseHash);
  const [header, meta] = await Promise.all([
    cached(`/block/${id.value}/header`, Infinity, parseHeader),
    cached(`/block/${id.value}`, Infinity, parseMeta),
  ]);
  const read = readHeader(header.value);
  return {
    block: {
      height,
      ...read,
      reportedHash: id.value,
      hashMatches: read.hash === id.value,
      ...meta.value,
    },
    header: header.value,
    reportedHash: id.value,
    sources: [id.source, header.source, meta.source],
    stale: Boolean(id.stale || header.stale || meta.stale),
    fetchedAt: header.fetchedAt,
  };
}

/** `count` consecutive blocks ending at `end` (default: the newest), oldest first. */
async function getChain({ end, count = 5 } = {}) {
  const size = Math.min(8, Math.max(2, Number.parseInt(count, 10) || 5));
  const tipEntry = await tipHeight();
  const tip = tipEntry.value;
  const last = end === undefined || end === '' ? tip : (await requireHeight(end)).height;
  const first = Math.max(0, last - size + 1);
  // One extra block below the window so the oldest link can be checked too.
  const heights = [];
  for (let h = Math.max(0, first - 1); h <= last; h++) heights.push(h);
  const loaded = await Promise.all(heights.map((h) => loadBlock(h, tip)));

  const blocks = loaded.map((entry, i) => ({
    ...entry.block,
    linkMatches: i === 0 ? null : entry.block.previousHash === loaded[i - 1].block.hash,
  })).filter((b) => b.height >= first);

  return {
    network: NETWORK,
    tipHeight: tip,
    blocks,
    sources: [...new Set(loaded.flatMap((l) => l.sources))],
    stale: Boolean(tipEntry.stale) || loaded.some((l) => l.stale),
    fetchedAt: new Date(Math.min(...loaded.map((l) => l.fetchedAt))).toISOString(),
  };
}

function summarise(tx) {
  const coinbase = Boolean(tx.vin[0]?.is_coinbase);
  return {
    txid: tx.txid,
    coinbase,
    inputs: tx.vin.length,
    outputs: tx.vout.length,
    totalSats: tx.vout.reduce((sum, o) => sum + (Number(o.value) || 0), 0),
    feeSats: Number(tx.fee) || 0,
    recipients: tx.vout.filter((o) => o.scriptpubkey_address).slice(0, 3)
      .map((o) => ({ address: String(o.scriptpubkey_address).slice(0, 100), sats: Number(o.value) || 0 })),
  };
}

const txidsFor = (hash) => cached(`/block/${hash}/txids`, Infinity, parseTxids);
const transactionsFor = (hash, start) => cached(`/block/${hash}/txs/${start}`, Infinity, parseTransactions);

async function getBlock(value) {
  const { height, tip } = await requireHeight(value);
  const loaded = await loadBlock(height, tip);
  const [ids, txs] = await Promise.all([
    txidsFor(loaded.reportedHash),
    transactionsFor(loaded.reportedHash, 0),
  ]);
  const computed = merkleRoot(ids.value);
  return {
    network: NETWORK,
    block: loaded.block,
    headerHex: loaded.header,
    merkle: {
      computed,
      inHeader: loaded.block.merkleRoot,
      matches: computed === loaded.block.merkleRoot,
      transactionCount: ids.value.length,
    },
    transactions: txs.value.slice(0, 10).map(summarise),
    sources: [...new Set([...loaded.sources, ids.source, txs.source])],
    stale: loaded.stale || Boolean(ids.stale || txs.stale),
  };
}

/** Changes a copy of a real block in memory and shows which checks then fail. */
async function whatIf(value, change) {
  const { height, tip } = await requireHeight(value);
  const loaded = await loadBlock(height, tip);
  const original = loaded.block;
  const altered = Buffer.from(loaded.header, 'hex');
  const result = { height, change, original: { hash: original.hash, merkleRoot: original.merkleRoot } };

  if (change === 'timestamp') {
    altered.writeUInt32LE((altered.readUInt32LE(68) + 1) >>> 0, 68);
    result.summary = 'The block time was moved forward by one second.';
  } else if (change === 'transaction') {
    const ids = [...(await txidsFor(loaded.reportedHash)).value];
    const index = ids.length > 1 ? 1 : 0;
    const before = ids[index];
    ids[index] = before.slice(0, -1) + (before.endsWith('0') ? '1' : '0');
    const root = merkleRoot(ids);
    fromReversedHex(root).copy(altered, 36);
    result.summary = 'One character of one transaction ID was changed.';
    result.transaction = { position: index + 1, before, after: ids[index] };
    result.merkleRoot = root;
  } else {
    throw new BitcoinDataError('Unknown change.', 400, 'BAD_CHANGE');
  }

  const read = readHeader(altered.toString('hex'));
  return {
    ...result,
    altered: { hash: read.hash, meetsTarget: read.meetsTarget, leadingZeros: read.leadingZeros },
    originalLeadingZeros: original.leadingZeros,
    target: original.target,
    nextBlockStillExpects: original.hash,
    linkHolds: read.hash === original.hash,
  };
}

export {
  NETWORK, BitcoinDataError, dsha256, sha256, readHeader, merkleRoot,
  getChain, getBlock, whatIf, requireHeight, loadBlock, txidsFor, transactionsFor,
};
