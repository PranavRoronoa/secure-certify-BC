#!/usr/bin/env node
/*
 * Tests of the blockchain demonstration. No internet or database is needed: a
 * local stand-in serves real Bitcoin blocks captured in tests/fixtures. The route
 * itself is not imported, because that would connect to the configured database.
 *
 *   npm run test:blockchain-demo
 */
import fs from 'fs';
import http from 'http';
import path from 'path';

const fixtures = JSON.parse(fs.readFileSync(path.join(import.meta.dirname, 'fixtures', 'bitcoin-blocks.json'), 'utf-8'));
const HEIGHT = fixtures.signedBlock;

let passed = 0;
let failed = 0;
function check(name, ok, extra) {
  if (ok) { passed += 1; console.log(`  PASS  ${name}`); } else {
    failed += 1;
    console.log(`  FAIL  ${name}${extra === undefined ? '' : ` :: ${JSON.stringify(extra).slice(0, 400)}`}`);
  }
}
const rejects = async (promise, status) => {
  try { await promise; return false; } catch (err) { return err.status === status; }
};

/** Stands in for the public API. `corrupt` makes it lie about one header. */
function answer(url, corrupt) {
  let m;
  if (url === '/blocks/tip/height') return String(HEIGHT);
  if ((m = url.match(/^\/block-height\/(\d+)$/))) return fixtures.heights[m[1]];
  if ((m = url.match(/^\/block\/([0-9a-f]{64})(\/header|\/txids|\/txs\/0)?$/))) {
    const block = fixtures.blocks[m[1]];
    if (!block) return undefined;
    if (m[2] === '/header') {
      if (corrupt && m[1] === fixtures.heights[HEIGHT]) return `${block.header.slice(0, -1)}${block.header.endsWith('0') ? '1' : '0'}`;
      return block.header;
    }
    if (m[2] === '/txids') return block.txids && JSON.stringify(block.txids);
    if (m[2] === '/txs/0') return block.txs && JSON.stringify(block.txs);
    return JSON.stringify(block.meta);
  }
  return undefined;
}

const listen = (server) => new Promise((r) => server.listen(0, '127.0.0.1', () => r(`http://127.0.0.1:${server.address().port}`)));
const stub = (corrupt) => http.createServer((req, res) => {
  const body = answer(req.url, corrupt);
  res.writeHead(body === undefined ? 404 : 200);
  res.end(body ?? 'not found');
});

const good = stub(false);
const liar = stub(true);
const GOOD = await listen(good);
const LIAR = await listen(liar);
// The first address refuses connections, so every call also exercises failover.
process.env.BITCOIN_API_URLS = `http://127.0.0.1:1,${GOOD}`;

const bitcoin = await import('../server/services/blockchainDemo/bitcoin.js');
const signatures = await import('../server/services/blockchainDemo/signature.js');
const sandbox = await import('../server/services/blockchainDemo/sandbox.js');

console.log('\nReal block verification');
const genesis = bitcoin.readHeader('0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c');
check('the genesis block header hashes to its published hash', genesis.hash === '000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f', genesis.hash);
check('the genesis block meets its proof-of-work target', genesis.meetsTarget && genesis.difficulty === 1);

const chain = await bitcoin.getChain({ end: HEIGHT, count: 2 });
check('returns the requested consecutive blocks', chain.blocks.map((b) => b.height).join() === `${HEIGHT - 1},${HEIGHT}`);
check('recomputed hashes match the reported ones', chain.blocks.every((b) => b.hashMatches && b.meetsTarget));
check('each block links to the one before it', chain.blocks.every((b) => b.linkMatches === true));
check('names the source and is not stale', chain.sources.length === 1 && chain.stale === false);

const detail = await bitcoin.getBlock(HEIGHT);
check('Merkle root recomputed from the transaction IDs matches', detail.merkle.matches, detail.merkle);
check('returns transaction details', detail.transactions.length === 2 && detail.transactions[0].coinbase);

const timestamp = await bitcoin.whatIf(HEIGHT, 'timestamp');
check('changing the time changes the hash and loses proof of work', !timestamp.linkHolds && !timestamp.altered.meetsTarget);
const transaction = await bitcoin.whatIf(HEIGHT, 'transaction');
check('changing a transaction changes the Merkle root', transaction.merkleRoot !== transaction.original.merkleRoot && !transaction.linkHolds);
check('the untouched block still verifies afterwards', (await bitcoin.getBlock(HEIGHT)).merkle.matches);

const signed = await signatures.checkSignature(HEIGHT, false);
check('a real transaction signature verifies', signed.available && signed.signatureValid && signed.keyMatchesOwner, signed);
check('its ID is recomputed and found in the block', signed.txidMatches && signed.inBlock && signed.blockMerkleMatches);
const forged = await signatures.checkSignature(HEIGHT, true);
check('adding one satoshi breaks the signature and the ID', !forged.signatureValid && !forged.txidMatches && !forged.inBlock);

check('a block that is not mined yet is refused', await rejects(bitcoin.getBlock(HEIGHT + 1), 404));
check('a malformed block number is refused', await rejects(bitcoin.getBlock('1; drop'), 400));
check('an unknown change is refused', await rejects(bitcoin.whatIf(HEIGHT, 'other'), 400));

console.log('\nUntrustworthy or unavailable sources');
process.env.BITCOIN_API_URLS = LIAR;
const fooled = await import('../server/services/blockchainDemo/bitcoin.js?lying-source');
const lied = await fooled.getChain({ end: HEIGHT, count: 2 });
check('a source that alters a header is caught', lied.blocks[1].hashMatches === false, lied.blocks[1]);

process.env.BITCOIN_API_URLS = 'http://127.0.0.1:1';
const now = Date.now;
Date.now = () => now() + 60 * 1000;
const offline = await bitcoin.getChain({ end: HEIGHT, count: 2 });
Date.now = now;
check('offline, previously fetched blocks are flagged as stale', offline.stale === true && offline.blocks.length === 2);
const cold = await import('../server/services/blockchainDemo/bitcoin.js?nothing-cached');
check('offline with nothing fetched is an error, never invented data', await rejects(cold.getChain(), 502));

console.log('\nTamper simulation');
const honest = sandbox.evaluate();
check('the untouched simulation is valid and accepted', honest.chainValid && honest.network.accepted && honest.simulated === true);

const edit = { edits: { 2: { grade: 'A+' } } };
const edited = sandbox.evaluate(edit);
const states = (r) => r.blocks.map((b) => b.status).join();
check('editing a record breaks that block and those after it', states(edited) === 'valid,valid,invalid,invalid,untrusted', states(edited));
check('the edited block fails its hash and signature', !edited.blocks[2].checks.hash && !edited.blocks[2].checks.signature);
check('the next block fails its link', edited.blocks[3].checks.link === false);

const one = sandbox.evaluate({ ...edit, remined: [2] });
check('re-mining fixes only that block’s hash', one.blocks[2].checks.hash && !one.blocks[3].checks.link && one.blocks[2].attempts > 0);

const all = sandbox.evaluate({ ...edit, remined: [2, 3, 4] });
check('re-mining the rest repairs hashes and links', all.blocks.every((b) => b.checks.hash && b.checks.link));
check('the signature still exposes the edit', !all.blocks[2].checks.signature && !all.chainValid);
check('the network rejects the rewritten chain', !all.network.accepted && all.network.yourTip !== all.network.honestTip);

const spoofed = sandbox.evaluate({ edits: { 2: { grade: 'x'.repeat(500), hash: 'f'.repeat(64) } }, remined: [99, -1, '2'] });
check('client-supplied hashes and bad indexes are ignored', spoofed.blocks[2].storedHash === honest.blocks[2].storedHash && spoofed.blocks.every((b) => !b.remined));
check('long input is truncated', spoofed.blocks[2].record.grade.length === 60);

for (const server of [good, liar]) { server.closeAllConnections(); server.close(); }
console.log(`\n  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
