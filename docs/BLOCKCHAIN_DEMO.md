# Blockchain Security Demonstration

Page: `/dashboard/blockchain-demo` (any signed-in user). Menu: **Security →
Blockchain demonstration** for the coordinator, **Check → Blockchain
demonstration** for everyone else.

## What is real and what is not

| Tab | Data |
|---|---|
| 1. Real blocks | Real Bitcoin mainnet blocks, read from mempool.space, with blockstream.info as backup |
| 2. Tamper test | A simulation: five fictional records held by the backend |
| 3. How it works | Explanations, and a hash box that runs in the browser |
| 4. Our certificates | The live status of this application's private development chain |

The backend recomputes the block hash, proof of work, link to the previous
block, Merkle root, one transaction's ID and its ECDSA signature. It does not
replay the chain from the first block, check every signature, or act as a
Bitcoin node. The signature check covers one common input type (P2WPKH,
SIGHASH_ALL); older blocks may have none.

## Before presenting

1. Start MongoDB, the backend and the frontend.
2. For tab 4, start the chain (`npm run chain:node`) and deploy to it
   (`npm run chain:deploy`).
3. Make sure the computer has internet access, then open tab 1 once. If the
   connection drops later, blocks already fetched are still shown, marked as
   fetched earlier. Restarting the backend clears them.

## A ten-minute walkthrough

**Real blocks (4 min)**
1. "These are the latest Bitcoin blocks." Point to one card's *This block's
   hash* and the next card's *Previous block hash*: they are the same.
2. Select a block. Show the three checks: hash, proof of work, Merkle root.
3. **Change a transaction**: the Merkle root and block hash change, and the
   proof of work is lost.
4. **Verify the signature**, then **Change the amount by 1 satoshi**: it fails.

**Tamper test (3 min)**
1. Change block 3's grade to A+ and save.
2. Recalculate block 3: block 4 is still broken.
3. Recalculate all following blocks: the hashes agree, but the signature fails
   and the honest copies hold a different latest hash.

**Our certificates (3 min)**
1. Fingerprint → sign → record → verify.
2. As coordinator, open **Security center → Live demonstration** and verify the
   original and modified test documents.

## Likely questions

**Is our data on Bitcoin?** No. Certificates are recorded on a private
Ethereum-compatible development chain. Bitcoin is shown to explain the ideas
with real data.

**Can someone still change a record?** They can change the database, but the
change is detected at the next verification because the fingerprint no longer
matches the signature and the chain record.

**Then why is a single computer's chain not enough?** Whoever runs it can
restart and rewrite it. Real protection needs a chain shared by independent
parties.

**Is personal data put on the chain?** No, only fingerprints.

## Code and tests

| Part | File |
|---|---|
| Fetching and verifying real blocks | `server/services/blockchainDemo/bitcoin.js` |
| Transaction signature check | `server/services/blockchainDemo/signature.js` |
| Simulation | `server/services/blockchainDemo/sandbox.js` |
| API | `server/routes/blockchainDemo.js` |
| Page | `frontend/src/pages/blockchain/` |
| Tests (no internet needed) | `tests/blockchain-demo.test.js` |

```bash
npm run test:blockchain-demo
```

`BITCOIN_API_URLS` (comma separated) overrides the two public sources.
