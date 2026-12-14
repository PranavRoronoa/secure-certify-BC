/*
 * Blockchain demonstration API, mounted at /api/blockchain-demo.
 *
 * Any signed-in user. It serves public Bitcoin data, a simulation with fictional
 * records, and the status of this application's chain. It reads no student or
 * certificate data and changes nothing.
 */
import express from 'express';
import { requireAuth } from '../middleware/authorize.js';
import { rateLimit } from '../utils/rateLimit.js';
import { BitcoinDataError, getChain, getBlock, whatIf } from '../services/blockchainDemo/bitcoin.js';
import { checkSignature } from '../services/blockchainDemo/signature.js';
import { evaluate } from '../services/blockchainDemo/sandbox.js';
import * as chain from '../services/security/chain.js';

const router = express.Router();

const userKey = (req) => req.authUser?.id || req.ip;
router.use('/blockchain-demo', requireAuth, rateLimit({ windowMs: 60 * 1000, max: 120, keyFn: userKey }));

const wrap = (handler) => async (req, res) => {
  try {
    res.json(await handler(req));
  } catch (err) {
    if (err instanceof BitcoinDataError) return res.status(err.status).json({ error: err.message, code: err.code });
    console.error('Blockchain demo error:', err);
    res.status(500).json({ error: 'The demonstration could not be completed' });
  }
};

router.get('/blockchain-demo/chain', wrap((req) => getChain({ end: req.query.end, count: req.query.count })));
router.get('/blockchain-demo/blocks/:height', wrap((req) => getBlock(req.params.height)));
router.post('/blockchain-demo/blocks/:height/what-if', wrap((req) => whatIf(req.params.height, req.body?.change)));
router.get('/blockchain-demo/blocks/:height/signature',
  wrap((req) => checkSignature(req.params.height, req.query.tamper === 'true')));
router.post('/blockchain-demo/sandbox', wrap((req) => evaluate(req.body || {})));

router.get('/blockchain-demo/application', wrap(async () => {
  const s = await chain.status();
  return {
    network: s.network,
    developmentChain: s.developmentChain,
    ready: Boolean(s.ready),
    latestBlock: s.latestBlock ?? null,
    contractAddress: s.contractAddress ?? null,
    records: s.totalOnChain ?? null,
  };
}));

export default router;
