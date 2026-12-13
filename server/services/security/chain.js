/*
 * Client for DocumentAttestationRegistry over JSON-RPC.
 *
 * Only real node responses are reported. When the node cannot be reached or
 * the contract is absent, callers get an explicit state, never a stand-in
 * transaction id.
 */
import fs from 'fs';
import path from 'path';
import { ethers } from 'ethers';
import { loadEnvFile } from '../../utils/env.js';
import { sha256Hex } from './pqc.js';

loadEnvFile();

const REPO_ROOT = path.resolve(import.meta.dirname, '..', '..', '..');
// Hardhat's published development mnemonic: a documented constant that controls
// throwaway accounts on a local chain. Used only for localhost/hardhat.
const DEV_MNEMONIC = 'test test test test test test test test test test test junk';
const RPC_PROBE_TIMEOUT_MS = 3000;
const TX_TIMEOUT_MS = 30000;

class ChainError extends Error {
  constructor(message, code) {
    super(message);
    this.name = 'ChainError';
    this.code = code;
  }
}

const networkName = () => process.env.SECURECERTIFY_CHAIN_NETWORK || 'localhost';
const rpcUrl = () => process.env.SECURECERTIFY_CHAIN_RPC_URL || 'http://127.0.0.1:8545';
const isDevNetwork = () => ['localhost', 'hardhat'].includes(networkName());

function deploymentFile() {
  return process.env.SECURECERTIFY_CHAIN_DEPLOYMENT
    || path.join(REPO_ROOT, 'blockchain', 'deployments', `${networkName()}.json`);
}

function loadDeployment() {
  let record;
  try {
    record = JSON.parse(fs.readFileSync(deploymentFile(), 'utf-8'));
  } catch (_err) {
    throw new ChainError('No deployment record. Start the chain and run the deploy script.', 'CHAIN_NOT_DEPLOYED');
  }
  if (!record.attestation?.address || !Array.isArray(record.attestation.abi)) {
    throw new ChainError(
      'The deployment record has no attestation registry. Re-run the deploy script.', 'CHAIN_NOT_DEPLOYED');
  }
  return { ...record.attestation, chainId: record.chainId };
}

// A plain request before ethers is involved: it fails fast and cleanly on a
// dead endpoint instead of ethers retrying network detection in the background.
async function rpc(method, params = []) {
  let body;
  try {
    const res = await fetch(rpcUrl(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
      signal: AbortSignal.timeout(RPC_PROBE_TIMEOUT_MS),
    });
    body = await res.json();
  } catch (_err) {
    throw new ChainError('The blockchain node is not reachable', 'CHAIN_UNREACHABLE');
  }
  if (body.error) throw new ChainError(body.error.message || 'RPC error', 'CHAIN_RPC_ERROR');
  return body.result;
}

let cached = null;
function providerFor(chainId) {
  const key = `${rpcUrl()}#${chainId}`;
  if (cached?.key !== key) {
    cached?.provider.destroy();
    const provider = new ethers.JsonRpcProvider(rpcUrl(), undefined, {
      staticNetwork: ethers.Network.from(Number(chainId)),
      cacheTimeout: -1,
    });
    provider.on('error', () => {});
    provider.pollingInterval = 250;
    cached = { key, provider };
  }
  return cached.provider;
}

/** Reachable node, expected chain, contract present. Throws ChainError otherwise. */
async function connect() {
  const deployment = loadDeployment();
  const chainId = Number(await rpc('eth_chainId'));
  if (chainId !== Number(deployment.chainId)) {
    throw new ChainError(`The node is chain ${chainId}, the deployment is for ${deployment.chainId}`, 'CHAIN_WRONG_NETWORK');
  }
  const code = await rpc('eth_getCode', [deployment.address, 'latest']);
  if (!code || code === '0x') {
    throw new ChainError(
      'The registry contract is not on this chain (a restarted development chain starts empty). Re-run the deploy script.',
      'CHAIN_NOT_DEPLOYED');
  }
  const provider = providerFor(chainId);
  return {
    deployment,
    provider,
    contract: new ethers.Contract(deployment.address, deployment.abi, provider),
  };
}

function signerWallet(deployment) {
  const keyFile = process.env.SECURECERTIFY_CHAIN_SIGNER_KEY_FILE;
  if (keyFile) return new ethers.Wallet(fs.readFileSync(keyFile, 'utf-8').trim());
  if (!isDevNetwork()) {
    throw new ChainError(
      'SECURECERTIFY_CHAIN_SIGNER_KEY_FILE is required outside a local development network', 'CHAIN_NO_SIGNER');
  }
  return ethers.HDNodeWallet.fromPhrase(DEV_MNEMONIC, undefined, `m/44'/60'/0'/0/${deployment.registrarAccountIndex ?? 2}`);
}

const documentKey = (documentRef) => `0x${sha256Hex(documentRef)}`;
const bytes32 = (hex) => `0x${hex}`;
const strip = (value) => value.slice(2).toLowerCase();

/** The on-chain record for a document, or null when none was ever registered. */
async function lookup(documentRef) {
  const { contract } = await connect();
  const record = await contract.getAttestation(documentKey(documentRef));
  if (record.registeredAt === 0n) return null;
  return {
    documentHash: strip(record.documentHash),
    signatureDigest: strip(record.signatureDigest),
    keyFingerprint: strip(record.keyFingerprint),
    registrar: record.registrar,
    registeredAt: new Date(Number(record.registeredAt) * 1000).toISOString(),
    blockNumber: Number(record.blockNumber),
  };
}

async function describeBlock(provider, receipt) {
  const block = await provider.getBlock(receipt.blockNumber);
  return {
    txHash: receipt.hash,
    blockNumber: receipt.blockNumber,
    blockHash: receipt.blockHash,
    blockTimestamp: new Date(Number(block.timestamp) * 1000),
  };
}

/** Receipt of a previously sent transaction; null while unmined or unknown. */
async function receiptFor(txHash) {
  const { provider } = await connect();
  const receipt = await provider.getTransactionReceipt(txHash);
  if (!receipt) return null;
  return { status: receipt.status, ...(await describeBlock(provider, receipt)) };
}

/** True when the node still knows about a transaction (mined or waiting). */
async function transactionKnown(txHash) {
  const { provider } = await connect();
  return Boolean(await provider.getTransaction(txHash));
}

/** The registration transaction of a document, recovered from the event log. */
async function findRegistration(documentRef) {
  const { contract, provider, deployment } = await connect();
  const events = await contract.queryFilter(
    contract.filters.DocumentAttested(documentKey(documentRef)), deployment.deployedBlock || 0);
  if (!events.length) return null;
  const receipt = await provider.getTransactionReceipt(events[0].transactionHash);
  return describeBlock(provider, receipt);
}

// One submission at a time, so the account nonce advances in a single place.
let writeQueue = Promise.resolve();

/**
 * Send the registration and wait for it to be mined.
 * `onSubmitted` runs as soon as the node accepts the transaction, so its hash is
 * persisted even if confirmation then times out.
 */
function register({ documentRef, sha256, signatureDigest, keyFingerprint }, onSubmitted) {
  const task = async () => {
    const { deployment, provider } = await connect();
    const wallet = signerWallet(deployment).connect(provider);
    const contract = new ethers.Contract(deployment.address, deployment.abi, wallet);
    const nonce = await provider.getTransactionCount(wallet.address, 'pending');
    let tx;
    try {
      tx = await contract.attest(
        documentKey(documentRef), bytes32(sha256), bytes32(signatureDigest), bytes32(keyFingerprint), { nonce });
    } catch (err) {
      throw new ChainError(`The registry rejected the transaction: ${err.shortMessage || err.message}`, 'CHAIN_REJECTED');
    }
    await onSubmitted({ txHash: tx.hash, contractAddress: deployment.address, chainId: Number(deployment.chainId) });
    let receipt;
    try {
      receipt = await tx.wait(Number(process.env.SECURECERTIFY_CHAIN_CONFIRMATIONS) || 1, TX_TIMEOUT_MS);
    } catch (err) {
      if (err.code === 'TIMEOUT') throw new ChainError('Not yet confirmed by the network', 'CHAIN_TX_TIMEOUT');
      throw new ChainError('The transaction failed on the network', 'CHAIN_TX_FAILED');
    }
    return describeBlock(provider, receipt);
  };
  const next = writeQueue.then(task, task);
  writeQueue = next.then(() => {}, () => {});
  return next;
}

/** Network health for the dashboard. Never throws. */
async function status() {
  const base = { network: networkName(), developmentChain: isDevNetwork(), reachable: false, ready: false };
  try {
    base.latestBlock = Number(await rpc('eth_blockNumber'));
    base.chainId = Number(await rpc('eth_chainId'));
    base.reachable = true;
    const { contract, deployment } = await connect();
    const role = await contract.REGISTRAR_ROLE();
    const registrar = signerWallet(deployment).address;
    const authorized = await contract.hasRole(role, registrar);
    return {
      ...base,
      ready: authorized,
      contractAddress: deployment.address,
      registrarAddress: registrar,
      registrarAuthorized: authorized,
      totalOnChain: Number(await contract.totalAttestations()),
      message: authorized ? null : 'The signing account does not hold the registrar role',
    };
  } catch (err) {
    return { ...base, code: err.code || 'CHAIN_ERROR', message: err.message };
  }
}

export {
  ChainError,
  status,
  lookup,
  register,
  receiptFor,
  transactionKnown,
  findRegistration,
  documentKey,
  isDevNetwork,
  networkName,
};
