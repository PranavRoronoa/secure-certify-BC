// Client for /api/blockchain-demo. All hashing and verification shown on the
// demonstration page is done by the server.
const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:3001";

async function request<T>(path: string, body?: unknown): Promise<T> {
  const token = localStorage.getItem("supabase.auth.token") || "";
  const res = await fetch(`${API_URL}/api/blockchain-demo${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: { Authorization: `Bearer ${token}`, ...(body !== undefined && { "Content-Type": "application/json" }) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data as T;
}

export interface RealBlock {
  height: number;
  hash: string;
  reportedHash: string;
  hashMatches: boolean;
  previousHash: string;
  linkMatches?: boolean | null;
  merkleRoot: string;
  timestamp: string;
  bits: string;
  nonce: number;
  version: number;
  target: string;
  meetsTarget: boolean;
  leadingZeros: number;
  difficulty: number;
  txCount: number;
  size: number;
}

export interface RealChain {
  network: string;
  tipHeight: number;
  blocks: RealBlock[];
  sources: string[];
  stale: boolean;
  fetchedAt: string;
}

export interface RealTransaction {
  txid: string;
  coinbase: boolean;
  inputs: number;
  outputs: number;
  totalSats: number;
  feeSats: number;
  recipients: { address: string; sats: number }[];
}

export interface BlockDetail {
  block: RealBlock;
  headerHex: string;
  merkle: { computed: string; inHeader: string; matches: boolean; transactionCount: number };
  transactions: RealTransaction[];
  sources: string[];
  stale: boolean;
}

export type Change = "timestamp" | "transaction";

export interface WhatIf {
  change: Change;
  summary: string;
  original: { hash: string; merkleRoot: string };
  originalLeadingZeros: number;
  merkleRoot?: string;
  transaction?: { position: number; before: string; after: string };
  altered: { hash: string; meetsTarget: boolean; leadingZeros: number };
  nextBlockStillExpects: string;
  linkHolds: boolean;
}

export type SignatureCheck =
  | { available: false; reason: string; height: number }
  | {
      available: true;
      height: number;
      tampered: boolean;
      change: { field: string; before: number; after: number } | null;
      algorithm: string;
      txid: string;
      computedTxid: string;
      txidMatches: boolean;
      inBlock: boolean;
      blockMerkleMatches: boolean;
      inputNumber: number;
      spender: string;
      amountSats: number;
      publicKey: string;
      signature: string;
      signedDigest: string;
      signatureValid: boolean;
      keyMatchesOwner: boolean;
    };

export type SampleField = "student" | "certificate" | "grade";

export interface SampleBlock {
  index: number;
  timestamp: string;
  record: Record<SampleField, string>;
  previousHash: string;
  nonce: number;
  storedHash: string;
  computedHash: string;
  expectedPrevious: string;
  hashedText: string;
  checks: { hash: boolean; link: boolean; signature: boolean };
  edited: boolean;
  remined: boolean;
  attempts: number | null;
  status: "valid" | "invalid" | "untrusted";
}

export interface Sandbox {
  difficulty: string;
  signatureAlgorithm: string;
  blocks: SampleBlock[];
  chainValid: boolean;
  brokenAt: number | null;
  network: { honestCopies: number; honestTip: string; yourTip: string; accepted: boolean };
}

export type Edits = Record<number, Partial<Record<SampleField, string>>>;

export interface ApplicationChain {
  network: string;
  developmentChain: boolean;
  ready: boolean;
  latestBlock: number | null;
  contractAddress: string | null;
  records: number | null;
}

export const blockchainDemoApi = {
  chain: (end: number | null) => request<RealChain>(`/chain?count=5${end === null ? "" : `&end=${end}`}`),
  block: (height: number) => request<BlockDetail>(`/blocks/${height}`),
  whatIf: (height: number, change: Change) => request<WhatIf>(`/blocks/${height}/what-if`, { change }),
  signature: (height: number, tamper: boolean) => request<SignatureCheck>(`/blocks/${height}/signature?tamper=${tamper}`),
  sandbox: (edits: Edits, remined: number[]) => request<Sandbox>("/sandbox", { edits, remined }),
  application: () => request<ApplicationChain>("/application"),
};
