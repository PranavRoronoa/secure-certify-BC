// Client for /api/security. Every verdict and figure comes from the server;
// nothing is computed or assumed here.
const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:3001";

export class SecurityApiError extends Error {
  constructor(message: string, readonly code?: string) {
    super(message);
  }
}

async function request(path: string, init: RequestInit = {}): Promise<Response> {
  const token = localStorage.getItem("supabase.auth.token") || "";
  const res = await fetch(`${API_URL}/api/security${path}`, {
    ...init,
    headers: { Authorization: `Bearer ${token}`, ...init.headers },
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new SecurityApiError(body.error || `Request failed (${res.status})`, body.code);
  }
  return res;
}

async function get<T>(path: string): Promise<T> {
  return (await (await request(path)).json()).data;
}

async function post<T>(path: string, body?: unknown): Promise<T> {
  const isForm = body instanceof FormData;
  const res = await request(path, {
    method: "POST",
    headers: isForm || body === undefined ? undefined : { "Content-Type": "application/json" },
    body: isForm ? body : body === undefined ? undefined : JSON.stringify(body),
  });
  return (await res.json()).data;
}

const fileForm = (file: File | null) => {
  if (!file) return undefined;
  const form = new FormData();
  form.append("file", file);
  return form;
};

export type ChainState = "NOT_SUBMITTED" | "SUBMITTING" | "PENDING" | "CONFIRMED" | "FAILED";

export interface Attestation {
  documentRef: string;
  certificateId: string | null;
  isDemo: boolean;
  title: string;
  issuer: string;
  keyVersion: number;
  keyFingerprint: string;
  algorithm: string;
  sha256: string;
  signatureDigest: string;
  signatureBytes: number;
  signedAt: string;
  signedBy: string | null;
  contentReview: string | null;
  chain: {
    status: ChainState;
    txHash: string | null;
    blockNumber: number | null;
    blockHash: string | null;
    blockTimestamp: string | null;
    contractAddress: string | null;
    chainId: number | null;
    submittedAt: string | null;
    confirmedAt: string | null;
    error: string | null;
    previousRegistrations: number;
  };
  lastVerification: { at: string; verdict: string } | null;
}

export interface AuditEvent {
  seq: number;
  at: string;
  actor: string | null;
  actorRole: string | null;
  action: string;
  documentRef: string | null;
  certificateId: string | null;
  result: string | null;
  success: boolean;
  txHash: string | null;
  detail: Record<string, unknown> | null;
  isDemo: boolean;
}

export interface SecurityAlert {
  id: string;
  type: string;
  severity: "high" | "medium" | "low";
  message: string;
  documentRef: string | null;
  isDemo: boolean;
  status: "open" | "acknowledged";
  occurrences: number;
  firstSeen: string;
  lastSeen: string;
  acknowledgedBy: string | null;
}

export interface NetworkStatus {
  network: string;
  developmentChain: boolean;
  reachable: boolean;
  ready: boolean;
  latestBlock?: number;
  chainId?: number;
  contractAddress?: string;
  registrarAddress?: string;
  registrarAuthorized?: boolean;
  totalOnChain?: number;
  code?: string;
  message?: string | null;
}

export interface KeyVaultStatus {
  masterKey: string;
  masterKeySource: string;
  recovery: { enabled: boolean; algorithm?: string; fingerprint?: string; error?: string };
}

export interface Overview {
  stats: {
    signed: number;
    registered: number;
    verified: number;
    signatureFailures: number;
    integrityMismatches: number;
    pending: number;
    failedSubmissions: number;
    openAlerts: number;
    issuedUnsigned: number;
  };
  alerts: SecurityAlert[];
  recentEvents: AuditEvent[];
  network: NetworkStatus;
  keyVault: KeyVaultStatus;
}

export interface IssuerKey {
  id: string;
  version: number;
  algorithm: string;
  fingerprint: string;
  publicKey: string;
  status: "active" | "retired" | "revoked";
  recoverySealed: boolean;
  createdAt: string;
  approvedBy: string | null;
  revokedReason: string | null;
}

export interface Issuer {
  userId: string;
  name: string;
  userCode: string | null;
  isDemo: boolean;
  trust: "trusted" | "revoked" | "not_approved";
  activeKeyVersion: number | null;
  keys: IssuerKey[];
}

export interface PqcInfo {
  algorithms: Record<"signature" | "keyEstablishment" | "hash" | "atRest", { name: string; standard: string; purpose: string }> & { library: string };
  keyVault: KeyVaultStatus;
  issuers: Issuer[];
  signatureHistory: AuditEvent[];
}

export interface VerificationStep {
  key: string;
  label: string;
  status: "pass" | "fail" | "warn";
  explanation: string;
  data: Record<string, unknown>;
}

export interface VerificationResult {
  verdict: string;
  signature: string;
  blockchain: string;
  hashMatches: boolean;
  issuerTrusted: boolean;
  lifecycle: string | null;
  steps: VerificationStep[];
  documentRef: string;
  checkedAt: string;
}

export interface DocumentRow {
  id: string;
  name: string;
  registrationNumber: string | null;
  status: string;
  issuedAt: string | null;
  attestation: Attestation | null;
}

export interface DocumentDetail {
  certificate: { id: string; name: string; registrationNumber: string | null; status: string; validity: string; issuedAt: string | null };
  issuerApproved: boolean;
  attestation: Attestation | null;
  history: AuditEvent[];
}

const id = encodeURIComponent;

export const securityApi = {
  overview: (includeDemo: boolean) => get<Overview>(`/overview?includeDemo=${includeDemo}`),
  pqc: (includeDemo: boolean) => get<PqcInfo>(`/pqc?includeDemo=${includeDemo}`),
  approveIssuer: (userId: string) => post(`/issuers/${id(userId)}/approve`),
  rotateKey: (userId: string) => post(`/issuers/${id(userId)}/rotate`),
  revokeKey: (keyId: string, reason: string) => post(`/keys/${id(keyId)}/revoke`, { reason }),
  blockchain: (includeDemo: boolean) =>
    get<{ network: NetworkStatus; transactions: Attestation[] }>(`/blockchain?includeDemo=${includeDemo}`),
  chainRecord: (ref: string) =>
    get<{
      documentKey: string;
      onChain: { documentHash: string; signatureDigest: string; keyFingerprint: string; registrar: string; registeredAt: string; blockNumber: number } | null;
      expected: Attestation;
      matches: { documentHash: boolean; signature: boolean; issuerKey: boolean } | null;
    }>(`/blockchain/records/${id(ref)}`),
  documents: (page: number, q: string) =>
    get<{ page: number; perPage: number; total: number; rows: DocumentRow[] }>(`/documents?page=${page}&q=${encodeURIComponent(q)}`),
  document: (certId: string) => get<DocumentDetail>(`/documents/${id(certId)}`),
  sign: (certId: string) => post<Attestation>(`/documents/${id(certId)}/sign`),
  register: (certId: string) => post<Attestation>(`/documents/${id(certId)}/register`),
  verify: (certId: string, file: File | null) => post<VerificationResult>(`/documents/${id(certId)}/verify`, fileForm(file)),
  audit: (params: { page: number; q: string; action: string; failedOnly: boolean; includeDemo: boolean }) =>
    get<{ page: number; perPage: number; total: number; events: AuditEvent[] }>(
      `/audit?${new URLSearchParams({
        page: String(params.page),
        q: params.q,
        action: params.action,
        failedOnly: String(params.failedOnly),
        includeDemo: String(params.includeDemo),
      })}`,
    ),
  auditIntegrity: () => get<{ intact: boolean; checked: number; brokenAtSeq?: number; headHash?: string }>("/audit/integrity"),
  acknowledgeAlert: (alertId: string) => post(`/alerts/${id(alertId)}/acknowledge`),
  demoDocuments: () => get<Attestation[]>("/demo/documents"),
  createDemo: () => post<Attestation>("/demo/documents"),
  demoVerify: (ref: string, file: File) => post<VerificationResult>(`/demo/documents/${id(ref)}/verify`, fileForm(file)),
  demoInvalidSignature: (ref: string, method: "altered" | "foreign-key") =>
    post<VerificationResult>(`/demo/documents/${id(ref)}/invalid-signature`, { method }),
  async downloadDemo(ref: string, variant: "original" | "tampered") {
    const res = await request(`/demo/documents/${id(ref)}/file?variant=${variant}`);
    const url = URL.createObjectURL(await res.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = `${ref}-${variant}.pdf`;
    link.click();
    URL.revokeObjectURL(url);
  },
};
