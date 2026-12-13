import type { SecuritySummaryData } from "@/components/SecuritySummary";
// Client for the authenticated certificate-file/sharing endpoints added in
// backend/certificateAccess.cjs. These are plain REST routes (not shaped like
// the generic Supabase-mock table query builder in
// integrations/supabase/client.ts), since they perform server-side User ID
// resolution and file streaming rather than a table CRUD operation.
// API base URL. Empty string (Docker/nginx same-origin) sends requests to the
// current origin, which the reverse proxy forwards to the backend. Falls back
// to the local dev backend when VITE_API_URL is not set at build time.
const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:3001";

function authHeaders(): HeadersInit {
  const token = localStorage.getItem("supabase.auth.token") || "";
  return { Authorization: `Bearer ${token}` };
}

async function parseErrorMessage(res: Response): Promise<string> {
  try {
    const body = await res.json();
    return body.error || `Request failed (${res.status})`;
  } catch {
    return `Request failed (${res.status})`;
  }
}

// Fetches a certificate file through the authenticated file route and opens
// it in a new tab. Replaces direct window.open(cert.file_url, ...), which
// relied on the file being publicly reachable.
//
// disposition=inline asks the server to authorize this as a *view*, so a
// share carrying 'view' but not 'download' can still open the certificate.
export async function openCertificateFile(certificateId: string): Promise<void> {
  const res = await fetch(`${API_URL}/api/certificates/${certificateId}/download?disposition=inline`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));

  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  window.open(url, "_blank");
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

// The permissions the backend already understands and enforces per grant
// (backend/grants.cjs VALID_PERMISSIONS). Declared here so the sharing form
// cannot offer a value the server would silently drop.
export type SharePermission = "view" | "verify" | "download";

export interface ShareCertificatesInput {
  certificateIds: string[];
  interviewerUserCode: string;
  expiresAt?: string | null;
  // Optional: omitting it makes the server fall back to all three
  // permissions, which is exactly the behaviour that existed before this
  // field was added.
  permissions?: SharePermission[];
}

export async function shareCertificates(input: ShareCertificatesInput) {
  const res = await fetch(`${API_URL}/api/certificates/share`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: JSON.stringify(input),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  return res.json();
}

export async function revokeCertificateAccess(grantId: string) {
  const res = await fetch(`${API_URL}/api/certificates/revoke-access`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: JSON.stringify({ grantId }),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  return res.json();
}

export interface CertificateShare {
  id: string;
  certificateId: string;
  certificateName: string;
  interviewerName: string | null;
  interviewerEmail: string | null;
  interviewerUserCode: string | null;
  permissions: string[];
  grantedAt: string;
  expiresAt: string | null;
  revokedAt: string | null;
  active: boolean;
}

export async function fetchMyShares(): Promise<CertificateShare[]> {
  const res = await fetch(`${API_URL}/api/certificates/my-shares`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  const body = await res.json();
  return body.data as CertificateShare[];
}

export interface CertificateAccessEntry {
  certificateId: string;
  permissions: SharePermission[];
}

// The caller's own active grants, used purely to decide which action controls
// to render. Never an authorization decision: every action route re-checks
// permission server-side, so a tampered response grants nothing.
export async function fetchMyAccess(): Promise<CertificateAccessEntry[]> {
  const res = await fetch(`${API_URL}/api/certificates/my-access`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  const body = await res.json();
  return body.data as CertificateAccessEntry[];
}

// Public QR verification reports the integrity verdict only. The SHA-256
// values behind it are deliberately not sent to an unauthenticated caller —
// see the note on the /verify/:token route in backend/certificateAccess.cjs.
// Declaring them here anyway would be a trap: they would type as `string` and
// arrive as `undefined`.
export interface QrVerificationIntegrity {
  result: "MATCH" | "MISMATCH" | "NO_FINGERPRINT" | "FILE_MISSING";
}

export interface QrVerificationBlockchain {
  result: "MATCH" | "NOT_ANCHORED" | "MISMATCH" | "ERROR";
  txHash: string | null;
  anchoredAt: string | null;
}

// --- Certificate lifecycle 2.0 (validity + audit trail) --------------------
//
// The server computes validity centrally (server/services/lifecycle.js) with a
// fixed precedence: SUPERSEDED > REVOKED > EXPIRED > VALID. The client only
// renders what the server reports; it never decides a verdict itself. An
// expired certificate stays viewable/downloadable by its owner/provider — the
// verdict is reported, access is not removed.
export type CertificateValidityResult =
  | "VALID"
  | "REVOKED"
  | "SUPERSEDED"
  | "EXPIRED"
  | (string & {});

export interface CertificateSupersededBy {
  certificateId: string;
  certificateName: string | null;
  issuedAt: string | null;
}

export interface CertificateValidity {
  result: CertificateValidityResult;
  validUntil: string | null;
  supersededBy: CertificateSupersededBy | null;
}

export interface QrVerificationResult {
  result: "VALID" | "REVOKED" | "SUPERSEDED" | "EXPIRED" | "DRAFT" | "FILE_INTEGRITY_MISMATCH" | "FILE_MISSING" | "NOT_FOUND" | "INVALID" | "ERROR";
  reference?: string;
  certificateName?: string;
  studentUid?: string;
  certificateStatus?: string;
  issuedAt?: string;
  validUntil?: string | null;
  fileType?: string;
  integrity?: QrVerificationIntegrity;
  blockchain?: QrVerificationBlockchain;
  validity?: CertificateValidity;
  security?: SecuritySummaryData;
}

// Public QR verification lookup — intentionally unauthenticated (no bearer
// token sent), since anyone scanning a certificate's QR code must be able to
// verify it, not only people with an account on this platform.
export async function verifyByQrToken(token: string): Promise<QrVerificationResult> {
  const res = await fetch(`${API_URL}/api/verify/${encodeURIComponent(token)}`);
  const body = await res.json();
  return body.data as QrVerificationResult;
}

export interface OcrData {
  studentName: string | null;
  studentId: string | null;
  certificateName: string | null;
  institution: string | null;
  course: string | null;
  issueDate: string | null;
  completionDate: string | null;
  certificateNumber: string | null;
  grade: string | null;
  confidence: Record<string, number>;
  overallConfidence: number;
  rawTextLength?: number;
  error?: string | null;
}

export interface AiFinding {
  type: string;
  severity: "LOW" | "MEDIUM" | "HIGH";
  message: string;
  evidence: string | null;
}

// --- Advisory ML block (Phase 3A) ----------------------------------------
//
// Reported by backend/certificateAnalysis.cjs as a SEPARATE `ai` object beside
// the rule-based verdict, never merged into it. These types mirror the
// allow-list `summariseAiEnvelope()` copies and nothing more — the model layer
// is contractually incapable of reporting integrity, validity, revocation,
// authorization or ledger state, and this type must not invite a caller to
// look for such a field.

// "ready"/"degraded" mean a model actually scored the document; "unavailable"
// and "error" mean it did not. The unions stay open (`string & {}`) because a
// server that grows a fifth state must not silently type-error the client into
// treating it as one of these four.
export type AiModelStatus = "ready" | "degraded" | "unavailable" | "error" | (string & {});

// UNKNOWN is not LOW. "No signal" and "looked and found nothing" are different
// answers and must never render identically.
export type AiRiskLevel = "UNKNOWN" | "LOW" | "MEDIUM" | "HIGH" | (string & {});

export interface AiAdvisoryModel {
  name: string;
  version: string | null;
  // Provenance fields the server records. They are model internals and are
  // deliberately NOT rendered — typed only so the shape stays honest.
  artifactSha256: string | null;
  trainedAt: string | null;
  pipelineStages: string[];
  featureSchemaVersion: string | null;
  featureSchemaFingerprint: string | null;
  modelView: string | null;
}

// The `evidence_summary` indicator's payload: a digest of what the model
// actually measured, built from feature names and booleans only.
export interface AiAdvisoryEvidence {
  features_measured?: number;
  features_total?: number;
  ocr_status?: string | null;
  flags?: Record<string, boolean | number | string | null>;
}

export interface AiAdvisoryError {
  code: string | null;
  message: string | null;
}

export interface AiAdvisory {
  available: boolean;
  modelStatus: AiModelStatus;
  riskLevel: AiRiskLevel;
  // Null, never 0. A zero would read as a clean bill of health; missing means
  // the model produced no number at all.
  fraudProbability: number | null;
  // Raw and uncalibrated — NOT a probability, and must not be shown as one.
  anomalyScore: number | null;
  model: AiAdvisoryModel | null;
  evidence: AiAdvisoryEvidence | null;
  error: AiAdvisoryError | null;
  // Absent (not null) on the "no envelope at all" branch of the summariser.
  durationMs?: number | null;
  advisory: boolean;
  authoritative: boolean;
  note: string;
}

export interface AiAnalysis {
  // The rule-based verdict. Unchanged by Phase 3A: the model does not vote on
  // riskLevel, score or findings.
  riskLevel: "LOW" | "MEDIUM" | "HIGH";
  score: number;
  findings: AiFinding[];
  summary: string;
  recommendation: string;
  // Optional: analyses cached before Phase 3A have no `ai` block at all.
  ai?: AiAdvisory | null;
  disclaimer: string;
}

export interface CertificateAnalysis {
  ocrStatus: "completed" | "failed" | "unsupported_format" | null;
  ocrData: OcrData | null;
  aiAnalysis: AiAnalysis | null;
  processedAt: string | null;
}

// Advisory OCR/AI analysis (Phase 6). Authenticated and gated by the same
// ownership/grant rules as verify-integrity — never a public endpoint.
export async function fetchCertificateAnalysis(
  certificateId: string,
  reanalyze = false,
): Promise<CertificateAnalysis> {
  const res = await fetch(
    `${API_URL}/api/certificates/${certificateId}/analysis${reanalyze ? "?reanalyze=true" : ""}`,
    { headers: authHeaders() },
  );
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  const body = await res.json();
  return body.data as CertificateAnalysis;
}

export interface BlockchainAnchorResult {
  status: "anchored";
  txHash: string;
  anchoredAt: string;
  certificateReference: string;
  alreadyAnchored: boolean;
}

// Anchors the certificate's existing SHA-256 fingerprint on the local
// blockchain ledger. Restricted server-side to owner/provider/admin.
export async function anchorCertificateOnBlockchain(certificateId: string): Promise<BlockchainAnchorResult> {
  const res = await fetch(`${API_URL}/api/certificates/${certificateId}/blockchain/anchor`, {
    method: "POST",
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  const body = await res.json();
  return body.data as BlockchainAnchorResult;
}

export interface BlockchainVerifyResult {
  result: "MATCH" | "NOT_ANCHORED" | "MISMATCH" | "ERROR";
  reason?: string;
  fileIntegrity?: string;
  certificateRevoked?: boolean;
  anchor?: {
    txHash: string;
    anchoredAt: string;
    anchoredHash: string;
    certificateReference: string;
  } | null;
}

// Verifies the certificate's CURRENT file fingerprint (recomputed
// server-side, never trusted from this client) against its blockchain
// anchor. Follows the same authorization rule as verify-integrity/analysis.
export async function verifyCertificateOnBlockchain(certificateId: string): Promise<BlockchainVerifyResult> {
  const res = await fetch(`${API_URL}/api/certificates/${certificateId}/blockchain/verify`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  const body = await res.json();
  return body.data as BlockchainVerifyResult;
}

// What the server reports about mirroring the revocation to the ledger.
//
// `attempted` is the field that matters, not `synced`. On the default local
// backend — and for a certificate that was never anchored, or has no
// verification reference — nothing is supposed to be mirrored at all, so the
// server returns attempted:false with a plain reason. Treating that as a
// failure would warn about a chain on every revocation in a configuration that
// has no chain. A real problem is attempted:true with synced:false: the write
// was issued and did not land, which is the drift the server records as
// revoke_pending.
export interface RevokeChainReport {
  backend: "local" | "ethereum" | (string & {});
  attempted: boolean;
  synced: boolean;
  txHash: string | null;
  error: { code: string; message: string } | null;
  reason?: string;
  remediation?: string;
  /** Set only on the idempotent path (a re-sync of an already-revoked row). */
  retried?: boolean;
}

export interface RevokeCertificateResult {
  status: "revoked";
  revokedAt: string;
  alreadyRevoked: boolean;
  // Sits beside `data` in the response rather than inside it, and used to be
  // dropped here — so a revocation whose on-chain mirror failed reached the UI
  // looking like an unqualified success.
  blockchain: RevokeChainReport | null;
}

// Revokes a certificate. Restricted server-side to the owning student, the
// issuing provider, or an admin — an interviewer can never call this
// successfully regardless of any grant permission they hold.
export async function revokeCertificate(certificateId: string): Promise<RevokeCertificateResult> {
  const res = await fetch(`${API_URL}/api/certificates/${certificateId}/revoke`, {
    method: "POST",
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  const body = await res.json();
  return {
    ...(body.data as Omit<RevokeCertificateResult, "blockchain">),
    blockchain: (body.blockchain as RevokeChainReport | undefined) ?? null,
  };
}

// Saves the certificate file to disk. Uses the exact same authenticated
// endpoint and blob as openCertificateFile — the only difference is the
// disposition: openCertificateFile opens the file in a tab for viewing, this
// one downloads it. Previously the "View" and "Download" buttons both called
// openCertificateFile, so they were two controls doing the identical thing.
export async function downloadCertificateFile(
  certificateId: string,
  fileName: string,
): Promise<void> {
  const res = await fetch(`${API_URL}/api/certificates/${certificateId}/download`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));

  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = fileName;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

// The server returns the same shape from computeIntegrityResult() for both the
// public QR route and this authenticated one, so the type is aliased rather
// than duplicated. `validity` joins the authenticated response only: the
// public route reports the verdict under `validity` too, but on the integrity
// endpoint the authenticated caller is the owner/provider/admin who may read
// the certificate's full lifecycle state.
export interface CertificateIntegrityResult extends QrVerificationIntegrity {
  validity?: CertificateValidity;
}

// Recomputes the certificate file's SHA-256 on the server and compares it with
// the fingerprint stored at issuance. Never sends or trusts a client-side hash.
// Same ownership/grant authorization as verify-integrity's sibling routes.
export async function verifyCertificateIntegrity(
  certificateId: string,
): Promise<CertificateIntegrityResult> {
  const res = await fetch(`${API_URL}/api/certificates/${certificateId}/verify-integrity`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  const body = await res.json();
  return body.data as CertificateIntegrityResult;
}

// --- IPFS publication -----------------------------------------------------
//
// Publishing a certificate to IPFS is an IRREVERSIBLE PUBLIC DISCLOSURE, and
// this client is deliberately shaped so it cannot happen by accident.
//
// backend/ipfsStorage.cjs states the model plainly: a CID is a capability, so
// anyone who learns it can fetch the bytes from any gateway with no account,
// no grant and no audit trail, and unpinning cannot recall it. The backend
// therefore requires all three of an operator-enabled deployment, an
// owner/provider/admin actor, and an explicit per-request consent flag. None
// of that is weakened here: the server re-checks every one of them, and this
// function only refuses earlier.
//
// It stays COMPLEMENTARY. Nothing else in this module changes: the local file
// behind /certificates/:id/download remains what the application views,
// verifies, shares and revokes.
export interface IpfsPublishResult {
  cid: string;
  bytes: number;
  pinned: boolean;
  publishedAt: string;
  // The server's own wording for what publication means, reproduced rather
  // than paraphrased.
  warning: string;
}

// The server's success payload also carries `apiUrl` (the IPFS endpoint, which
// can legitimately embed a credential for a hosted pinning API) and a `sha256`
// of the published bytes. Neither is copied out below, so neither can reach a
// component, let alone the DOM — the narrowing is the point of building the
// result field by field instead of returning `body.data`.
export async function publishCertificateToIpfs(
  certificateId: string,
  consentToPublicDisclosure: boolean,
): Promise<IpfsPublishResult> {
  // Checked here, not only in the dialog. A caller that has not obtained an
  // explicit acknowledgement never reaches the network at all — a request the
  // server would answer with IPFS_CONSENT_REQUIRED is not worth sending, and
  // the gate should not live in one component's state alone.
  if (consentToPublicDisclosure !== true) {
    throw new Error(
      "Publishing to IPFS makes this certificate permanently public, so it requires "
        + "explicit consent. Nothing was sent.",
    );
  }

  const res = await fetch(`${API_URL}/api/certificates/${certificateId}/ipfs/publish`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    // The exact field name the server gates on. Sent as a literal `true`
    // rather than the parameter, so the value on the wire is the value that
    // was just checked.
    body: JSON.stringify({ consentToPublicDisclosure: true }),
  });

  if (!res.ok) {
    // parseErrorMessage reads `error` only. The IPFS_DISABLED branch also
    // returns a `backend` block describing the endpoint, whether a credential
    // is configured and the rest of the operator's configuration; it is
    // deliberately never read here.
    throw new Error(await parseErrorMessage(res));
  }

  const body = await res.json();
  const data = body?.data;
  // A 200 is not a publication. The CID is the only evidence that bytes
  // actually landed and were pinned, so an unexpected shape is reported as a
  // failure rather than rendered as a success with an empty identifier.
  if (!data || typeof data.cid !== "string" || data.cid.length === 0) {
    throw new Error(
      "The server did not return a content identifier, so this certificate is not "
        + "confirmed to have been published.",
    );
  }

  return {
    cid: data.cid,
    bytes: typeof data.bytes === "number" ? data.bytes : 0,
    pinned: data.pinned === true,
    publishedAt: typeof data.publishedAt === "string" ? data.publishedAt : "",
    warning: typeof data.warning === "string" ? data.warning : "",
  };
}

// --- Certificate supersession (Phase 4D) ----------------------------------
//
// Replacing a certificate with a corrected one. The endpoint already exists
// (POST /certificates/:id/blockchain/supersede in backend/certificateAccess.cjs)
// and owns every decision that matters: who may act — the owning student, the
// issuing provider or an admin, never an interviewer holding a grant — whether
// the replacement verifiably matches its recorded fingerprint, and whether the
// chain will accept the transaction at all. None of that is re-implemented
// here; this client only refuses the one case it can answer without asking,
// and narrows what comes back.
//
// Supersession is NOT revocation. The original stays a real, historically
// queryable record whose fingerprint and anchor are untouched; what changes is
// that the chain now names a replacement for it. Nothing in this module
// changes for the replacement — it remains downloadable, verifiable, shareable
// and revocable exactly as before.
export interface SupersedeCertificateResult {
  superseded: true;
  // Echoed back by the server as oldCertificateId / newCertificateId. Kept
  // under names that say which is which, so a caller cannot update the wrong
  // row by reading the wrong field.
  supersededCertificateId: string;
  replacementCertificateId: string;
}

export async function supersedeCertificate(
  certificateId: string,
  replacementCertificateId: string,
): Promise<SupersedeCertificateResult> {
  if (!certificateId || !replacementCertificateId) {
    throw new Error("A replacement certificate must be selected. Nothing was sent.");
  }
  // The server rejects this too (400, "A certificate cannot supersede itself").
  // Refusing here means the request is never made, rather than made and
  // refused — the same shape as the IPFS consent gate below.
  if (certificateId === replacementCertificateId) {
    throw new Error("A certificate cannot supersede itself. Nothing was sent.");
  }

  const res = await fetch(`${API_URL}/api/certificates/${certificateId}/blockchain/supersede`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    // The exact and only field the route reads.
    body: JSON.stringify({ replacementCertificateId }),
  });

  if (!res.ok) throw new Error(await parseErrorMessage(res));

  const body = await res.json();
  const data = body?.data;
  // A 200 is not a supersession. The server sets superseded:true only after the
  // transaction confirmed and both rows were written, so anything else — an
  // unexpected shape, or a pair of identifiers that are not the ones this call
  // asked about — is reported as a failure rather than rendered as success.
  if (
    !data
    || data.superseded !== true
    || data.oldCertificateId !== certificateId
    || data.newCertificateId !== replacementCertificateId
  ) {
    throw new Error(
      "The server did not confirm this supersession, so this certificate is not "
        + "confirmed to have been superseded.",
    );
  }

  // txHash and backend are present in the payload and are deliberately not
  // copied out: they are transaction/infrastructure internals with no part to
  // play in the UI, and the narrowing is why the result is built field by
  // field instead of returning `body.data`.
  return {
    superseded: true,
    supersededCertificateId: data.oldCertificateId,
    replacementCertificateId: data.newCertificateId,
  };
}

// --- Blockchain reconciliation (Phase 4D) ---------------------------------
//
// POST /certificates/:id/blockchain/reconcile already exists and already owns
// every decision. It asks the chain what it believes, compares that with the
// application's own revocation state, and — only for the one recoverable
// direction, and only when asked — re-sends the chain write that previously
// failed. None of that comparison is reproduced here: this client sends the
// request the route expects and narrows what comes back.
//
// The lifecycle it reports is the one backend/certificateChainSync.cjs
// describes: the database is written FIRST and never rolled back, so a
// revocation is always real in the application; what can lag is the anchor.
// A certificate whose chain write failed sits at blockchain_status
// 'revoke_pending', and reconciliation reports REVOKED_OFFCHAIN_ONLY until a
// retry lands.
export type BlockchainReconcileState =
  | "CONSISTENT"
  | "NOT_ANCHORED"
  | "REVOKED_OFFCHAIN_ONLY"
  | "REVOKED_ONCHAIN_ONLY"
  | "SUPERSEDED_ONCHAIN"
  | "ERROR"
  // Reported by backend/ledger.cjs when the deployment is not using a chain at
  // all: the local hash-linked ledger has no revocation concept to compare
  // against, so it says so rather than inventing agreement.
  | "NOT_SUPPORTED"
  // Open, deliberately: a server that grows an eighth state must not be typed
  // into one of these seven by a client that has never heard of it.
  | (string & {});

export interface BlockchainReconcileResult {
  state: BlockchainReconcileState;
  // The application's own revocation state, as the server read it from the
  // row — not something this client decides.
  databaseRevoked: boolean;
  // null where the backend cannot answer the question (NOT_SUPPORTED).
  consistent: boolean | null;
  // Whether THIS call asked for the chain write to be retried.
  retryRequested: boolean;
  // True only when the server confirmed the chain now records the revocation.
  // Never inferred from a 200, and never from a retry that was not requested.
  retrySynced: boolean;
}

export async function reconcileCertificateBlockchain(
  certificateId: string,
  retry = false,
): Promise<BlockchainReconcileResult> {
  if (!certificateId) {
    throw new Error("No certificate was selected. Nothing was sent.");
  }

  const res = await fetch(`${API_URL}/api/certificates/${certificateId}/blockchain/reconcile`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    // The exact and only field the route reads, and it reads it as a literal
    // `true`. Sent as a boolean rather than omitted, so a read-only check is
    // an explicit `retry: false` on the wire.
    body: JSON.stringify({ retry: retry === true }),
  });

  if (!res.ok) throw new Error(await parseErrorMessage(res));

  const body = await res.json();
  const data = body?.data;
  const reconciliation = data?.reconciliation;
  // A 200 is not an answer. Without a state there is nothing to say about the
  // chain, and saying nothing is the only honest outcome — reporting an empty
  // result would render as a clean comparison that never happened.
  if (!reconciliation || typeof reconciliation.state !== "string" || reconciliation.state.length === 0) {
    throw new Error(
      "The server did not report a blockchain reconciliation result, so nothing is "
        + "known about this certificate's blockchain record.",
    );
  }

  // Deliberately NOT copied out of the payload:
  //   * `reason` on the ERROR branch — it is the adapter's own message, which
  //     names the RPC endpoint the operator configured;
  //   * `supersededBy` — an on-chain reference;
  //   * `retry.txHash` and `retry.error.message` — a transaction hash and a
  //     chain error that can carry the same endpoint;
  //   * `backend` — the ledger this deployment runs.
  // The narrowing is why the result is built field by field instead of
  // returning `body.data`.
  return {
    state: reconciliation.state,
    databaseRevoked: reconciliation.databaseRevoked === true,
    consistent: typeof reconciliation.consistent === "boolean" ? reconciliation.consistent : null,
    retryRequested: retry === true,
    // Both halves matter. `retry === true` means a retry that was never asked
    // for cannot be reported as one, whatever the response says; `synced ===
    // true` means only the server's own confirmation counts as a sync.
    retrySynced: retry === true && data?.retry?.synced === true,
  };
}

// --- Editable metadata (Certificate lifecycle 2.0) --------------------------
//
// PATCH /certificates/:id — the ONLY route that can change a certificate's
// metadata (certificate_name, valid_until). The server owns the allowlist:
// fingerprint, references, identifiers and lifecycle state arrive unchanged
// whether or not this client asks for them, and this function deliberately
// sends only what the caller chose. Setting valid_until to a past date is
// allowed — the certificate simply reads as EXPIRED from then on.
export interface UpdateCertificateMetaInput {
  certificate_name?: string;
  valid_until?: string | null;
}

export interface UpdateCertificateMetaResult {
  id: string;
  certificate_name: string;
  valid_until: string | null;
  updatedFields: string[];
}

export async function updateCertificateMeta(
  certificateId: string,
  changes: UpdateCertificateMetaInput,
): Promise<UpdateCertificateMetaResult> {
  const res = await fetch(`${API_URL}/api/certificates/${encodeURIComponent(certificateId)}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: JSON.stringify(changes),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  const body = await res.json();
  return body.data as UpdateCertificateMetaResult;
}

// --- Audit trail (Certificate lifecycle 2.0) --------------------------------
//
// Certificate activity is append-only and only reachable here — it is *not* a
// column the generic query API returns, so it never decorates a public list.
// The server restricts this read to the owning student, the issuing provider
// or an admin; an interviewer holding a grant cannot call it.
export interface CertificateEvent {
  action: string;
  at: string | null;
  by: string | null;
  detail: unknown;
}

export async function fetchCertificateEvents(certificateId: string): Promise<CertificateEvent[]> {
  const res = await fetch(`${API_URL}/api/certificates/${encodeURIComponent(certificateId)}/events`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  const body = await res.json();
  const events = body?.data?.events;
  return Array.isArray(events) ? (events as CertificateEvent[]) : [];
}
