import { Badge } from "@/components/ui/badge";

/**
 * Shared certificate badges.
 *
 * Before this, status / integrity / blockchain badges were hand-rolled inline in
 * Certificates.tsx and VerifyCertificate.tsx with divergent rules and hardcoded
 * colours (bg-green-600, bg-yellow-500, border-green-200 ...). These components
 * are the single source of truth for that vocabulary and use only the existing
 * semantic tokens via Badge variants — no raw colour classes.
 */

type CertificateStatus = "issued" | "revoked" | "draft" | "superseded" | (string & {});

export const CertificateStatusBadge = ({ status }: { status: CertificateStatus }) => {
  if (status === "revoked") return <Badge variant="destructive">Revoked</Badge>;
  if (status === "superseded") return <Badge variant="secondary">Superseded</Badge>;
  if (status === "issued") return <Badge variant="success">Issued</Badge>;
  return <Badge variant="secondary">{status}</Badge>;
};

/**
 * Lifecycle validity (Certificate lifecycle 2.0).
 *
 * Renders the verdict the server computed in services/lifecycle.js, never one
 * this client derives. The precedence is fixed there: SUPERSEDED > REVOKED >
 * EXPIRED > VALID. An expired certificate is still a real, viewable record for
 * its owner/provider — "Expired" is a verdict about currency, not access.
 *
 * Note this is a different question from CertificateStatusBadge above, which
 * reports the stored `status` column. Validity is a computed lifecycle state:
 * a certificate can be status "issued" and yet report EXPIRED.
 */
export type ValidityResult = "VALID" | "REVOKED" | "SUPERSEDED" | "EXPIRED" | (string & {});

export const ValidityBadge = ({ result }: { result?: ValidityResult | null }) => {
  switch (result) {
    case "VALID":
      return <Badge variant="success">Valid</Badge>;
    case "EXPIRED":
      return <Badge variant="warning">Expired</Badge>;
    case "SUPERSEDED":
      return <Badge variant="secondary">Superseded</Badge>;
    case "REVOKED":
      return <Badge variant="destructive">Revoked</Badge>;
    case "DRAFT":
      return <Badge variant="outline">Draft</Badge>;
    default:
      return <Badge variant="outline">Unknown</Badge>;
  }
};

export type IntegrityResult = "MATCH" | "MISMATCH" | "NO_FINGERPRINT" | "FILE_MISSING" | (string & {});

export const IntegrityBadge = ({ result }: { result?: IntegrityResult | null }) => {
  switch (result) {
    case "MATCH":
      return <Badge variant="success">Verified</Badge>;
    case "MISMATCH":
      return <Badge variant="destructive">Tampered</Badge>;
    case "FILE_MISSING":
      return <Badge variant="destructive">File missing</Badge>;
    case "NO_FINGERPRINT":
      return <Badge variant="secondary">No fingerprint</Badge>;
    default:
      return <Badge variant="outline">Unknown</Badge>;
  }
};

export type BlockchainResult =
  | "MATCH"
  | "MISMATCH"
  | "NOT_ANCHORED"
  | "ERROR"
  | "REVOKED"
  | "SUPERSEDED"
  | (string & {});

export const BlockchainBadge = ({ result }: { result?: BlockchainResult | null }) => {
  switch (result) {
    case "MATCH":
      return <Badge variant="success">Ledger anchor verified</Badge>;
    case "MISMATCH":
      return <Badge variant="destructive">Ledger anchor mismatch</Badge>;
    case "NOT_ANCHORED":
      return <Badge variant="secondary">Not on ledger</Badge>;
    case "ERROR":
      return <Badge variant="destructive">Ledger error</Badge>;
    // The Ethereum backend reports lifecycle state as well as hash agreement.
    // Both of these used to fall through to "Unknown", which discarded the
    // ledger's answer at exactly the point it mattered — including on the
    // public QR page, where a withdrawn certificate showed no chain verdict.
    case "REVOKED":
      return <Badge variant="destructive">Revoked on ledger</Badge>;
    case "SUPERSEDED":
      return <Badge variant="secondary">Superseded</Badge>;
    default:
      return <Badge variant="outline">Unknown</Badge>;
  }
};

/**
 * Advisory ML badges (Phase 3A).
 *
 * Deliberately worded so neither badge can be read as a verdict. The model
 * layer is advisory: it does not decide validity, revocation, authorization or
 * ledger state, and "Signal: High" is a prompt to look, not a finding of fraud.
 *
 * UNKNOWN renders as "No signal" rather than falling through to Low — the
 * missing-is-not-zero rule the analyser enforces all the way down.
 */
export type AiAdvisoryRisk = "UNKNOWN" | "LOW" | "MEDIUM" | "HIGH" | (string & {});

export const AiRiskSignalBadge = ({ level }: { level?: AiAdvisoryRisk | null }) => {
  switch (level) {
    case "HIGH":
      return <Badge variant="destructive">Signal: High</Badge>;
    case "MEDIUM":
      return <Badge variant="warning">Signal: Medium</Badge>;
    case "LOW":
      return <Badge variant="success">Signal: Low</Badge>;
    // UNKNOWN, and anything a future server adds.
    default:
      return <Badge variant="outline">No signal</Badge>;
  }
};

export type AiModelState = "ready" | "degraded" | "unavailable" | "error" | (string & {});

export const AiModelStatusBadge = ({ status }: { status?: AiModelState | null }) => {
  switch (status) {
    case "ready":
      return <Badge variant="secondary">Model ready</Badge>;
    case "degraded":
      return <Badge variant="warning">Model degraded</Badge>;
    case "unavailable":
      return <Badge variant="outline">Model unavailable</Badge>;
    case "error":
      return <Badge variant="destructive">Model error</Badge>;
    default:
      return <Badge variant="outline">Model status unknown</Badge>;
  }
};

/**
 * Chain synchronisation state (Phase 4D).
 *
 * A different question from BlockchainBadge above, which reports whether a
 * file's fingerprint agrees with its anchor. This one reports whether the
 * application's revocation state and the chain's agree — the outcome
 * backend/chainAdapter.cjs returns from reconcileRevocation(), plus the
 * `revoke_pending` value certificates.blockchain_status carries while a chain
 * write is outstanding.
 *
 * Kept out of BlockchainBadge on purpose: "Anchor verified" is a statement
 * about a hash and must not be reused for a status comparison that never
 * looked at one.
 */
export type ChainSyncState =
  | "CONSISTENT"
  | "NOT_ANCHORED"
  | "REVOKED_OFFCHAIN_ONLY"
  | "REVOKED_ONCHAIN_ONLY"
  | "SUPERSEDED_ONCHAIN"
  | "ERROR"
  | "NOT_SUPPORTED"
  // The stored column value, not a reconciliation outcome — the same state
  // seen from the row rather than from the chain.
  | "REVOKE_PENDING"
  | (string & {});

export const ChainSyncBadge = ({ state }: { state?: ChainSyncState | null }) => {
  switch (state) {
    case "CONSISTENT":
      return <Badge variant="success">Ledger in sync</Badge>;
    // No on-chain record to compare against. Not a failure, and deliberately
    // not phrased as one — most certificates are never anchored.
    case "NOT_ANCHORED":
      return <Badge variant="secondary">Not on ledger</Badge>;
    // The recoverable direction: revoked here, not yet on the chain.
    case "REVOKED_OFFCHAIN_ONLY":
    case "REVOKE_PENDING":
      return <Badge variant="warning">Ledger sync pending</Badge>;
    // The direction that is never healed automatically.
    case "REVOKED_ONCHAIN_ONLY":
      return <Badge variant="destructive">Needs review</Badge>;
    case "SUPERSEDED_ONCHAIN":
      return <Badge variant="secondary">Superseded</Badge>;
    // Same wording as BlockchainBadge's ERROR: the ledger could not be read.
    case "ERROR":
      return <Badge variant="destructive">Ledger error</Badge>;
    case "NOT_SUPPORTED":
      return <Badge variant="outline">Not applicable</Badge>;
    default:
      return <Badge variant="outline">Unknown</Badge>;
  }
};
