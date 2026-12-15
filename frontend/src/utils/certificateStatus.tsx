import {
  ValidityBadge,
  IntegrityBadge,
  BlockchainBadge,
  CertificateStatusBadge,
} from "@/components/CertificateBadges";

/**
 * Provider panel status vocabulary.
 *
 * Mirrors the server's own statuses for the provider endpoints (see
 * server/routes/certificateAccess.js). The components below render whatever
 * the server reports; the constants exist so filters, ordering and table
 * columns stay in one place and never invent a status of their own.
 */

export const VALIDITY_STATUSES = ["VALID", "EXPIRED", "REVOKED", "SUPERSEDED", "DRAFT"] as const;
export const INTEGRITY_STATUSES = ["MATCH", "MISMATCH", "NO_FINGERPRINT", "FILE_MISSING"] as const;
export const LEDGER_STATUSES = ["MATCH", "MISMATCH", "NOT_ANCHORED", "ERROR"] as const;

export type ValidityStatus = (typeof VALIDITY_STATUSES)[number] | (string & {});
export type IntegrityStatus = (typeof INTEGRITY_STATUSES)[number] | (string & {});
export type LedgerStatus = (typeof LEDGER_STATUSES)[number] | (string & {});

export const VALIDITY_LABELS: Record<string, string> = {
  VALID: "Valid",
  EXPIRED: "Expired",
  REVOKED: "Revoked",
  SUPERSEDED: "Superseded",
  DRAFT: "Draft",
};

export const INTEGRITY_LABELS: Record<string, string> = {
  MATCH: "Verified",
  MISMATCH: "Tampered",
  NO_FINGERPRINT: "No fingerprint",
  FILE_MISSING: "File missing",
};

export const LEDGER_LABELS: Record<string, string> = {
  MATCH: "Ledger anchor verified",
  MISMATCH: "Ledger anchor mismatch",
  NOT_ANCHORED: "Not on ledger",
  ERROR: "Ledger error",
};

export const ATTENTION_LABELS: Record<string, string> = {
  integrity_mismatch: "File tampered since issuance",
  file_missing: "Certificate file no longer present",
  expired: "Certificate has expired",
  revoke_pending: "Revocation pending ledger sync",
  not_protected: "Certificate is not on the ledger",
};

const ATTENTION_ORDER = [
  "integrity_mismatch",
  "file_missing",
  "expired",
  "revoke_pending",
  "not_protected",
];

export function attentionLabel(reason: string): string {
  return ATTENTION_LABELS[reason] || reason.replace(/_/g, " ");
}

export function attentionRank(reason: string): number {
  const idx = ATTENTION_ORDER.indexOf(reason);
  return idx === -1 ? ATTENTION_ORDER.length : idx;
}

// ── Badge components (thin re-exports with provider-typed props) ────────────

export function ValidityStatusBadge({ result }: { result?: ValidityStatus | null }) {
  return <ValidityBadge result={result} />;
}

export function IntegrityStatusBadge({ result }: { result?: IntegrityStatus | null }) {
  return <IntegrityBadge result={result} />;
}

export function LedgerStatusBadge({ result }: { result?: LedgerStatus | null }) {
  return <BlockchainBadge result={result} />;
}

export function IssuedStatusBadge({ status }: { status?: string }) {
  return <CertificateStatusBadge status={status} />;
}