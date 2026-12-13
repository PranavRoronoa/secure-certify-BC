import { ReactNode, useState } from "react";
import { AlertTriangle } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  HashChip, LoadingState, TraceItem, TraceList, VerdictPlate, type VerdictState,
} from "@/components/PageParts";
import type { AuditEvent, ChainState, VerificationResult } from "@/lib/securityApi";

export const formatWhen = (iso: string | null | undefined) => {
  if (!iso) return "—";
  const date = new Date(iso);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString();
};

const CHAIN_BADGE: Record<ChainState, { label: string; variant: "success" | "warning" | "destructive" | "outline" }> = {
  CONFIRMED: { label: "Signature confirmed on chain", variant: "success" },
  PENDING: { label: "Signature awaiting confirmation", variant: "warning" },
  SUBMITTING: { label: "Submitting signature", variant: "warning" },
  FAILED: { label: "Signature registration failed", variant: "destructive" },
  NOT_SUBMITTED: { label: "Signature not on chain", variant: "outline" },
};

export const ChainBadge = ({ status }: { status: ChainState }) => (
  <Badge variant={CHAIN_BADGE[status].variant}>{CHAIN_BADGE[status].label}</Badge>
);

export const VERDICTS: Record<string, { state: VerdictState; code: string; title: string; description: string }> = {
  AUTHENTIC: { state: "valid", code: "Authentic", title: "This document is authentic", description: "It is unchanged, signed by an approved issuer and matches the blockchain record." },
  TAMPERED: { state: "altered", code: "Tampered", title: "This document has been changed", description: "It does not match what the issuer signed. Do not rely on it." },
  INVALID_SIGNATURE: { state: "altered", code: "Bad signature", title: "The signature is not valid", description: "The signature could not be confirmed with the issuer’s public key." },
  RECORD_CONFLICT: { state: "altered", code: "Conflict", title: "The records disagree", description: "The application database and the blockchain do not say the same thing. Investigate before relying on it." },
  UNTRUSTED_ISSUER: { state: "revoked", code: "Untrusted", title: "The signer is not trusted", description: "The mathematics may be correct, but this key is not an approved issuer key." },
  REVOKED: { state: "revoked", code: "Revoked", title: "This certificate was revoked", description: "The signature can be genuine and the certificate still withdrawn." },
  SUPERSEDED: { state: "superseded", code: "Superseded", title: "This certificate was replaced", description: "A newer certificate takes its place." },
  EXPIRED: { state: "expired", code: "Expired", title: "This certificate has expired", description: "It is genuine but past its validity date." },
  UNCONFIRMED: { state: "expired", code: "Unconfirmed", title: "Not fully confirmed", description: "The document and signature check out, but the blockchain record could not be confirmed." },
};

const HASH_FIELDS: Record<string, string> = {
  computed: "Fingerprint of this file",
  signed: "Fingerprint that was signed",
  chainHash: "Fingerprint on the blockchain",
  txHash: "Transaction ID",
  keyFingerprint: "Issuer key fingerprint",
  signatureDigest: "Signature digest",
};

/** The verdict plus every check that led to it, in the order they ran. */
export const VerificationReport = ({ result }: { result: VerificationResult }) => {
  const verdict = VERDICTS[result.verdict] ?? VERDICTS.UNCONFIRMED;
  return (
    <VerdictPlate state={verdict.state} code={verdict.code} title={verdict.title} description={verdict.description}>
      <TraceList>
        {result.steps.map((step) => (
          <TraceItem key={step.key} state={step.status} title={step.label} detail={step.explanation}>
            <dl className="mt-2 space-y-1.5">
              {Object.entries(HASH_FIELDS).map(([field, label]) => {
                const value = step.data[field];
                if (typeof value !== "string" || !value) return null;
                return (
                  <div key={field} className="flex flex-wrap items-center gap-2 text-xs">
                    <dt className="text-muted-foreground">{label}</dt>
                    <dd><HashChip value={value} short label={label} /></dd>
                  </div>
                );
              })}
              {typeof step.data.blockNumber === "number" && (
                <div className="flex gap-2 text-xs">
                  <dt className="text-muted-foreground">Block</dt>
                  <dd className="font-mono">{step.data.blockNumber}</dd>
                </div>
              )}
            </dl>
          </TraceItem>
        ))}
      </TraceList>
      <p className="mt-4 text-xs text-muted-foreground">
        Checked {formatWhen(result.checkedAt)}, reference <span className="font-mono">{result.documentRef}</span>
      </p>
    </VerdictPlate>
  );
};

export const ACTION_LABELS: Record<string, string> = {
  "document.hashed": "Fingerprint calculated",
  "document.signed": "Document signed",
  "document.verified": "Document verified",
  "signature.verified": "Signature checked",
  "signature.failed": "Signature check failed",
  "integrity.mismatch": "Modified document detected",
  "chain.submitted": "Sent to blockchain",
  "chain.confirmed": "Blockchain confirmed",
  "chain.failed": "Blockchain registration failed",
  "chain.reregistration": "Registration repeated",
  "issuer.approved": "Issuer approved",
  "issuer.key_rotated": "Issuer key rotated",
  "issuer.key_revoked": "Issuer key revoked",
  "alert.acknowledged": "Alert acknowledged",
  "access.denied": "Access refused",
};

export const EventTimeline = ({ events }: { events: AuditEvent[] }) => (
  <TraceList>
    {events.map((event) => (
      <TraceItem
        key={event.seq}
        state={event.success ? "pass" : "fail"}
        title={
          <span className="inline-flex flex-wrap items-center gap-2">
            {ACTION_LABELS[event.action] ?? event.action}
            {event.isDemo && <Badge variant="outline">Demo</Badge>}
          </span>
        }
        meta={formatWhen(event.at)}
        detail={[
          event.result && `Result: ${event.result.replace(/_/g, " ").toLowerCase()}`,
          event.actor && `by ${event.actor}`,
          event.documentRef,
        ].filter(Boolean).join(", ")}
      >
        {event.txHash && <div className="mt-1.5"><HashChip value={event.txHash} short label="transaction ID" /></div>}
      </TraceItem>
    ))}
  </TraceList>
);

/** Loading, failure with retry, or the content. */
export function QueryState<T>({
  query,
  children,
}: {
  query: { data?: T; error: unknown; isLoading: boolean; refetch: () => unknown };
  children: (data: T) => ReactNode;
}) {
  if (query.isLoading) return <LoadingState label="Loading" />;
  if (query.data === undefined) {
    return (
      <div role="alert" className="flex flex-col items-start gap-3 rounded-xl border border-destructive/35 bg-destructive/[0.06] p-5">
        <p className="flex items-center gap-2 text-sm font-medium">
          <AlertTriangle className="h-4 w-4 text-destructive" aria-hidden="true" />
          {query.error instanceof Error ? query.error.message : "This could not be loaded."}
        </p>
        <Button variant="outline" size="sm" onClick={() => query.refetch()}>Try again</Button>
      </div>
    );
  }
  return <>{children(query.data)}</>;
}

export const Pager = ({ page, perPage, total, onPage }: { page: number; perPage: number; total: number; onPage: (p: number) => void }) => {
  const pages = Math.max(1, Math.ceil(total / perPage));
  return (
    <div className="flex items-center justify-between gap-3 pt-3 text-xs text-muted-foreground">
      <span>{total} result{total === 1 ? "" : "s"}, page {page} of {pages}</span>
      <div className="flex gap-2">
        <Button variant="outline" size="sm" disabled={page <= 1} onClick={() => onPage(page - 1)}>Previous</Button>
        <Button variant="outline" size="sm" disabled={page >= pages} onClick={() => onPage(page + 1)}>Next</Button>
      </div>
    </div>
  );
};

/** A file picker that reports the chosen file and shows its name. */
export const FilePick = ({ id, label, onFile }: { id: string; label: string; onFile: (file: File | null) => void }) => {
  const [name, setName] = useState("");
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="text-sm font-medium">{label}</label>
      <input
        id={id}
        type="file"
        accept=".pdf,.png,.jpg,.jpeg"
        className="block w-full max-w-md cursor-pointer rounded-md border border-input bg-card p-1.5 text-sm file:mr-3 file:rounded file:border-0 file:bg-muted file:px-3 file:py-1 file:text-sm file:font-medium"
        onChange={(e) => {
          const file = e.target.files?.[0] ?? null;
          setName(file?.name ?? "");
          onFile(file);
        }}
      />
      {name && <p className="text-xs text-muted-foreground">Selected: {name}</p>}
    </div>
  );
};
