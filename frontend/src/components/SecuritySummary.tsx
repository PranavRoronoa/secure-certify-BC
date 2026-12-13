import { ShieldAlert, ShieldCheck } from "lucide-react";
import { cn } from "@/lib/utils";

export interface SecuritySummaryData {
  signed: boolean | null;
  verdict?: string;
  algorithm?: string;
  signature?: string;
  issuerTrusted?: boolean;
  blockchain?: string;
}

/** Signature and blockchain state on the verification pages. Silent for unsigned certificates. */
export const SecuritySummary = ({ security }: { security?: SecuritySummaryData | null }) => {
  if (!security?.signed) return null;
  const good = security.verdict === "AUTHENTIC";
  const failed = ["TAMPERED", "INVALID_SIGNATURE", "RECORD_CONFLICT", "UNTRUSTED_ISSUER"].includes(security.verdict ?? "");
  const Icon = good ? ShieldCheck : ShieldAlert;
  return (
    <div
      className={cn(
        "flex items-start gap-3 rounded-lg border p-4 text-left",
        good ? "border-success/30 bg-success/[0.06]" : failed ? "border-destructive/35 bg-destructive/[0.06]" : "border-warning/35 bg-warning/[0.07]",
      )}
    >
      <Icon className={cn("mt-0.5 h-5 w-5 shrink-0", good ? "text-success" : failed ? "text-destructive" : "text-warning")} aria-hidden="true" />
      <div className="min-w-0 text-sm">
        <p className="font-medium">
          {good ? "Quantum-resistant signature and its chain record confirmed" : failed ? "Security check failed" : "Security check not fully confirmed"}
        </p>
        <ul className="mt-1 space-y-0.5 text-muted-foreground">
          <li>
            {security.algorithm} signature: {security.signature === "VALID" ? "valid for this file" : security.signature === "NOT_FOR_THIS_FILE" ? "does not cover this file (it is not the signed original)" : "invalid"}
          </li>
          <li>Issuer key: {security.issuerTrusted ? "approved" : "not trusted"}</li>
          <li>Signature record on chain: {security.blockchain === "MATCH" ? "matching record" : (security.blockchain ?? "unknown").replace(/_/g, " ").toLowerCase()}</li>
        </ul>
      </div>
    </div>
  );
};
