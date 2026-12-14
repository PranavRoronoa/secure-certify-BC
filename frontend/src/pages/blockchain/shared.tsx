import { ReactNode } from "react";
import { CheckCircle2, XCircle } from "lucide-react";
import { cn } from "@/lib/utils";

export type Source = "real" | "simulation" | "application";

const SOURCES: Record<Source, { label: string; className: string }> = {
  real: { label: "Real data · Bitcoin mainnet", className: "border-success/40 bg-success/10 text-success" },
  simulation: { label: "Simulation · sample records, not real", className: "border-warning/50 bg-warning/10 text-warning" },
  application: { label: "This application · private development chain", className: "border-primary/40 bg-primary/10 text-primary" },
};

/** Says where what is on screen comes from. Every section carries one. */
export const SourceTag = ({ source }: { source: Source }) => (
  <span className={cn("inline-flex items-center rounded-full border px-3 py-1 text-xs font-bold", SOURCES[source].className)}>
    {SOURCES[source].label}
  </span>
);

export const Check = ({ ok, children }: { ok: boolean; children: ReactNode }) => (
  <li className="flex items-start gap-2 text-sm">
    {ok
      ? <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-success" aria-hidden="true" />
      : <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" aria-hidden="true" />}
    <span><span className="sr-only">{ok ? "Passed: " : "Failed: "}</span>{children}</span>
  </li>
);

/** A hash with its leading zeros picked out, since they are the proof of work. */
export const Hash = ({ value, short = false, className }: { value: string; short?: boolean; className?: string }) => {
  const shown = short ? `${value.slice(0, 6)}…${value.slice(-12)}` : value;
  const zeros = shown.length - shown.replace(/^0+/, "").length;
  return (
    <span className={cn("hash break-all", className)} title={value}>
      <span className="opacity-45">{shown.slice(0, zeros)}</span>{shown.slice(zeros)}
    </span>
  );
};

export const Failure = ({ error, onRetry }: { error: Error; onRetry?: () => void }) => (
  <div role="alert" className="rounded-xl border border-destructive/40 bg-destructive/10 p-4 text-sm">
    <p>{error.message}</p>
    {onRetry && <button type="button" className="mt-2 font-semibold underline underline-offset-4" onClick={onRetry}>Try again</button>}
  </div>
);

export const btc = (sats: number) => `${(sats / 1e8).toFixed(8)} BTC`;
export const when = (iso: string) => new Date(iso).toLocaleString();
