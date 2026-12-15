import { ReactNode, useState } from "react";
import { Check, Copy, Loader2, Minus, X, type LucideIcon } from "lucide-react";
import { Rosette } from "@/components/record/Rosette";
import { cn } from "@/lib/utils";

/**
 * The shared pieces every screen is built from: page frame and title, record
 * sheets, tallies, the verdict sheet, check lists and the empty/loading states.
 */

export const PageContainer = ({ children, className }: { children: ReactNode; className?: string }) => (
  <div className={cn("mx-auto w-full max-w-[1320px] px-4 py-6 sm:px-6 md:py-9", className)}>{children}</div>
);

export const PageHeader = ({ title, description, actions }: { title: string; description?: string; actions?: ReactNode }) => (
  <header className="mb-6 flex flex-col gap-4 md:mb-8 md:flex-row md:items-end md:justify-between">
    <div className="min-w-0">
      <h1 className="text-[1.875rem] font-extrabold leading-[1.1] tracking-[-0.02em] md:text-[2.5rem]">{title}</h1>
      {description && <p className="text-pretty mt-2 max-w-2xl leading-relaxed text-muted-foreground">{description}</p>}
    </div>
    {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
  </header>
);

export type StatTone = "primary" | "secondary" | "success" | "warning";

/** One figure in a tally: the number first, then what it counts. */
export const StatCard = ({
  title,
  value,
  icon: Icon,
  description,
  tone = "primary",
}: {
  title: string;
  value: number | string;
  icon?: LucideIcon;
  description?: string;
  tone?: StatTone;
}) => (
  <div className="flex flex-col gap-1 px-5 py-4">
    <p className={cn("text-[2rem] font-extrabold leading-none tabular-nums tracking-[-0.03em]", tone === "warning" && "text-warning")}>{value}</p>
    <p className="flex items-center gap-1.5 text-sm font-semibold">
      {Icon && <Icon className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />}
      {title}
    </p>
    {description && <p className="field-label">{description}</p>}
  </div>
);

/** One sheet of figures, divided by rules, instead of a grid of separate cards. */
export const MetricStrip = ({
  children,
  className,
  columns = "grid-cols-[repeat(auto-fit,minmax(9.5rem,1fr))]",
}: {
  children: ReactNode;
  className?: string;
  columns?: string;
}) => (
  <div className={cn("sheet-surface overflow-hidden", className)}>
    <div className={cn("-ml-px -mt-px grid [&>*]:border-l [&>*]:border-t [&>*]:border-border", columns)}>{children}</div>
  </div>
);

export const SoftSection = ({ children, className }: { children: ReactNode; className?: string }) => (
  <div className={cn("sheet-surface p-4 sm:p-6", className)}>{children}</div>
);

export const Panel = ({ children, className }: { children: ReactNode; className?: string }) => (
  <section className={cn("sheet-surface overflow-hidden", className)}>{children}</section>
);

export const PanelHeader = ({
  title,
  description,
  actions,
  className,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
  className?: string;
}) => (
  <div className={cn("flex flex-wrap items-start justify-between gap-3 border-b border-border px-5 py-4", className)}>
    <div className="min-w-0 space-y-1">
      <h2 className="text-lg font-bold leading-snug">{title}</h2>
      {description && <p className="field-label">{description}</p>}
    </div>
    {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
  </div>
);

export const KVList = ({ children, className }: { children: ReactNode; className?: string }) => (
  <dl className={cn("divide-y divide-border", className)}>{children}</dl>
);

export const KV = ({ label, children, mono = false }: { label: string; children: ReactNode; mono?: boolean }) => (
  <div className="grid gap-1 py-2.5 sm:grid-cols-[10rem_1fr] sm:gap-4">
    <dt className="field-label pt-0.5">{label}</dt>
    <dd className={cn("min-w-0 text-sm", mono && "hash")}>{children}</dd>
  </div>
);

/** A hash, UID or token with a working copy button. */
export const HashChip = ({ value, short = false, label, className }: { value: string; short?: boolean; label?: string; className?: string }) => {
  const [copied, setCopied] = useState(false);
  const shown = short && value.length > 22 ? `${value.slice(0, 10)}…${value.slice(-6)}` : value;
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1600);
    } catch {
      /* clipboard unavailable (insecure context): the text stays selectable */
    }
  };
  return (
    <span className={cn("inline-flex max-w-full items-start gap-1 rounded-md bg-muted py-0.5 pl-2 pr-0.5 align-middle", className)}>
      <code className="hash select-all" title={short ? value : undefined}>
        {shown}
      </code>
      <button
        type="button"
        onClick={copy}
        aria-label={copied ? "Copied" : `Copy ${label ?? "value"}`}
        className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded text-muted-foreground hover:bg-card hover:text-foreground"
      >
        {copied ? <Check className="h-3.5 w-3.5 text-success" aria-hidden="true" /> : <Copy className="h-3.5 w-3.5" aria-hidden="true" />}
      </button>
    </span>
  );
};

export type RecordTone = "valid" | "expired" | "superseded" | "revoked" | "altered" | "unknown" | "pending";
export type VerdictState = RecordTone;

export const TONE: Record<RecordTone, { block: string; text: string; word: string }> = {
  valid: { block: "bg-success text-success-foreground", text: "text-success", word: "Valid" },
  expired: { block: "bg-warning text-warning-foreground", text: "text-warning", word: "Expired" },
  superseded: { block: "bg-secondary text-secondary-foreground", text: "text-muted-foreground", word: "Superseded" },
  revoked: { block: "bg-destructive text-destructive-foreground", text: "text-destructive", word: "Revoked" },
  altered: { block: "bg-destructive text-destructive-foreground", text: "text-destructive", word: "Altered" },
  unknown: { block: "bg-secondary text-secondary-foreground", text: "text-muted-foreground", word: "Not confirmed" },
  pending: { block: "bg-primary text-primary-foreground", text: "text-primary", word: "Pending" },
};

/** The coloured counterfoil of a record: its state, with its own rosette. */
export const RecordStub = ({ seed, tone, className }: { seed: string; tone: RecordTone; className?: string }) => (
  <span className={cn("flex shrink-0 items-center justify-center overflow-hidden", TONE[tone].block, className)}>
    <Rosette seed={seed} className="h-[78%] w-[78%]" weight={0.6} />
  </span>
);

/** The answer to "does this certificate hold?", with the evidence underneath. */
export const VerdictPlate = ({
  state,
  title,
  description,
  children,
  className,
  seed,
  code,
}: {
  state: VerdictState;
  title: string;
  description?: string;
  children?: ReactNode;
  className?: string;
  /** Identifier of the record, so the rosette matches the one shown elsewhere. */
  seed?: string;
  /** Overrides the state's default word. */
  code?: string;
}) => (
  <section role="status" aria-live="polite" className={cn("sheet-surface overflow-hidden", className)}>
    <div className="flex flex-col sm:flex-row">
      <div className={cn("flex items-center gap-4 px-5 py-4 sm:w-44 sm:flex-col sm:justify-center sm:py-7", TONE[state].block)}>
        <Rosette seed={seed || title} className="h-14 w-14 sm:h-28 sm:w-28" weight={0.7} settle />
        <p className="text-xl font-extrabold leading-tight sm:text-center">{code ?? TONE[state].word}</p>
      </div>
      <div className="min-w-0 flex-1 p-5 sm:p-7">
        <h2 className="text-2xl font-extrabold leading-tight tracking-[-0.015em] sm:text-[1.875rem]">{title}</h2>
        {description && <p className="text-pretty mt-2 max-w-xl leading-relaxed text-muted-foreground">{description}</p>}
        {children && <div className="mt-5 border-t border-border pt-5">{children}</div>}
      </div>
    </div>
  </section>
);

export type TraceState = "pass" | "fail" | "warn" | "idle" | "active";

const TRACE: Record<TraceState, { node: string; word: string; mark: ReactNode }> = {
  pass: { node: "bg-success text-success-foreground", word: "Passed", mark: <Check className="h-3.5 w-3.5" strokeWidth={3} aria-hidden="true" /> },
  fail: { node: "bg-destructive text-destructive-foreground", word: "Failed", mark: <X className="h-3.5 w-3.5" strokeWidth={3} aria-hidden="true" /> },
  warn: { node: "bg-warning text-warning-foreground", word: "Needs attention", mark: <span aria-hidden="true" className="text-xs font-extrabold">!</span> },
  idle: { node: "bg-muted text-muted-foreground", word: "Not checked", mark: <Minus className="h-3.5 w-3.5" aria-hidden="true" /> },
  active: { node: "bg-primary text-primary-foreground", word: "In progress", mark: <span aria-hidden="true" className="h-2 w-2 rounded-full bg-current" /> },
};

export const TraceList = ({ children, className }: { children: ReactNode; className?: string }) => (
  <ol className={cn("relative", className)}>{children}</ol>
);
export const TraceChain = TraceList;

export const TraceItem = ({
  state = "idle",
  title,
  detail,
  meta,
  children,
  className,
}: {
  state?: TraceState;
  title: ReactNode;
  detail?: ReactNode;
  meta?: ReactNode;
  children?: ReactNode;
  className?: string;
}) => (
  <li className={cn("relative flex gap-3 pb-4 last:pb-0 [&:last-child>.rail]:hidden", className)}>
    <span aria-hidden="true" className="rail absolute bottom-0 left-[0.6875rem] top-6 w-px bg-border" />
    <span className={cn("relative mt-px flex h-[1.375rem] w-[1.375rem] shrink-0 items-center justify-center rounded-full", TRACE[state].node)}>
      {TRACE[state].mark}
      <span className="sr-only">{TRACE[state].word}: </span>
    </span>
    <div className="min-w-0 flex-1">
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-0.5">
        <p className="text-sm font-semibold leading-snug">{title}</p>
        {meta && <div className="field-label shrink-0">{meta}</div>}
      </div>
      {detail && <p className="mt-0.5 text-sm leading-relaxed text-muted-foreground">{detail}</p>}
      {children}
    </div>
  </li>
);

/** A state chip: the word is always there, the colour supports it. */
export const StatusBadge = ({ state, label, className }: { state: string; label?: string; className?: string }) => {
  const s = state.toUpperCase();
  const tone = ["VALID", "MATCH", "ANCHORED"].includes(s)
    ? "border-success/30 bg-success/10 text-success"
    : ["REVOKED", "TAMPERED", "MISMATCH", "ERROR"].includes(s)
      ? "border-destructive/30 bg-destructive/10 text-destructive"
      : ["EXPIRED", "NOT_ANCHORED", "FILE_MISSING", "NO_FINGERPRINT", "REVOKE_PENDING"].includes(s)
        ? "border-warning/30 bg-warning/10 text-warning"
        : "border-border bg-secondary text-secondary-foreground";
  return (
    <span className={cn("inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold", tone, className)}>{label ?? state}</span>
  );
};

export const TermHint = ({ children, className }: { children: ReactNode; className?: string }) => (
  <p className={cn("text-[0.8125rem] leading-snug text-muted-foreground", className)}>{children}</p>
);

export const EmptyState = ({
  icon: Icon,
  title,
  description,
  action,
  className,
}: {
  icon: React.ElementType;
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}) => (
  <div className={cn("sheet-surface px-6 py-12 text-center", className)}>
    <span className="mx-auto mb-4 flex h-12 w-12 items-center justify-center rounded-full bg-accent text-accent-foreground">
      <Icon className="h-5 w-5" aria-hidden="true" />
    </span>
    <p className="text-lg font-bold">{title}</p>
    {description && <p className="text-pretty mx-auto mt-1.5 max-w-sm text-sm leading-relaxed text-muted-foreground">{description}</p>}
    {action && <div className="mt-5 flex justify-center">{action}</div>}
  </div>
);

export const LoadingState = ({ label = "Loading…" }: { label?: string }) => (
  <div role="status" aria-live="polite" className="flex items-center justify-center gap-2.5 py-16 text-sm text-muted-foreground">
    <Loader2 className="h-5 w-5 animate-spin text-primary" aria-hidden="true" />
    <span>{label}</span>
  </div>
);
