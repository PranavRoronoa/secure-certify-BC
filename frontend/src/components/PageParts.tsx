import { ReactNode } from "react";
import { LucideIcon, Loader2 } from "lucide-react";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { cn } from "@/lib/utils";

/**
 * Shared page-level building blocks (part of the "Registry & Seal" identity).
 *
 * Every exported component keeps its original props so the ~20 pages that use
 * them inherit the redesign without a single call-site change. Behaviour is
 * unchanged — styling comes from the tokens in index.css.
 */

/**
 * Standard dashboard page wrapper: one container width, one padding rhythm,
 * and a warm paper backdrop (the shared --background token) so every
 * dashboard-area screen reads as a soft registry surface rather than stark
 * white-on-white.
 */
export const PageContainer = ({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) => (
  <div className="min-h-full bg-background">
    <div className={cn("container mx-auto max-w-7xl p-4 md:p-6 lg:p-8", className)}>{children}</div>
  </div>
);

export const PageHeader = ({
  title,
  description,
  actions,
  eyebrow,
}: {
  title: string;
  description?: string;
  actions?: ReactNode;
  /** Optional small overline above the title (e.g. "Certificate Registry"). */
  eyebrow?: string;
}) => (
  <div className="animate-fade-up mb-8 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
    <div className="space-y-1.5">
      {eyebrow && (
        <p className="text-[11px] font-semibold uppercase tracking-[0.18em] text-secondary">
          {eyebrow}
        </p>
      )}
      <h1 className="font-display text-3xl font-semibold tracking-tight text-foreground md:text-4xl">
        {title}
      </h1>
      {description && (
        <p className="max-w-2xl text-[15px] leading-relaxed text-muted-foreground">
          {description}
        </p>
      )}
    </div>
    {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
  </div>
);

// Muted color-family tint per metric, not a literal semantic claim about
// that number being "good" or "bad" — just enough variety that a row of
// stat cards doesn't read as identical gray boxes. "warning" is reserved for
// counts that are genuinely awaiting attention (pending/unsynced), matching
// the platform rule that amber only ever means "needs attention".
export type StatTone = "primary" | "secondary" | "success" | "warning";

const statToneClasses: Record<StatTone, { chip: string; bar: string }> = {
  primary: { chip: "bg-primary/10 text-primary", bar: "bg-primary" },
  secondary: { chip: "bg-secondary/15 text-secondary", bar: "bg-secondary" },
  success: { chip: "bg-success/10 text-success", bar: "bg-success" },
  warning: { chip: "bg-warning/10 text-warning", bar: "bg-warning" },
};

export const StatCard = ({
  title,
  value,
  icon: Icon,
  description,
  tone = "primary",
}: {
  title: string;
  value: number | string;
  icon: LucideIcon;
  description?: string;
  tone?: StatTone;
}) => {
  const { chip, bar } = statToneClasses[tone];
  return (
    <Card className="group relative overflow-hidden">
      {/* Hairline accent along the top edge — a ledger rule, quiet. */}
      <span className={`absolute inset-x-0 top-0 h-0.5 ${bar}`} />
      <CardHeader className="flex flex-row items-center justify-between space-y-0 pb-2">
        <CardTitle className="text-sm font-medium text-muted-foreground">{title}</CardTitle>
        <div className={cn("flex h-8 w-8 shrink-0 items-center justify-center rounded-md", chip)}>
          <Icon className="h-4 w-4" strokeWidth={2.1} />
        </div>
      </CardHeader>
      <CardContent>
        <div className="font-display text-3xl font-semibold tabular-nums tracking-tight">{value}</div>
        {description && <p className="mt-1 text-xs text-muted-foreground">{description}</p>}
      </CardContent>
    </Card>
  );
};

/**
 * Soft-tinted grouping block for a page section — a paper surface, a near
 * hairline border and a soft shadow doing the separation instead of a hard
 * line, so a page reads as a few grouped sections rather than a stack of
 * individually boxed cards.
 */
export const SoftSection = ({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) => (
  <div
    className={cn(
      "gradient-card rounded-xl border border-border/70 p-4 shadow-soft md:p-6",
      className,
    )}
  >
    {children}
  </div>
);

/**
 * One-line plain-language explainer meant to sit directly under/after a
 * technical term (blockchain anchor, SHA-256 fingerprint, AI advisory,
 * ledger) so a first-time user is never left with unexplained jargon.
 */
export const TermHint = ({
  children,
  className,
}: {
  children: ReactNode;
  className?: string;
}) => <p className={cn("text-xs text-muted-foreground", className)}>{children}</p>;

export const EmptyState = ({
  icon: Icon,
  title,
  description,
  action,
  className,
}: {
  icon: LucideIcon;
  title: string;
  description?: string;
  action?: ReactNode;
  className?: string;
}) => (
  <Card className={cn("border-dashed", className)}>
    <CardContent className="flex flex-col items-center gap-2 py-12 text-center">
      <div className="mb-1 flex h-14 w-14 items-center justify-center rounded-xl bg-muted">
        <Icon className="h-6 w-6 text-muted-foreground" strokeWidth={1.8} />
      </div>
      <p className="text-base font-medium text-foreground">{title}</p>
      {description && (
        <p className="max-w-sm text-sm leading-relaxed text-muted-foreground">{description}</p>
      )}
      {action && <div className="mt-3">{action}</div>}
    </CardContent>
  </Card>
);

export const LoadingState = ({ label = "Loading..." }: { label?: string }) => (
  <div className="flex items-center justify-center gap-2 py-16 text-muted-foreground">
    <Loader2 className="h-4 w-4 animate-spin" />
    <span className="text-sm">{label}</span>
  </div>
);