import { Check, Circle, X, CircleDot } from "lucide-react";
import { cn } from "@/lib/utils";
import { formatDateTime } from "@/utils/certificateFormatters";
import { TermHint } from "@/components/PageParts";
import type { TrackingStep } from "@/lib/trackingApi";

/**
 * The certificate journey stepper.
 *
 * The first reusable timeline in the app: ProviderIssueCertificate has a bespoke
 * five-step wizard and CertificateAnalysisPanel a decorative scan reveal, and
 * neither could be driven by real data. This one renders whatever the server's
 * state machine produced, so it works identically for an owner, a provider, a
 * granted interviewer and the anonymous public summary.
 *
 * Three step states, matching server/utils/trackingState.js:
 *   done       the milestone happened — filled marker, timestamp and actor
 *   pending    expected next — hollow marker, muted
 *   not_taken  the certificate reached a terminal state first — struck through
 *
 * `compact` drops the descriptions and the TermHint for use inside a table row
 * or a card where the full timeline would not fit.
 */

function Marker({ state }: { state: TrackingStep["state"] }) {
  const base = "flex h-7 w-7 shrink-0 items-center justify-center rounded-full border";
  if (state === "done") {
    return (
      <span className={cn(base, "border-success/40 bg-success/10 text-success")}>
        <Check className="h-4 w-4" aria-hidden />
      </span>
    );
  }
  if (state === "not_taken") {
    return (
      <span className={cn(base, "border-border bg-muted/40 text-muted-foreground/70")}>
        <X className="h-3.5 w-3.5" aria-hidden />
      </span>
    );
  }
  return (
    <span className={cn(base, "border-border bg-background text-muted-foreground")}>
      <Circle className="h-3 w-3" aria-hidden />
    </span>
  );
}

export function TrackingTimeline({
  steps,
  currentStep,
  compact = false,
  className,
}: {
  steps: TrackingStep[];
  /** Index of the step in progress; the marker beside it gets the ring. */
  currentStep?: number;
  compact?: boolean;
  className?: string;
}) {
  if (!steps || steps.length === 0) return null;

  return (
    <ol className={cn("space-y-0", className)}>
      {steps.map((step, index) => {
        const isLast = index === steps.length - 1;
        const isCurrent = currentStep === index && step.state === "pending";
        return (
          <li key={step.key} className="relative flex gap-3 pb-4 last:pb-0">
            {/* Connector between markers. Drawn as a border on the li so it
                inherits the step's own colour without a separate element. */}
            {!isLast && (
              <span
                aria-hidden
                className={cn(
                  "absolute left-[13px] top-8 h-[calc(100%-1.5rem)] w-px",
                  step.state === "done" ? "bg-success/30" : "bg-border"
                )}
              />
            )}

            <span className={cn(isCurrent && "rounded-full ring-2 ring-primary/20 ring-offset-2 ring-offset-background")}>
              <Marker state={step.state} />
            </span>

            <div className="min-w-0 flex-1 pt-0.5">
              <div className="flex flex-wrap items-baseline gap-x-2">
                <p
                  className={cn(
                    "text-sm font-medium",
                    step.state === "done" && "text-foreground",
                    step.state === "pending" && "text-muted-foreground",
                    step.state === "not_taken" && "text-muted-foreground/70 line-through"
                  )}
                >
                  {step.label}
                </p>
                {isCurrent && (
                  <span className="inline-flex items-center gap-1 text-xs text-primary">
                    <CircleDot className="h-3 w-3" aria-hidden />
                    Next
                  </span>
                )}
                {step.state === "done" && step.at && (
                  <span className="text-xs text-muted-foreground">{formatDateTime(step.at)}</span>
                )}
              </div>

              {step.state === "done" && step.actor && (
                <p className="mt-0.5 text-xs text-muted-foreground">
                  by <span className="font-mono text-[11px]">{step.actor}</span>
                </p>
              )}
              {!compact && step.description && (
                <p
                  className={cn(
                    "mt-0.5 text-xs",
                    step.state === "done" ? "text-muted-foreground" : "text-muted-foreground/70"
                  )}
                >
                  {step.description}
                </p>
              )}
              {step.state === "not_taken" && !compact && (
                <p className="mt-0.5 text-xs text-muted-foreground/70">
                  Not reached — this certificate was closed before this step.
                </p>
              )}
            </div>
          </li>
        );
      })}

      {!compact && (
        <li className="pt-1">
          <TermHint>
            Steps are recorded once each, at the moment they happen. Re-verifying a certificate
            later does not move an earlier step.
          </TermHint>
        </li>
      )}
    </ol>
  );
}

/**
 * A one-line progress summary for a table row: "Anchored · 3 of 4 steps".
 * Cheaper than a full timeline and carries the same information density.
 */
export function TrackingProgressInline({
  state,
  currentStep,
  totalSteps,
  className,
}: {
  state: string;
  currentStep: number;
  totalSteps: number;
  className?: string;
}) {
  return (
    <span className={cn("text-xs text-muted-foreground", className)}>
      {currentStep} of {totalSteps} steps
    </span>
  );
}
