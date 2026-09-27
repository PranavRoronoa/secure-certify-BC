import { History, Radio } from "lucide-react";
import { formatDateTime } from "@/utils/certificateFormatters";
import { EmptyState } from "@/components/PageParts";
import { cn } from "@/lib/utils";
import { TrackingActionBadge, actorLabel } from "@/utils/trackingStatus";
import type { TrackingEvent, TrackingAudience } from "@/lib/trackingApi";

/*
 * The certificate's event timeline, newest first.
 *
 * Read-only by construction: the underlying collection is append-only and there
 * is no route that edits or deletes a row, so this component has no edit afford
 * to omit. It renders whatever the server redacted for the caller's audience —
 * a public reader sees lifecycle facts with no actor, an insider sees the whole
 * trail.
 */

export function TrackingTimelineList({
  events,
  audience,
  className,
}: {
  events: TrackingEvent[];
  audience?: TrackingAudience;
  className?: string;
}) {
  if (!events || events.length === 0) {
    return (
      <EmptyState
        icon={History}
        title="No activity recorded"
        description="Events appear here as the certificate is issued, verified, anchored and accessed."
      />
    );
  }

  const ordered = [...events].sort((a, b) => {
    const left = a.at ? new Date(a.at).getTime() : 0;
    const right = b.at ? new Date(b.at).getTime() : 0;
    return right - left;
  });

  return (
    <ol className={cn("relative space-y-0", className)}>
      {ordered.map((event, index) => (
        <li key={event.id || `${event.action}-${event.at}-${index}`} className="relative flex gap-3 pb-4 last:pb-0">
          {index < ordered.length - 1 && (
            <span aria-hidden className="absolute left-[3px] top-4 h-full w-px bg-border" />
          )}
          <span
            aria-hidden
            className="relative mt-1.5 h-2 w-2 shrink-0 rounded-full bg-border ring-4 ring-background"
          />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <TrackingActionBadge action={event.action} />
              <span className="text-xs text-muted-foreground">{formatDateTime(event.at)}</span>
              {event.visibility === "private" && (
                <span className="text-[10px] uppercase tracking-wide text-muted-foreground/60">
                  internal
                </span>
              )}
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              by{" "}
              <span className="font-mono text-[11px]">
                {actorLabel(event.actor_user_code, event.actor_role)}
              </span>
            </p>
          </div>
        </li>
      ))}

      {audience === "granted" && (
        <li className="pt-1">
          <p className="text-xs text-muted-foreground">
            You are seeing the public history of this certificate plus your own actions on it.
          </p>
        </li>
      )}
    </ol>
  );
}

/**
 * Connection indicator for the live channel.
 *
 * The tracker is fully usable with the socket closed — a push only makes a
 * refetch prompt — so this reports "Reconnecting" rather than an error, and the
 * page never blocks on it.
 */
export function RealtimeIndicator({
  status,
  className,
}: {
  status: "connecting" | "open" | "closed" | "unauthorized";
  className?: string;
}) {
  const isOpen = status === "open";
  return (
    <span
      className={cn("inline-flex items-center gap-1.5 text-xs text-muted-foreground", className)}
      title={
        isOpen
          ? "Live — this tracker updates as events happen"
          : status === "unauthorized"
            ? "Sign in again to receive live updates"
            : "Reconnecting — the tracker still refreshes on a timer"
      }
    >
      <Radio
        className={cn("h-3.5 w-3.5", isOpen ? "text-success" : "text-muted-foreground/60")}
        aria-hidden
      />
      {isOpen ? "Live" : status === "connecting" ? "Connecting" : "Reconnecting"}
    </span>
  );
}
