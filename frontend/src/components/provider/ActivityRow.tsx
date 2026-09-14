import { AuditEvent } from "@/lib/providerApi";
import { formatDateTime, capitalize } from "@/utils/certificateFormatters";
import { Badge } from "@/components/ui/badge";

/**
 * One activity/audit row. Shared between the dashboard feed and the full
 * audit history page so the two never drift apart in wording or layout.
 */
export function formatEventAction(action: string): string {
  const words = (action || "").split("_").filter(Boolean);
  if (words.length === 0) return "Recorded action";
  return words.map((w) => capitalize(w)).join(" ");
}

const ACTION_TONE: Record<string, "default" | "secondary" | "success" | "destructive" | "warning" | "outline"> = {
  issued: "success",
  anchored: "success",
  integrity_verified: "secondary",
  public_verified: "secondary",
  revoked: "destructive",
  superseded: "secondary",
  metadata_updated: "secondary",
  revoked_access: "secondary",
  granted_access: "secondary",
};

export const EventActionBadge = ({ action }: { action: string }) => (
  <Badge variant={ACTION_TONE[action] || "outline"}>{formatEventAction(action)}</Badge>
);

export const ActivityRow = ({ event }: { event: AuditEvent }) => (
  <li className="flex items-start justify-between gap-4 border-b border-border/40 py-2 last:border-0">
    <div className="min-w-0">
      <div className="flex flex-wrap items-center gap-2">
        <EventActionBadge action={event.action} />
        <span className="truncate text-sm font-medium">{event.certificateName}</span>
      </div>
      <p className="mt-0.5 text-xs text-muted-foreground">
        Student {event.studentUid} · by <span className="font-medium">{event.by || "system"}</span>
      </p>
    </div>
    <span className="shrink-0 text-xs text-muted-foreground">{formatDateTime(event.at)}</span>
  </li>
);