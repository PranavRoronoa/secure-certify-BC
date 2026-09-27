import { Eye, Download, ScanLine, Search } from "lucide-react";
import { formatDateTime } from "@/utils/certificateFormatters";
import { EmptyState } from "@/components/PageParts";
import { Badge } from "@/components/ui/badge";
import { HIT_ACTION_LABELS, actorLabel } from "@/utils/trackingStatus";
import type { TrackingHit, TrackingAudience } from "@/lib/trackingApi";

/*
 * The access-history panel: "who has looked at this certificate".
 *
 * What a row contains depends on who is reading, and the server decides that —
 * `audience` is carried through rather than re-derived here:
 *
 *   insider  every hit, with the actor's user code
 *   granted  only the reader's own hits
 *
 * A row is an identity, an action and a timestamp. There is no IP address and
 * no user agent anywhere in the data or the UI, deliberately: this is a
 * permanent append-only record, so anything written here is effectively
 * immutable, and an access log does not need to become a location log to answer
 * "has anyone seen my certificate".
 */

const HIT_ICON: Record<string, typeof Eye> = {
  viewed: Eye,
  downloaded: Download,
  public_verified: ScanLine,
  tracking_viewed: Search,
};

export function TrackingHitList({
  hits,
  audience,
  isLoading,
}: {
  hits: TrackingHit[];
  audience?: TrackingAudience;
  isLoading?: boolean;
}) {
  if (isLoading) {
    return <p className="text-sm text-muted-foreground">Loading access history…</p>;
  }

  if (!hits || hits.length === 0) {
    return (
      <EmptyState
        icon={Eye}
        title="No recorded access yet"
        description="Views, verifications and downloads of this certificate will be listed here."
      />
    );
  }

  return (
    <>
      <ul className="divide-y divide-border/40">
        {hits.map((hit) => {
          const Icon = HIT_ICON[hit.action] || Eye;
          return (
            <li key={hit.id} className="flex items-start justify-between gap-4 py-2.5">
              <div className="flex min-w-0 items-start gap-2.5">
                <Icon className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" aria-hidden />
                <div className="min-w-0">
                  <p className="text-sm">
                    {HIT_ACTION_LABELS[hit.action] || hit.action.replace(/_/g, " ")}
                  </p>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    <span className="font-mono text-[11px]">
                      {actorLabel(hit.actor_user_code, hit.actor_role)}
                    </span>
                    {hit.actor_role && hit.actor_role !== "public" && (
                      <>
                        {" · "}
                        <Badge variant="outline" className="text-[10px]">
                          {hit.actor_role.replace(/_/g, " ")}
                        </Badge>
                      </>
                    )}
                  </p>
                </div>
              </div>
              <span className="shrink-0 text-xs text-muted-foreground">
                {formatDateTime(hit.at)}
              </span>
            </li>
          );
        })}
      </ul>

      {audience === "granted" && (
        <p className="mt-3 text-xs text-muted-foreground">
          This is your own access to this certificate. The owner and the issuing provider can see
          everyone&apos;s.
        </p>
      )}
    </>
  );
}
