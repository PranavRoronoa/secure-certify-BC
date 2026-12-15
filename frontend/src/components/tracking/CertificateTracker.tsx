import { useState } from "react";
import { Activity, Eye, ListChecks } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Skeleton } from "@/components/ui/skeleton";
import { TermHint } from "@/components/PageParts";
import { getErrorMessage } from "@/lib/errors";
import { useCertificateTracking, useCertificateTrackingLive, useCertificateHits, useRealtimeStatus } from "@/hooks/useTracking";
import { TrackingTimeline } from "./TrackingTimeline";
import { TrackingTimelineList, RealtimeIndicator } from "./TrackingTimelineList";
import { TrackingHitList } from "./TrackingHitList";
import { TrackingStateBadge } from "@/utils/trackingStatus";

/*
 * The certificate tracker.
 *
 * The full tracking surface for one certificate: derived step state, the event
 * timeline and the access-history log, in three tabs. Mounted on the provider
 * certificate detail page and on the interviewer's tracking dashboard.
 *
 * The audience is decided by the server, so this component renders what it is
 * given. A granted interviewer therefore sees a shorter timeline and only their
 * own hits, and the copy under each tab says so rather than leaving them to
 * wonder why the log is thin.
 */

export function CertificateTracker({ certificateId }: { certificateId: string }) {
  const tracking = useCertificateTracking(certificateId);
  const realtimeStatus = useRealtimeStatus();
  // Subscribes to this certificate's channel, so new events appear without a reload.
  useCertificateTrackingLive(certificateId);
  const [activeTab, setActiveTab] = useState("journey");

  // The hit log is a second request; only fetch it once its tab is actually
  // opened, so opening a tracker does not immediately load two payloads.
  const hits = useCertificateHits(
    certificateId,
    activeTab === "access" ? 100 : 0
  );
  const hitRows = hits.data?.hits || [];

  if (tracking.isLoading) {
    return (
      <div className="space-y-3">
        <Skeleton className="h-6 w-48" />
        <Skeleton className="h-32 w-full" />
        <Skeleton className="h-24 w-full" />
      </div>
    );
  }

  if (tracking.error) {
    return (
      <Card>
        <CardContent className="pt-6">
          <p className="text-sm text-destructive">
            {getErrorMessage(tracking.error, "Failed to load certificate tracking")}
          </p>
        </CardContent>
      </Card>
    );
  }

  const data = tracking.data;
  if (!data) return null;

  const { tracking: state, timeline, audience } = data;

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <TrackingStateBadge state={state.state} />
          <span className="text-xs text-muted-foreground">
            Step {Math.min(state.currentStep + 1, state.totalSteps)} of {state.totalSteps}
          </span>
        </div>
        <RealtimeIndicator status={realtimeStatus} />
      </div>

      {state.isTerminal && (
        <div className="rounded-lg border border-border/60 bg-muted/30 px-3 py-2">
          <p className="text-sm">
            This certificate is <span className="font-medium">{state.terminal}</span>. Its history
            is preserved permanently. Steps it never reached are shown as not taken.
          </p>
        </div>
      )}

      <Tabs value={activeTab} onValueChange={setActiveTab}>
        <TabsList>
          <TabsTrigger value="journey">
            <ListChecks className="h-4 w-4" aria-hidden />
            Journey
          </TabsTrigger>
          <TabsTrigger value="timeline">
            <Activity className="h-4 w-4" aria-hidden />
            History
          </TabsTrigger>
          <TabsTrigger value="access">
            <Eye className="h-4 w-4" aria-hidden />
            Access
          </TabsTrigger>
        </TabsList>

        <TabsContent value="journey" className="sheet-surface p-4 sm:p-6">
          <TrackingTimeline steps={state.steps} currentStep={state.currentStep} />
          <dl className="mt-5 grid grid-cols-3 divide-x divide-border border-t border-border pt-4">
            {(
              [
                ["Views", state.counts.views],
                ["Verifications", state.counts.verifications],
                ["Downloads", state.counts.downloads],
              ] as const
            ).map(([label, value]) => (
              <div key={label} className="px-3 first:pl-0">
                <dt className="field-label">{label}</dt>
                <dd className="text-2xl font-extrabold tabular-nums">{value}</dd>
              </div>
            ))}
          </dl>
        </TabsContent>

        <TabsContent value="timeline" className="sheet-surface p-4 sm:p-6">
          <TrackingTimelineList events={timeline} audience={audience} />
          <div className="mt-3">
            <TermHint>
              Events are append-only. Nothing in the system can edit or delete one, so the
              history a verifier reads is the history that actually happened.
            </TermHint>
          </div>
        </TabsContent>

        <TabsContent value="access" className="sheet-surface p-4 sm:p-6">
          <TrackingHitList
            hits={hitRows}
            audience={audience}
            isLoading={hits.isLoading}
          />
          <p className="mt-3 text-xs text-muted-foreground">
            Access is recorded as an identity, an action and a time. No IP address or device
            information is stored.
          </p>
        </TabsContent>
      </Tabs>
    </div>
  );
}

/**
 * A compact tracker for a certificate card in a list: state badge plus a
 * one-line progress summary, no tabs. Used by the tracking dashboard grid.
 */
export function TrackingStateSummary({
  state,
  currentStep,
  totalSteps,
  counts,
}: {
  state: string;
  currentStep: number;
  totalSteps: number;
  counts: { views: number; verifications: number; downloads: number };
}) {
  return (
    <div className="space-y-1.5 md:shrink-0 md:text-right">
      <div className="flex items-center gap-2 md:justify-end">
        <TrackingStateBadge state={state} />
        <span className="text-xs text-muted-foreground">
          {currentStep}/{totalSteps} steps
        </span>
      </div>
      <p className="text-xs text-muted-foreground">
        {counts.views} views, {counts.verifications} verifications, {counts.downloads} downloads
      </p>
    </div>
  );
}
