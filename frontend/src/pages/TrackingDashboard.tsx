import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Activity, Eye, History, Search } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import DashboardLayout from "@/components/DashboardLayout";
import ProviderLayout from "@/components/provider/ProviderLayout";
import { PageContainer, PageHeader, EmptyState } from "@/components/PageParts";
import { ValidityBadge } from "@/components/CertificateBadges";
import { getErrorMessage } from "@/lib/errors";
import { cn } from "@/lib/utils";
import {
  useTrackedCertificates,
  useTrackingFeed,
  useTrackingAnalytics,
  useRealtimeStatus,
} from "@/hooks/useTracking";
import { useAuth } from "@/contexts/AuthContext";
import { TrackingStateBadge, TrackingActionBadge, actorLabel } from "@/utils/trackingStatus";
import { TrackingStateSummary, CertificateTracker } from "@/components/tracking/CertificateTracker";
import { RealtimeIndicator } from "@/components/tracking/TrackingTimelineList";
import { TrackingAnalyticsPanel } from "@/components/tracking/TrackingAnalyticsPanel";
import { formatDateTime, formatDate } from "@/utils/certificateFormatters";

/*
 * The tracking dashboard.
 *
 * Built for the interviewer, which is the case that had no surface at all: they
 * hold a grant on someone else's certificate, so they could open the certificate
 * but had no way to see which ones they were tracking, how active they are, or
 * what changed since they last looked.
 *
 * Three panels, ordered by how often they are wanted:
 *   My certificates  the grant set, with derived state per certificate
 *   My activity      their own access feed — what they viewed, verified, acked
 *   Analytics        volume; provider/admin only, so it is omitted for the
 *                    interviewer rather than rendered as a 403
 *
 * Selecting a certificate swaps the panels for the full tracker, so a dashboard
 * row and the detail view cannot disagree about a certificate's state.
 */

type Panel = "certificates" | "activity" | "analytics";

/*
 * Providers are redirected out of the generic dashboard into the Provider Panel
 * (see ProviderRedirect), so the same page is reachable at two URLs and has to
 * draw the shell that matches the caller's role — otherwise a provider following
 * a tracking link lands on a bare page with no way back.
 */
const Shell = ({ children, provider }: { children: React.ReactNode; provider: boolean }) =>
  provider ? <ProviderLayout>{children}</ProviderLayout> : <DashboardLayout>{children}</DashboardLayout>;

const TrackingDashboard = () => {
  const { userRole } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const [panel, setPanel] = useState<Panel>("certificates");
  const [search, setSearch] = useState(searchParams.get("q") ?? "");
  const [selected, setSelected] = useState<string | null>(searchParams.get("id"));

  const isProvider = userRole === "certificate_provider";
  const isAdmin = userRole === "student_admin";
  const canSeeAnalytics = isProvider || isAdmin;

  const certificates = useTrackedCertificates(search ? { q: search } : {});
  const feed = useTrackingFeed({ perPage: 15 });
  const analytics = useTrackingAnalytics(30, canSeeAnalytics);
  const realtimeStatus = useRealtimeStatus();

  const openCertificate = (id: string | null) => {
    setSelected(id);
    const next = new URLSearchParams(searchParams);
    if (id) next.set("id", id);
    else next.delete("id");
    setSearchParams(next, { replace: true });
  };

  // A selected certificate replaces the dashboard body with the full tracker.
  if (selected) {
    return (
      <Shell provider={isProvider}>
        <PageContainer>
          <Button variant="ghost" size="sm" onClick={() => openCertificate(null)} className="mb-4">
            ← Back to tracking dashboard
          </Button>
          <CertificateTracker certificateId={selected} />
        </PageContainer>
      </Shell>
    );
  }

  const visiblePanels: Array<{ key: Panel; label: string }> = [
    { key: "certificates", label: "My certificates" },
    { key: "activity", label: "My activity" },
    ...(canSeeAnalytics ? [{ key: "analytics" as Panel, label: "Analytics" }] : []),
  ];

  return (
    <Shell provider={isProvider}>
      <PageContainer>
        <PageHeader
          title="Certificate Tracking"
          description={
            isProvider
              ? "Tracking state, access history and verification volume for the certificates you issued."
              : "Track the certificates you currently have access to, and see what has happened on them."
          }
          actions={<RealtimeIndicator status={realtimeStatus} />}
        />

      <div className="mb-4 flex flex-wrap gap-1.5">
        {visiblePanels.map((item) => (
          <Button
            key={item.key}
            size="sm"
            variant={panel === item.key ? "default" : "outline"}
            onClick={() => setPanel(item.key)}
          >
            {item.label}
          </Button>
        ))}
      </div>

      {panel === "certificates" && (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <CardTitle>Certificates you can track</CardTitle>
                <CardDescription>
                  {isProvider
                    ? "Every certificate you have issued."
                    : "Exactly the certificates you hold an active access grant on."}
                </CardDescription>
              </div>
              <div className="relative w-full sm:w-64">
                <Search
                  className="absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground"
                  aria-hidden
                />
                <Input
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="Search name, student or number"
                  className="pl-8"
                  aria-label="Search certificates"
                />
              </div>
            </div>
          </CardHeader>
          <CardContent>
            {certificates.isLoading ? (
              <div className="space-y-2">
                <Skeleton className="h-14 w-full" />
                <Skeleton className="h-14 w-full" />
                <Skeleton className="h-14 w-full" />
              </div>
            ) : certificates.error ? (
              <p className="text-sm text-destructive">
                {getErrorMessage(certificates.error, "Failed to load your certificates")}
              </p>
            ) : (certificates.data?.data.length ?? 0) === 0 ? (
              <EmptyState
                icon={Eye}
                title="Nothing to track yet"
                description={
                  isProvider
                    ? "Certificates you issue will appear here with their tracking state."
                    : "Once a provider grants you access to a certificate, it will appear here to track."
                }
              />
            ) : (
              <ul className="divide-y divide-border/40">
                {certificates.data?.data.map((row) => (
                  <li key={row.id}>
                    <button
                      type="button"
                      onClick={() => openCertificate(row.id)}
                      className="flex w-full flex-wrap items-center justify-between gap-3 py-3 text-left transition-colors hover:bg-muted/40 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="truncate text-sm font-medium">
                            {row.certificateName || "Untitled certificate"}
                          </span>
                          <ValidityBadge result={row.status} />
                        </div>
                        <p className="mt-0.5 text-xs text-muted-foreground">
                          Student <span className="font-mono">{row.studentUid}</span>
                          {row.registrationNumber && (
                            <>
                              {" · "}
                              <span className="font-mono">{row.registrationNumber}</span>
                            </>
                          )}
                          {row.lastActivityAt && (
                            <>
                              {" · last activity "}
                              {formatDateTime(row.lastActivityAt)}
                            </>
                          )}
                        </p>
                      </div>
                      <TrackingStateSummary
                        state={row.trackingState}
                        currentStep={row.currentStep}
                        totalSteps={row.totalSteps}
                        counts={row.counts}
                      />
                    </button>
                  </li>
                ))}
              </ul>
            )}
            {(certificates.data?.total ?? 0) > (certificates.data?.data.length ?? 0) && (
              <p className="mt-3 text-xs text-muted-foreground">
                Showing {certificates.data?.data.length} of {certificates.data?.total}.
              </p>
            )}
          </CardContent>
        </Card>
      )}

      {panel === "activity" && (
        <Card>
          <CardHeader>
            <CardTitle>Your activity</CardTitle>
            <CardDescription>
              Everything you have done on a certificate you can access, newest first.
            </CardDescription>
          </CardHeader>
          <CardContent>
            {feed.isLoading ? (
              <div className="space-y-2">
                <Skeleton className="h-10 w-full" />
                <Skeleton className="h-10 w-full" />
              </div>
            ) : feed.error ? (
              <p className="text-sm text-destructive">
                {getErrorMessage(feed.error, "Failed to load your activity")}
              </p>
            ) : (feed.data?.data.length ?? 0) === 0 ? (
              <EmptyState
                icon={History}
                title="No activity yet"
                description="Views, verifications and downloads you make will be listed here."
              />
            ) : (
              <ul className="divide-y divide-border/40">
                {feed.data?.data.map((row) => (
                  <li key={row.id} className="flex items-start justify-between gap-4 py-2.5">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <TrackingActionBadge action={row.action} />
                        <span className="truncate text-sm">{row.certificateName || "Certificate"}</span>
                        {row.visibility === "private" && (
                          <Badge variant="outline" className="text-[10px]">
                            internal
                          </Badge>
                        )}
                      </div>
                      <p className="mt-0.5 text-xs text-muted-foreground">
                        Student <span className="font-mono text-[11px]">{row.studentUid || "—"}</span>
                        {!row.hasActiveGrant && (
                          <span className={cn("ml-2 text-warning")}>grant no longer active</span>
                        )}
                      </p>
                    </div>
                    <span className="shrink-0 text-xs text-muted-foreground">
                      {formatDateTime(row.at)}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      )}

      {panel === "analytics" && canSeeAnalytics && (
        <Card>
          <CardHeader>
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <CardTitle>Tracking analytics</CardTitle>
                <CardDescription>
                  Verification and access volume across {isProvider ? "your certificates" : "the registry"}.
                </CardDescription>
              </div>
              <span className="text-xs text-muted-foreground">
                {analytics.data ? `Updated ${formatDate(new Date().toISOString())}` : null}
              </span>
            </div>
          </CardHeader>
          <CardContent>
            <TrackingAnalyticsPanel analytics={analytics.data} isLoading={analytics.isLoading} />
          </CardContent>
        </Card>
      )}

        {panel === "activity" && !canSeeAnalytics && (
          <p className="mt-4 text-xs text-muted-foreground">
            <Activity className="mr-1 inline h-3.5 w-3.5" aria-hidden />
            Aggregated analytics are available to providers and administrators. Your own access
            history is shown above.
          </p>
        )}
      </PageContainer>
    </Shell>
  );
};

export default TrackingDashboard;
