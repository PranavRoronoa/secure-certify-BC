import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import { ArrowLeft, Eye, History, Search } from "lucide-react";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import DashboardLayout from "@/components/shell/DashboardLayout";
import { PageContainer, PageHeader, EmptyState, Panel, PanelHeader, RecordStub, type RecordTone } from "@/components/PageParts";
import { ValidityBadge } from "@/components/CertificateBadges";
import { getErrorMessage } from "@/lib/errors";
import {
  useTrackedCertificates,
  useTrackingFeed,
  useTrackingAnalytics,
} from "@/hooks/useTracking";
import { useAuth } from "@/contexts/AuthContext";
import { TrackingStateBadge, TrackingActionBadge, actorLabel } from "@/utils/trackingStatus";
import { TrackingStateSummary, CertificateTracker } from "@/components/tracking/CertificateTracker";
import { TrackingAnalyticsPanel } from "@/components/tracking/TrackingAnalyticsPanel";
import { formatDateTime } from "@/utils/certificateFormatters";

type View = "certificates" | "activity" | "analytics";

const TONE_OF: Record<string, RecordTone> = { VALID: "valid", EXPIRED: "expired", SUPERSEDED: "superseded", REVOKED: "revoked" };

// The row carries the stored status ("issued", "revoked"…). Expiry only shows up in the
// derived tracking state, so the two are combined into the verdict the badge expects.
const validityOf = (status: string, trackingState: string) => {
  if (["REVOKED", "SUPERSEDED", "EXPIRED"].includes(trackingState)) return trackingState;
  return status === "issued" ? "VALID" : status.toUpperCase();
};

const TrackingDashboard = () => {
  const { userRole } = useAuth();
  const [searchParams, setSearchParams] = useSearchParams();
  const [panel, setPanel] = useState<View>("certificates");
  const [search, setSearch] = useState(searchParams.get("q") ?? "");
  const [selected, setSelected] = useState<string | null>(searchParams.get("id"));

  const isProvider = userRole === "certificate_provider";
  const isAdmin = userRole === "student_admin";
  const canSeeAnalytics = isProvider || isAdmin;

  const certificates = useTrackedCertificates(search ? { q: search } : {});
  const feed = useTrackingFeed({ perPage: 15 });
  const analytics = useTrackingAnalytics(30, canSeeAnalytics);

  const openCertificate = (id: string | null) => {
    setSelected(id);
    const next = new URLSearchParams(searchParams);
    if (id) next.set("id", id);
    else next.delete("id");
    setSearchParams(next, { replace: true });
  };

  if (selected) {
    const known = certificates.data?.data.find((row) => row.id === selected);
    return (
      <DashboardLayout>
        <PageContainer>
          <Button variant="ghost" size="sm" onClick={() => openCertificate(null)} className="-ml-2 mb-4">
            <ArrowLeft className="h-4 w-4" /> Back to all tracked certificates
          </Button>
          {known && <h1 className="mb-4 break-words text-2xl font-extrabold">{known.certificateName || "Untitled certificate"}</h1>}
          <CertificateTracker certificateId={selected} />
        </PageContainer>
      </DashboardLayout>
    );
  }

  return (
    <DashboardLayout>
      <PageContainer>
        <PageHeader
          title="Certificate tracking"
          description={isProvider ? "Tracking state, access history and verification volume for the certificates you issued." : "Follow the certificates you currently have access to, and see what has happened to them."}
        />

        <Tabs value={panel} onValueChange={(v) => setPanel(v as View)}>
          <TabsList>
            <TabsTrigger value="certificates">Certificates</TabsTrigger>
            <TabsTrigger value="activity">My activity</TabsTrigger>
            {canSeeAnalytics && <TabsTrigger value="analytics">Analytics</TabsTrigger>}
          </TabsList>

          <TabsContent value="certificates" className="space-y-3">
            <div className="relative max-w-md">
              <Search className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" aria-hidden />
              <Input value={search} onChange={(event) => setSearch(event.target.value)} placeholder="Search name, student or number" className="rounded-full pl-11" aria-label="Search certificates" />
            </div>
            <p className="field-label">{isProvider ? "Every certificate you have issued." : "Exactly the certificates you hold an active access grant on."}</p>
            {certificates.isLoading ? (
              <div className="space-y-2" role="status" aria-label="Loading certificates">
                <Skeleton className="h-24 w-full rounded-2xl" />
                <Skeleton className="h-24 w-full rounded-2xl" />
                <Skeleton className="h-24 w-full rounded-2xl" />
              </div>
            ) : certificates.error ? (
              <p role="alert" className="text-sm text-destructive">{getErrorMessage(certificates.error, "Failed to load your certificates")}</p>
            ) : (certificates.data?.data.length ?? 0) === 0 ? (
              <EmptyState icon={Eye} title="Nothing to track yet" description={isProvider ? "Certificates you issue will appear here with their tracking state." : "Once a provider grants you access to a certificate, it will appear here to track."} />
            ) : (
              <ul className="space-y-2">
                {certificates.data?.data.map((row) => (
                  <li key={row.id}>
                    <button type="button" onClick={() => openCertificate(row.id)} className="sheet-surface flex w-full overflow-hidden text-left transition-colors hover:border-primary">
                      <RecordStub seed={row.id} tone={TONE_OF[validityOf(row.status, row.trackingState)] ?? "unknown"} className="w-16 sm:w-20" />
                      <span className="flex min-w-0 flex-1 flex-col gap-3 p-4 md:flex-row md:items-center md:justify-between">
                        <span className="min-w-0 space-y-1">
                          <span className="flex flex-wrap items-center gap-2">
                            <span className="break-words font-bold">{row.certificateName || "Untitled certificate"}</span>
                            <ValidityBadge result={validityOf(row.status, row.trackingState)} />
                          </span>
                          <span className="field-label block">
                            Student <span className="hash">{row.studentUid}</span>
                            {row.registrationNumber && <>, registration <span className="hash">{row.registrationNumber}</span></>}
                          </span>
                          {row.lastActivityAt && <span className="field-label block">Last activity {formatDateTime(row.lastActivityAt)}</span>}
                        </span>
                        <TrackingStateSummary state={row.trackingState} currentStep={row.currentStep} totalSteps={row.totalSteps} counts={row.counts} />
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
            {(certificates.data?.total ?? 0) > (certificates.data?.data.length ?? 0) && (
              <p className="field-label">Showing {certificates.data?.data.length} of {certificates.data?.total}.</p>
            )}
          </TabsContent>

          <TabsContent value="activity">
            <Panel>
              <PanelHeader title="Your activity" description="Everything you have done on a certificate you can access, newest first." />
              <div className="p-4 sm:p-5">
                {feed.isLoading ? (
                  <div className="space-y-2" role="status" aria-label="Loading your activity">
                    <Skeleton className="h-10 w-full" />
                    <Skeleton className="h-10 w-full" />
                  </div>
                ) : feed.error ? (
                  <p role="alert" className="text-sm text-destructive">{getErrorMessage(feed.error, "Failed to load your activity")}</p>
                ) : (feed.data?.data.length ?? 0) === 0 ? (
                  <EmptyState className="border-0" icon={History} title="No activity yet" description="Views, verifications and downloads you make will be listed here." />
                ) : (
                  <ul className="divide-y divide-border">
                    {feed.data?.data.map((row) => (
                      <li key={row.id} className="flex flex-col gap-1 py-3 sm:flex-row sm:items-start sm:justify-between sm:gap-4">
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <TrackingActionBadge action={row.action} />
                            <span className="break-words text-sm font-semibold">{row.certificateName || "Certificate"}</span>
                            {row.visibility === "private" && <Badge variant="outline">Internal</Badge>}
                          </div>
                          <p className="field-label mt-1">
                            Student <span className="hash">{row.studentUid || "—"}</span>
                            {!row.hasActiveGrant && <span className="ml-2 text-warning">Grant no longer active</span>}
                          </p>
                        </div>
                        <span className="field-label shrink-0">{formatDateTime(row.at)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </Panel>
            {!canSeeAnalytics && (
              <p className="field-label mt-3">Aggregated analytics are available to providers and administrators. Your own access history is shown above.</p>
            )}
          </TabsContent>

          {canSeeAnalytics && (
            <TabsContent value="analytics">
              <Panel>
                <PanelHeader title="Tracking analytics" description={`Verification and access volume across ${isProvider ? "your certificates" : "the registry"}.`} />
                <div className="p-4 sm:p-5">
                  {analytics.error ? (
                    <p role="alert" className="text-sm text-destructive">{getErrorMessage(analytics.error, "Failed to load tracking analytics")}</p>
                  ) : (
                    <TrackingAnalyticsPanel analytics={analytics.data} isLoading={analytics.isLoading} />
                  )}
                </div>
              </Panel>
            </TabsContent>
          )}
        </Tabs>
      </PageContainer>
    </DashboardLayout>
  );
};

export default TrackingDashboard;
