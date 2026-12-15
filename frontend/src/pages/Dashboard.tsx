import { useAuth } from "@/contexts/AuthContext";
import { useEffect, useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import DashboardLayout from "@/components/shell/DashboardLayout";
import { LoadingState, MetricStrip, PageContainer, RecordStub, StatCard, StatusBadge, type RecordTone, type StatTone } from "@/components/PageParts";
import { Button } from "@/components/ui/button";
import { Link } from "react-router-dom";
import { ArrowRight, RotateCw } from "lucide-react";
import { format } from "date-fns";
import { getErrorMessage } from "@/lib/errors";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Row = Record<string, any>;

const latest = (rows: Row[], field: string) =>
  [...rows].sort((a, b) => new Date(b[field] ?? 0).getTime() - new Date(a[field] ?? 0).getTime()).slice(0, 4);

const toneOfCertificate = (row: Row): RecordTone =>
  row.status === "revoked" || row.status === "revoke_pending"
    ? "revoked"
    : row.status === "superseded"
      ? "superseded"
      : row.valid_until && new Date(row.valid_until).getTime() < Date.now()
        ? "expired"
        : "valid";

const toneOfRequest = (status: string): RecordTone => (status === "approved" ? "valid" : status === "denied" ? "revoked" : "pending");

const people = (n: number) => (n === 1 ? "1 person is" : `${n} people are`);

const Dashboard = () => {
  const { user, userRole } = useAuth();
  const [stats, setStats] = useState({
    totalCertificates: 0,
    issuedCertificates: 0,
    thisMonth: 0,
    uniqueStudents: 0,
    pendingRequests: 0,
    approvedRequests: 0,
    totalUsers: 0,
    activeProviders: 0,
    sharedAccess: 0,
    expiredCertificates: 0,
    supersededCertificates: 0,
  });
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  // Latest rows from the queries the figures are counted from (no extra requests).
  const [recent, setRecent] = useState<Row[]>([]);

  useEffect(() => {
    if (user && userRole) {
      fetchDashboardData();
    } else if (user) {
      setLoading(false);
    }
  }, [user, userRole]);

  const fetchDashboardData = async () => {
    setLoadError(null);
    try {
      switch (userRole) {
        case "certificate_provider":
          await fetchProviderStats();
          break;
        case "student":
          await fetchStudentStats();
          break;
        case "interviewer":
          await fetchInterviewerStats();
          break;
        case "student_admin":
          await fetchAdminStats();
          break;
      }
    } catch (error) {
      console.error("Error fetching dashboard data:", error);
      setLoadError(getErrorMessage(error, "Failed to load your dashboard"));
    } finally {
      setLoading(false);
    }
  };

  const fetchProviderStats = async () => {
    const [certs, thisMonth, students, rows] = await Promise.all([
      supabase.from("certificates").select("*", { count: "exact" }).eq("provider_id", user?.id),
      supabase
        .from("certificates")
        .select("*", { count: "exact" })
        .eq("provider_id", user?.id)
        .gte("issued_at", new Date(new Date().getFullYear(), new Date().getMonth(), 1).toISOString()),
      supabase.from("certificates").select("student_uid").eq("provider_id", user?.id),
      supabase.from("certificates").select("*").eq("provider_id", user?.id),
    ]);

    const uniqueStudentCount = new Set(students.data?.map(c => c.student_uid) || []).size;
    const certRows = rows.data || [];
    const now = Date.now();
    setRecent(latest(certRows, "issued_at"));
    const expiredCount = certRows.filter(
      (c) => c.status === "issued" && typeof c.valid_until === "string" && new Date(c.valid_until).getTime() < now,
    ).length;
    const supersededCount = certRows.filter((c) => c.status === "superseded").length;

    setStats({
      ...stats,
      totalCertificates: certs.count || 0,
      thisMonth: thisMonth.count || 0,
      uniqueStudents: uniqueStudentCount,
      expiredCertificates: expiredCount,
      supersededCertificates: supersededCount,
    });
  };

  const fetchStudentStats = async () => {
    const [certs, pending, approved, rows] = await Promise.all([
      supabase.from("certificates").select("*", { count: "exact" }).eq("student_id", user?.id),
      supabase
        .from("access_requests")
        .select("*", { count: "exact" })
        .eq("student_id", user?.id)
        .eq("status", "pending"),
      supabase
        .from("access_requests")
        .select("*", { count: "exact" })
        .eq("student_id", user?.id)
        .eq("status", "approved"),
      supabase.from("certificates").select("*").eq("student_id", user?.id),
    ]);

    const now = Date.now();
    const expiredCount = (rows.data || []).filter(
      (c) => c.status === "issued" && typeof c.valid_until === "string" && new Date(c.valid_until).getTime() < now,
    ).length;

    setRecent(latest(rows.data || [], "issued_at"));
    setStats({
      ...stats,
      totalCertificates: certs.count || 0,
      pendingRequests: pending.count || 0,
      sharedAccess: approved.count || 0,
      expiredCertificates: expiredCount,
    });
  };

  const fetchInterviewerStats = async () => {
    const [total, approved, pending, rows] = await Promise.all([
      supabase.from("access_requests").select("*", { count: "exact" }).eq("interviewer_id", user?.id),
      supabase
        .from("access_requests")
        .select("*", { count: "exact" })
        .eq("interviewer_id", user?.id)
        .eq("status", "approved"),
      supabase
        .from("access_requests")
        .select("*", { count: "exact" })
        .eq("interviewer_id", user?.id)
        .eq("status", "pending"),
      // The counting queries return no rows, so the list is fetched on its own.
      supabase.from("access_requests").select("*").eq("interviewer_id", user?.id),
    ]);

    setRecent(latest(rows.data || [], "requested_at"));
    setStats({
      ...stats,
      totalCertificates: total.count || 0,
      approvedRequests: approved.count || 0,
      pendingRequests: pending.count || 0,
    });
  };

  const fetchAdminStats = async () => {
    const [users, certs, issued, providers, requests, rows] = await Promise.all([
      supabase.from("profiles").select("*", { count: "exact" }),
      supabase.from("certificates").select("*", { count: "exact" }),
      supabase.from("certificates").select("*", { count: "exact" }).eq("status", "issued"),
      supabase
        .from("user_roles")
        .select("*", { count: "exact" })
        .eq("role", "certificate_provider"),
      supabase.from("access_requests").select("*", { count: "exact" }).eq("status", "pending"),
      // The counting queries return no rows, so the list is fetched on its own.
      supabase.from("certificates").select("*"),
    ]);

    setRecent(latest(rows.data || [], "issued_at"));
    setStats({
      ...stats,
      totalUsers: users.count || 0,
      totalCertificates: certs.count || 0,
      issuedCertificates: issued.count || 0,
      activeProviders: providers.count || 0,
      pendingRequests: requests.count || 0,
    });
  };

  if (loading) {
    return (
      <DashboardLayout>
        <PageContainer>
          <LoadingState label="Loading your overview…" />
        </PageContainer>
      </DashboardLayout>
    );
  }

  if (loadError) {
    return (
      <DashboardLayout>
        <PageContainer className="max-w-xl">
          <div role="alert" className="sheet-surface p-6">
            <h1 className="text-xl font-bold">Could not load your overview</h1>
            <p className="mt-2 text-sm text-muted-foreground">{loadError}</p>
            <Button variant="outline" onClick={fetchDashboardData} className="mt-4">
              <RotateCw className="h-4 w-4" />
              Try again
            </Button>
          </div>
        </PageContainer>
      </DashboardLayout>
    );
  }

  type Figure = { title: string; value: number; desc: string; tone?: StatTone };
  type Action = { label: string; href: string };
  const config: { headline: string; lead: string; action: Action; secondary: Action[]; figures: Figure[]; recentTitle: string; recentLink: Action } =
    userRole === "student"
      ? {
          headline: stats.pendingRequests > 0
              ? `${people(stats.pendingRequests)} waiting for your answer`
              : stats.totalCertificates === 0
                ? "No certificates yet"
                : "Your certificates are in order",
          lead:
            stats.pendingRequests > 0
              ? "Someone asked to see your certificates. Approve or decline each request."
              : "Open any certificate to see its status, QR code and who can view it.",
          action: stats.pendingRequests > 0 ? { label: "Review requests", href: "/dashboard/requests" } : { label: "View my certificates", href: "/dashboard/certificates" },
          secondary: [
            stats.pendingRequests > 0 ? { label: "View my certificates", href: "/dashboard/certificates" } : { label: "Share a certificate", href: "/dashboard/requests" },
          ],
          figures: [
            { title: "Certificates", value: stats.totalCertificates, desc: "Issued to you" },
            { title: "Pending requests", value: stats.pendingRequests, desc: "Awaiting your response", tone: stats.pendingRequests ? "warning" : "primary" },
            { title: "Shared access", value: stats.sharedAccess, desc: "Approved requests" },
            { title: "Expired", value: stats.expiredCertificates, desc: "Validity lapsed", tone: stats.expiredCertificates ? "warning" : "primary" },
          ],
          recentTitle: "Latest certificates",
          recentLink: { label: "All certificates", href: "/dashboard/certificates" },
        }
      : userRole === "interviewer"
        ? {
            headline: stats.pendingRequests > 0 ? `${stats.pendingRequests} request${stats.pendingRequests === 1 ? "" : "s"} still waiting for a reply` : "No requests are waiting",
            lead: "Ask a student for access with their Student UID, then check the certificates they share.",
            action: { label: "Request access", href: "/dashboard/request-access" },
            secondary: [
              { label: "Find a student", href: "/dashboard/users" },
              { label: "Shared certificates", href: "/dashboard/certificates" },
            ],
            figures: [
              { title: "Requests sent", value: stats.totalCertificates, desc: "All time" },
              { title: "Approved", value: stats.approvedRequests, desc: "Access granted" },
              { title: "Pending", value: stats.pendingRequests, desc: "Awaiting approval", tone: stats.pendingRequests ? "warning" : "primary" },
            ],
            recentTitle: "Latest requests",
            recentLink: { label: "All requests", href: "/dashboard/requests" },
          }
        : {
            headline: stats.pendingRequests > 0 ? `${stats.pendingRequests} access request${stats.pendingRequests === 1 ? " is" : "s are"} pending` : "The register at a glance",
            lead: "Manage people and roles, review every certificate and watch the platform’s security.",
            action: { label: "Manage users", href: "/dashboard/users" },
            secondary: [
              { label: "All certificates", href: "/dashboard/certificates" },
              { label: "Security center", href: "/dashboard/security" },
            ],
            figures: [
              { title: "Users", value: stats.totalUsers, desc: "Registered" },
              { title: "Certificates", value: stats.totalCertificates, desc: "All records" },
              { title: "Issued", value: stats.issuedCertificates, desc: "Currently marked issued" },
              { title: "Providers", value: stats.activeProviders, desc: "Active issuers" },
              { title: "Pending requests", value: stats.pendingRequests, desc: "Across all students", tone: stats.pendingRequests ? "warning" : "primary" },
            ],
            recentTitle: "Latest certificates",
            recentLink: { label: "All certificates", href: "/dashboard/certificates" },
          };

  return (
    <DashboardLayout>
      <PageContainer className="space-y-8">
        <header>
          <p className="truncate text-muted-foreground">Signed in as {user?.email}</p>
          <h1 className="mt-1 max-w-3xl text-[2rem] font-extrabold leading-[1.08] tracking-[-0.025em] md:text-[3rem]">{config.headline}</h1>
          <p className="text-pretty mt-3 max-w-2xl text-lg leading-relaxed text-muted-foreground">{config.lead}</p>
          <div className="mt-5 flex flex-wrap gap-2">
            <Button asChild size="lg">
              <Link to={config.action.href}>
                {config.action.label}
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Link>
            </Button>
            {config.secondary.map((a) => (
              <Button key={a.href} asChild size="lg" variant="outline">
                <Link to={a.href}>{a.label}</Link>
              </Button>
            ))}
          </div>
        </header>

        <MetricStrip>
          {config.figures.map((c) => (
            <StatCard key={c.title} title={c.title} value={c.value} description={c.desc} tone={c.tone} />
          ))}
        </MetricStrip>

        <div className="grid gap-8 lg:grid-cols-[1.6fr_1fr]">
          <section aria-labelledby="recent-title" className="min-w-0">
            <div className="mb-3 flex items-baseline justify-between gap-3">
              <h2 id="recent-title" className="text-xl font-bold">
                {config.recentTitle}
              </h2>
              <Link to={config.recentLink.href} className="text-sm font-semibold text-primary underline-offset-4 hover:underline">
                {config.recentLink.label}
              </Link>
            </div>
            {recent.length === 0 ? (
              <p className="sheet-surface p-6 text-sm text-muted-foreground">
                {userRole === "interviewer" ? "You haven’t asked anyone for access yet." : "No certificates yet. They appear here once an institution issues one."}
              </p>
            ) : (
              <ul className="space-y-2">
                {recent.map((row) => {
                  const isRequest = userRole === "interviewer";
                  const tone = isRequest ? toneOfRequest(row.status) : toneOfCertificate(row);
                  const when = isRequest ? row.requested_at : row.issued_at;
                  return (
                    <li key={row.id} className="sheet-surface flex overflow-hidden">
                      <RecordStub seed={isRequest ? row.student_uid : row.id} tone={tone} className="w-16" />
                      <div className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-2 px-4 py-3">
                        <div className="min-w-0">
                          <p className="truncate font-semibold">{isRequest ? `Student ${row.student_uid}` : row.certificate_name}</p>
                          <p className="field-label">
                            {isRequest ? "Requested" : "Issued"} {when ? format(new Date(when), "d MMM yyyy") : "—"}
                            {!isRequest && userRole === "student_admin" && row.student_uid ? `, student ${row.student_uid}` : ""}
                          </p>
                        </div>
                        <StatusBadge
                          state={isRequest ? (row.status === "approved" ? "VALID" : row.status === "denied" ? "REVOKED" : "PENDING") : tone.toUpperCase()}
                          label={isRequest ? row.status : tone[0].toUpperCase() + tone.slice(1)}
                          className="capitalize"
                        />
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>

          <section aria-labelledby="how-title" className="min-w-0">
            <h2 id="how-title" className="mb-3 text-xl font-bold">
              How a check works
            </h2>
            <ol className="sheet-surface divide-y divide-border">
              {[
                ["The issuer’s record is found", "The verdict is computed on the server, never from the file you hold."],
                ["The file is compared", "Its SHA-256 fingerprint was stored when it was issued."],
                ["The ledger is consulted", "Only for certificates that were anchored."],
                ["Dates and revocation are applied", "An expired or withdrawn certificate is never shown as valid."],
              ].map(([title, detail], i) => (
                <li key={title} className="flex gap-3 p-4">
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full bg-accent text-sm font-bold text-accent-foreground">{i + 1}</span>
                  <div>
                    <p className="text-sm font-semibold">{title}</p>
                    <p className="field-label">{detail}</p>
                  </div>
                </li>
              ))}
            </ol>
          </section>
        </div>
      </PageContainer>
    </DashboardLayout>
  );
};

export default Dashboard;
