import { useAuth } from "@/contexts/AuthContext";
import { useEffect, useState } from "react";
import { supabase } from "@/integrations/supabase/client";
import DashboardLayout from "@/components/DashboardLayout";
import ProtectedRoute from "@/components/ProtectedRoute";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Shield, ShieldCheck, FileText, Users, TrendingUp, AlertTriangle, RotateCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useNavigate } from "react-router-dom";
import { PageContainer, PageHeader, StatCard, TermHint, LoadingState, EmptyState } from "@/components/PageParts";
import { getErrorMessage } from "@/lib/errors";

const Dashboard = () => {
  const { user, userRole } = useAuth();
  const navigate = useNavigate();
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
  // Without this the page renders zeros when a query fails, which reads as
  // "you have no certificates" rather than "this did not load".
  const [loadError, setLoadError] = useState<string | null>(null);

  useEffect(() => {
    if (user && userRole) {
      fetchDashboardData();
    } else if (user) {
      // A signed-in user with no role row: nothing to compute, so the
      // dashboard must settle instead of spinning forever.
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
      // Row-level fetch for the lifecycle roll-ups below. Expiry is a computed
      // verdict (a certificate whose valid_until has passed), supersession is
      // a stored status — both mirror what the Certificates page shows.
      supabase.from("certificates").select("*").eq("provider_id", user?.id),
    ]);

    const uniqueStudentCount = new Set(students.data?.map(c => c.student_uid) || []).size;
    const certRows = rows.data || [];
    const now = Date.now();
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

    setStats({
      ...stats,
      totalCertificates: certs.count || 0,
      pendingRequests: pending.count || 0,
      sharedAccess: approved.count || 0,
      expiredCertificates: expiredCount,
    });
  };

  const fetchInterviewerStats = async () => {
    const [total, approved, pending] = await Promise.all([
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
    ]);

    setStats({
      ...stats,
      totalCertificates: total.count || 0,
      approvedRequests: approved.count || 0,
      pendingRequests: pending.count || 0,
    });
  };

  const fetchAdminStats = async () => {
    const [users, certs, issued, providers, requests] = await Promise.all([
      supabase.from("profiles").select("*", { count: "exact" }),
      supabase.from("certificates").select("*", { count: "exact" }),
      // Carried over from the former standalone Statistics page: the only
      // metric it tracked that the admin dashboard did not already show.
      supabase.from("certificates").select("*", { count: "exact" }).eq("status", "issued"),
      supabase
        .from("user_roles")
        .select("*", { count: "exact" })
        .eq("role", "certificate_provider"),
      supabase.from("access_requests").select("*", { count: "exact" }).eq("status", "pending"),
    ]);

    setStats({
      ...stats,
      totalUsers: users.count || 0,
      totalCertificates: certs.count || 0,
      issuedCertificates: issued.count || 0,
      activeProviders: providers.count || 0,
      pendingRequests: requests.count || 0,
    });
  };

  const getDashboardContent = () => {
    const greeting = `Welcome back, ${user?.email}!`;

    if (loading) {
      return <LoadingState label="Loading dashboard..." />;
    }

    // Shown instead of the stat cards, so a failed load can never be mistaken
    // for a genuine count of zero.
    if (loadError) {
      return (
        <EmptyState
          icon={AlertTriangle}
          title="Could not load your dashboard"
          description={loadError}
          action={
            <Button variant="outline" size="sm" onClick={fetchDashboardData}>
              <RotateCw className="h-4 w-4 mr-2" />
              Try again
            </Button>
          }
        />
      );
    }

    switch (userRole) {
      case "certificate_provider":
        return (
          <div className="space-y-6">
            <PageHeader title="Certificate Provider Dashboard" description={greeting} />

            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
              <StatCard title="Total Issued" value={stats.totalCertificates} icon={FileText} description="certificates issued" tone="primary" />
              <StatCard title="This Month" value={stats.thisMonth} icon={TrendingUp} description="new certificates" tone="secondary" />
              <StatCard title="Students" value={stats.uniqueStudents} icon={Users} description="unique students" tone="success" />
              <StatCard title="Expired" value={stats.expiredCertificates} icon={AlertTriangle} description="validity lapsed" tone="warning" />
              <StatCard title="Superseded" value={stats.supersededCertificates} icon={RotateCw} description="replaced certificates" tone="secondary" />
            </div>

            <Card>
              <CardHeader>
                <CardTitle>Quick Actions</CardTitle>
                <CardDescription>Get started with certificate management</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <p className="text-sm text-muted-foreground">
                  {stats.totalCertificates === 0
                    ? "Start by issuing a certificate to a student."
                    : "Issue certificates to students by uploading certificate files and assigning them to student UIDs. Protecting a certificate with a blockchain anchor is a separate, optional step available from My Certificates."}
                </p>
                {stats.totalCertificates > 0 && (
                  <TermHint>
                    A blockchain anchor records a certificate's fingerprint on a tamper-evident
                    ledger, so any later change to the file can be detected.
                  </TermHint>
                )}
                <Button onClick={() => navigate("/provider/issue")}>
                  <FileText className="h-4 w-4 mr-2" />
                  Issue New Certificate
                </Button>
              </CardContent>
            </Card>
          </div>
        );

      case "student":
        return (
          <div className="space-y-6">
            <PageHeader title="Student Dashboard" description={greeting} />

            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
              <StatCard title="My Certificates" value={stats.totalCertificates} icon={FileText} description="total certificates" tone="primary" />
              <StatCard title="Pending Requests" value={stats.pendingRequests} icon={Users} description="awaiting response" tone="warning" />
              <StatCard title="Shared Access" value={stats.sharedAccess} icon={Shield} description="active shares" tone="secondary" />
              <StatCard title="Expired" value={stats.expiredCertificates} icon={AlertTriangle} description="validity lapsed" tone="warning" />
            </div>

            <Card>
              <CardHeader>
                <CardTitle>Your Certificates</CardTitle>
                <CardDescription>View and manage your certificate collection</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <p className="text-sm text-muted-foreground">
                  {stats.totalCertificates > 0
                    ? "View all your certificates and manage access requests from interviewers."
                    : "You haven't received any certificates yet. Once certificate providers issue certificates to you, they will appear here."}
                </p>
                <div className="flex flex-wrap gap-2">
                  <Button onClick={() => navigate("/dashboard/certificates")} variant="default">
                    <FileText className="h-4 w-4 mr-2" />
                    View Certificates
                  </Button>
                  {stats.pendingRequests > 0 && (
                    <Button onClick={() => navigate("/dashboard/requests")} variant="outline">
                      <Users className="h-4 w-4 mr-2" />
                      Review Requests ({stats.pendingRequests})
                    </Button>
                  )}
                </div>
              </CardContent>
            </Card>
          </div>
        );

      case "interviewer":
        return (
          <div className="space-y-6">
            <PageHeader title="Interviewer Dashboard" description={greeting} />

            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
              <StatCard title="Verification Requests" value={stats.totalCertificates} icon={Shield} description="total requests" tone="primary" />
              <StatCard title="Approved" value={stats.approvedRequests} icon={FileText} description="approved access" tone="success" />
              <StatCard title="Pending" value={stats.pendingRequests} icon={Users} description="awaiting approval" tone="warning" />
            </div>

            <Card>
              <CardHeader>
                <CardTitle>Certificate Verification</CardTitle>
                <CardDescription>Request access to student certificates</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <p className="text-sm text-muted-foreground">
                  {stats.totalCertificates === 0
                    ? "Verify a certificate or request access to a student's shared certificate."
                    : "Enter a student's UID to request access to their certificates for verification purposes."}
                </p>
                <div className="flex flex-wrap gap-2">
                  <Button onClick={() => navigate("/dashboard/request-access")}>
                    <Users className="h-4 w-4 mr-2" />
                    Request Access
                  </Button>
                  <Button onClick={() => navigate("/dashboard/requests")} variant="outline">
                    <FileText className="h-4 w-4 mr-2" />
                    My Requests
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        );

      case "student_admin":
        return (
          <div className="space-y-6">
            <PageHeader title="Admin Dashboard" description={greeting} />

            <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
              <StatCard title="Total Users" value={stats.totalUsers} icon={Users} description="registered users" tone="primary" />
              <StatCard title="Certificates" value={stats.totalCertificates} icon={FileText} description="all certificates in system" tone="secondary" />
              <StatCard title="Issued" value={stats.issuedCertificates} icon={ShieldCheck} description="successfully issued" tone="success" />
              <StatCard title="Providers" value={stats.activeProviders} icon={Shield} description="active providers" tone="primary" />
              <StatCard title="Requests" value={stats.pendingRequests} icon={TrendingUp} description="pending approvals" tone="warning" />
            </div>

            <Card>
              <CardHeader>
                <CardTitle>Platform Overview</CardTitle>
                <CardDescription>Manage users, certificates, and system settings</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4">
                <p className="text-sm text-muted-foreground">
                  {stats.totalCertificates === 0
                    ? "Review platform activity and manage users."
                    : "As a Student Admin, you have full access to manage all users, view all certificates, and control platform settings."}
                </p>
                <div className="flex flex-wrap gap-2">
                  <Button onClick={() => navigate("/dashboard/users")}>
                    <Users className="h-4 w-4 mr-2" />
                    Manage Users
                  </Button>
                  <Button onClick={() => navigate("/dashboard/certificates")} variant="outline">
                    <FileText className="h-4 w-4 mr-2" />
                    View All Certificates
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        );

      default:
        return (
          <PageHeader
            title="Dashboard"
            description="Please set up your role to access your dashboard."
          />
        );
    }
  };

  return (
    <ProtectedRoute>
      <DashboardLayout>
        <PageContainer>{getDashboardContent()}</PageContainer>
      </DashboardLayout>
    </ProtectedRoute>
  );
};

export default Dashboard;
