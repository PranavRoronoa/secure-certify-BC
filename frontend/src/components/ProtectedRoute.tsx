import { useEffect } from "react";
import { useNavigate, Link } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import { Loader2, ShieldAlert } from "lucide-react";
import { UserRole } from "@/lib/auth";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import DashboardLayout from "@/components/shell/DashboardLayout";

interface ProtectedRouteProps {
  children: React.ReactNode;
  /** Single required role. Shorthand for `requiredRoles={[role]}`. */
  requiredRole?: UserRole;
  /**
   * Any one of these roles is enough. Use this for pages that more than one role
   * legitimately needs — the student directory, for instance, is a role
   * management surface for an admin and a lookup surface for an interviewer,
   * and the two are the same list.
   */
  requiredRoles?: UserRole[];
}

const ProtectedRoute = ({ children, requiredRole, requiredRoles }: ProtectedRouteProps) => {
  const { user, userRole, loading } = useAuth();
  const navigate = useNavigate();

  const allowed = requiredRole ? [requiredRole] : requiredRoles;
  const isAllowed = allowed ? allowed.includes(userRole as UserRole) : true;
  // Naming every permitted role keeps the refusal message accurate: with a list
  // of two, telling the user they "need the admin role" would be wrong.
  const allowedLabel = allowed?.map((r) => r.replace(/_/g, " ")).join(" or ");

  // Visitors with no session are still redirected to sign in. A signed-in user
  // who simply lacks the required role is deliberately NOT redirected any more:
  // silently bouncing them to /dashboard made stale links and bookmarks look
  // broken. They now get an explicit unauthorized state, rendered inside the
  // normal layout so they can navigate somewhere useful.
  useEffect(() => {
    if (!loading && !user) {
      navigate("/auth");
    }
  }, [user, loading, navigate]);

  if (loading) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <Loader2 className="h-8 w-8 animate-spin text-primary" />
      </div>
    );
  }

  if (!user) return null;

  if (!isAllowed) {
    return (
      <DashboardLayout>
        <div className="container max-w-7xl mx-auto p-4 md:p-8">
          <Card className="max-w-lg mx-auto">
            <CardHeader>
              <div className="h-12 w-12 rounded-lg bg-destructive/10 flex items-center justify-center mb-2">
                <ShieldAlert className="h-6 w-6 text-destructive" />
              </div>
              <CardTitle>You don&apos;t have access to this page</CardTitle>
              <CardDescription>
                This area is limited to accounts with the{" "}
                <span className="font-medium">{allowedLabel}</span> role. Your
                account is signed in as{" "}
                <span className="font-medium">{userRole?.replace(/_/g, " ") || "no role"}</span>.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Button asChild>
                <Link to="/dashboard">Back to dashboard</Link>
              </Button>
            </CardContent>
          </Card>
        </div>
      </DashboardLayout>
    );
  }

  return <>{children}</>;
};

export default ProtectedRoute;
