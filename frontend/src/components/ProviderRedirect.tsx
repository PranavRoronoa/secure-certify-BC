import { ReactNode } from "react";
import { Navigate } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";

// Certificate providers live entirely in the Provider Panel (/provider/*). The
// legacy generic-dashboard routes are shared with other roles, so this sends
// only a certificate_provider to the matching panel page and leaves every other
// role on the shared page unchanged. Prevents the "jump to another panel" where
// a provider bounced between the generic dashboard shell and the panel shell.
interface ProviderRedirectProps {
  to: string;
  children: ReactNode;
}

const ProviderRedirect = ({ to, children }: ProviderRedirectProps) => {
  const { userRole } = useAuth();
  if (userRole === "certificate_provider") {
    return <Navigate to={to} replace />;
  }
  return <>{children}</>;
};

export default ProviderRedirect;
