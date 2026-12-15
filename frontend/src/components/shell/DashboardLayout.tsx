import { ReactNode } from "react";
import { useAuth } from "@/contexts/AuthContext";
import AppShell from "@/components/shell/AppShell";
import ProviderLayout from "@/components/shell/ProviderLayout";

/** Frame for /dashboard pages. Providers keep their own navigation here too. */
const DashboardLayout = ({ children }: { children: ReactNode }) => {
  const { userRole } = useAuth();
  if (userRole === "certificate_provider") return <ProviderLayout>{children}</ProviderLayout>;
  return <AppShell note="Each certificate is fingerprinted when it is issued, so later changes can be detected.">{children}</AppShell>;
};

export default DashboardLayout;
