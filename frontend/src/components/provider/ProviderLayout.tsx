import { ReactNode } from "react";
import { useAuth } from "@/contexts/AuthContext";
import {
  Sidebar,
  SidebarContent,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarTrigger,
} from "@/components/ui/sidebar";
import { NavLink } from "@/components/NavLink";
import {
  FileText,
  LayoutDashboard,
  PlusCircle,
  Search,
  Ban,
  History,
  Settings,
  LogOut,
  User,
  Activity,
} from "lucide-react";
import { BrandMark, Wordmark } from "@/components/Brand";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { useLocation } from "react-router-dom";

interface ProviderLayoutProps {
  children: ReactNode;
}

const PROVIDER_LINKS = [
  { title: "Dashboard", url: "/provider", icon: LayoutDashboard },
  { title: "Issue Certificate", url: "/provider/issue", icon: PlusCircle },
  { title: "Certificates", url: "/provider/certificates", icon: FileText },
  { title: "Verification", url: "/provider/verification", icon: Search },
  { title: "Revocations", url: "/provider/revocations", icon: Ban },
  { title: "Audit History", url: "/provider/audit", icon: History },
  { title: "Tracking", url: "/provider/tracking", icon: Activity },
  { title: "Settings", url: "/provider/settings", icon: Settings },
];

const ProviderLayout = ({ children }: ProviderLayoutProps) => {
  const { user, userRole, signOut } = useAuth();
  const location = useLocation();

  const isActive = (path: string) => {
    if (path === "/provider") return location.pathname === "/provider";
    return location.pathname.startsWith(path) || location.pathname === path;
  };

  return (
    <SidebarProvider>
      <div className="min-h-screen flex w-full">
        <Sidebar className="border-r">
          <SidebarContent>
            <div className="p-4 border-b">
              <div className="flex items-center gap-2.5">
                <BrandMark />
                <div>
                  <Wordmark />
                  <p className="text-xs text-muted-foreground">Certificate Provider Panel</p>
                </div>
              </div>
            </div>

            <SidebarGroup>
              <SidebarGroupLabel>Provider</SidebarGroupLabel>
              <SidebarGroupContent>
                <SidebarMenu>
                  {PROVIDER_LINKS.map((item) => (
                    <SidebarMenuItem key={item.title}>
                      <SidebarMenuButton asChild>
                        <NavLink
                          to={item.url}
                          className={cn(
                            "flex items-center gap-3 px-3 py-2 rounded-lg transition-colors",
                            isActive(item.url)
                              ? "bg-primary text-primary-foreground"
                              : "hover:bg-muted"
                          )}
                        >
                          <item.icon className="h-4 w-4" />
                          <span>{item.title}</span>
                        </NavLink>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  ))}
                </SidebarMenu>
              </SidebarGroupContent>
            </SidebarGroup>

            <SidebarGroup>
              <SidebarGroupLabel>Account</SidebarGroupLabel>
              <SidebarGroupContent>
                <SidebarMenu>
                  <SidebarMenuItem>
                    <SidebarMenuButton asChild>
                      <NavLink
                        to="/dashboard/profile"
                        className={cn(
                          "flex items-center gap-3 px-3 py-2 rounded-lg transition-colors",
                          location.pathname === "/dashboard/profile"
                            ? "bg-primary text-primary-foreground"
                            : "hover:bg-muted"
                        )}
                      >
                        <User className="h-4 w-4" />
                        <span>My Profile</span>
                      </NavLink>
                    </SidebarMenuButton>
                  </SidebarMenuItem>
                </SidebarMenu>
              </SidebarGroupContent>
            </SidebarGroup>

            <div className="mt-auto p-4 border-t space-y-3">
              <p className="text-xs text-muted-foreground leading-relaxed">
                Anchors are held on this platform&apos;s{" "}
                <span className="font-medium">Local Integrity Ledger</span> — tamper-evident
                bookkeeping internal to SecureCertify, not a public blockchain.
              </p>
              <Button variant="ghost" className="w-full justify-start" onClick={signOut}>
                <LogOut className="h-4 w-4 mr-2" />
                Sign Out
              </Button>
              <p className="text-xs text-muted-foreground">
                {userRole ? `Signed in as ${userRole.replace("_", " ")}` : "Signed in"}{user ? ` (${user.email})` : ""}
              </p>
            </div>
          </SidebarContent>
        </Sidebar>

        <main className="flex-1 flex flex-col">
          <header className="h-14 border-b flex items-center justify-between px-4 bg-card">
            <SidebarTrigger />
            <p className="hidden text-xs text-muted-foreground sm:block">
              Actions are written to the audit log.
            </p>
          </header>
          <div className="flex-1 overflow-auto">
            {children}
          </div>
        </main>
      </div>
    </SidebarProvider>
  );
};

export default ProviderLayout;