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
  Users, 
  Search, 
  Settings, 
  LogOut,
  LayoutDashboard,
  User,
  ScanSearch,
  Activity
} from "lucide-react";
import { BrandMark, Wordmark } from "@/components/Brand";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { useLocation } from "react-router-dom";

interface DashboardLayoutProps {
  children: ReactNode;
}

const DashboardLayout = ({ children }: DashboardLayoutProps) => {
  const { userRole, signOut } = useAuth();
  const location = useLocation();

  const getMenuItems = () => {
    const baseItems = [
      { title: "Dashboard", url: "/dashboard", icon: LayoutDashboard },
      { title: "Profile", url: "/dashboard/profile", icon: User },
    ];

    const verifyItem = { title: "Verify Certificate", url: "/dashboard/verify", icon: Search };
    // AI-assisted verification: upload a certificate file and check it against
    // the records + SHA-256 + ledger + lifecycle. Available to every role.
    const aiVerifyItem = { title: "AI Verify (Upload)", url: "/dashboard/ai-verify", icon: ScanSearch };
    // Tracking is role-agnostic on the server — the interviewer gets the grants
    // they hold, a student their own certificates, an admin the registry — so
    // it is offered to every role rather than duplicated per branch below.
    const trackingItem = { title: "Track Certificates", url: "/dashboard/tracking", icon: Activity };

    switch (userRole) {
      // Certificate providers are redirected into the dedicated Provider Panel
      // (see ProviderRedirect + ProviderLayout), so they never render this
      // generic sidebar — no duplicate provider workflow / "Provider Panel"
      // jump link lives here any more.
      case "student":
        return [
          ...baseItems,
          { title: "My Certificates", url: "/dashboard/certificates", icon: FileText },
          { title: "Access Requests", url: "/dashboard/requests", icon: Users },
          trackingItem,
          verifyItem,
          aiVerifyItem,
        ];
      case "interviewer":
        return [
          ...baseItems,
          trackingItem,
          // The directory doubles as the student lookup an interviewer needs
          // before requesting access: it returns the account id and the Student
          // UID, which is what "Request Access" asks for.
          { title: "Student Search", url: "/dashboard/users", icon: Users },
          { title: "Request Access", url: "/dashboard/request-access", icon: Users },
          { title: "My Requests", url: "/dashboard/requests", icon: FileText },
          verifyItem,
          aiVerifyItem,
        ];
      case "student_admin":
        return [
          ...baseItems,
          { title: "Manage Users", url: "/dashboard/users", icon: Users },
          { title: "All Certificates", url: "/dashboard/certificates", icon: FileText },
          trackingItem,
          verifyItem,
          aiVerifyItem,
        ];
      default:
        return [...baseItems, trackingItem, verifyItem, aiVerifyItem];
    }
  };

  const menuItems = getMenuItems();
  const isActive = (path: string) => location.pathname === path;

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
                  <p className="text-xs text-muted-foreground capitalize">
                    {userRole?.replace("_", " ")} panel
                  </p>
                </div>
              </div>
            </div>

            <SidebarGroup>
              <SidebarGroupLabel>Navigation</SidebarGroupLabel>
              <SidebarGroupContent>
                <SidebarMenu>
                  {menuItems.map((item) => (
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

            <div className="mt-auto p-4 border-t">
              <Button
                variant="ghost"
                className="w-full justify-start"
                onClick={signOut}
              >
                <LogOut className="h-4 w-4 mr-2" />
                Sign Out
              </Button>
            </div>
          </SidebarContent>
        </Sidebar>

        <main className="flex-1 flex flex-col">
          <header className="h-14 border-b flex items-center justify-between px-4 bg-card">
            <SidebarTrigger />
            <p className="hidden text-xs text-muted-foreground sm:block">
              Records are fingerprinted and ledger-anchored on issue.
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

export default DashboardLayout;
