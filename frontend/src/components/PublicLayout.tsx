import { ReactNode } from "react";
import { Link } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Brand } from "@/components/Brand";

interface PublicLayoutProps {
  children: ReactNode;
}

/**
 * Minimal, sidebar-free shell for pages an anonymous visitor can legitimately
 * reach — currently just public certificate verification. Deliberately does NOT
 * render DashboardLayout: showing an authenticated-looking sidebar (with nav
 * links that dead-end at a login wall, and a Sign Out button) to someone who
 * has never signed in is a confusing trust signal on a verification page.
 */
const PublicLayout = ({ children }: PublicLayoutProps) => (
  <div className="min-h-screen flex flex-col bg-background">
    <header className="border-b bg-card">
      <div className="container max-w-5xl mx-auto flex items-center justify-between gap-4 px-4 py-3">
        <Brand />
        <Button asChild variant="outline" size="sm">
          <Link to="/auth">Sign In</Link>
        </Button>
      </div>
    </header>

    <main className="flex-1">{children}</main>

    <footer className="border-t py-6">
      <div className="container max-w-5xl mx-auto px-4 flex items-center justify-center gap-2 text-center text-sm text-muted-foreground">
        <ShieldCheck className="h-4 w-4 text-secondary" />
        Public certificate verification &middot; SecureCertify &middot;{" "}
        {/* A verifier who wants the step-by-step journey rather than a yes/no
            verdict needs somewhere to get to it; the QR code on the document
            opens this page directly, and this makes it reachable without one. */}
        <Link to="/track" className="underline underline-offset-4 hover:text-foreground">
          Track a certificate
        </Link>
      </div>
    </footer>
  </div>
);

export default PublicLayout;
