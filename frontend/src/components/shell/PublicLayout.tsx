import { ReactNode } from "react";
import { Link, useLocation } from "react-router-dom";
import { useTheme } from "next-themes";
import { Moon, Sun } from "lucide-react";
import Brand from "@/components/Brand";
import { useAuth } from "@/contexts/AuthContext";
import { cn } from "@/lib/utils";

/** Frame for pages anyone can open: home, sign in, verification and tracking. */
const PublicLayout = ({ children }: { children: ReactNode }) => {
  const { pathname } = useLocation();
  const { user } = useAuth();
  const { resolvedTheme, setTheme } = useTheme();
  const dark = resolvedTheme === "dark";

  const links = [
    { title: "Verify", url: "/dashboard/verify" },
    { title: "Track", url: "/track" },
    user ? { title: "Your workspace", url: "/dashboard" } : { title: "Sign in", url: "/auth" },
  ];

  return (
    <div className="flex min-h-screen flex-col bg-background">
      <a
        href="#main"
        className="sr-only z-[60] rounded-md bg-card px-3 py-2 text-sm font-medium text-foreground shadow-medium focus:not-sr-only focus:fixed focus:left-4 focus:top-4"
      >
        Skip to content
      </a>
      <header className="on-spine">
        <div className="mx-auto flex h-16 max-w-[1320px] items-center gap-3 px-4 sm:px-6">
          <Brand markOnlyOnSmall />
          <nav aria-label="Public" className="ml-auto flex items-center gap-1">
            {links.map((link) => (
              <Link
                key={link.url}
                to={link.url}
                aria-current={pathname === link.url ? "page" : undefined}
                className={cn(
                  "rounded-full px-3 py-2 text-sm font-medium transition-colors sm:px-4",
                  pathname === link.url ? "bg-spine-foreground text-spine" : "text-spine-muted hover:text-spine-foreground",
                )}
              >
                {link.title}
              </Link>
            ))}
            <button
              type="button"
              onClick={() => setTheme(dark ? "light" : "dark")}
              aria-label={dark ? "Switch to light theme" : "Switch to dark theme"}
              className="inline-flex h-10 w-10 items-center justify-center rounded-full text-spine-muted hover:text-spine-foreground"
            >
              {dark ? <Sun className="h-4 w-4" aria-hidden="true" /> : <Moon className="h-4 w-4" aria-hidden="true" />}
            </button>
          </nav>
        </div>
      </header>

      <main id="main" tabIndex={-1} className="flex-1 focus:outline-none">
        {children}
      </main>

      <footer className="border-t border-border">
        <p className="mx-auto max-w-[1320px] px-4 py-5 text-[0.8125rem] text-muted-foreground sm:px-6">
          Anyone can verify or track a certificate on SecureCertify. No account needed.
        </p>
      </footer>
    </div>
  );
};

export default PublicLayout;
