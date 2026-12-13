import { ReactNode, useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { useTheme } from "next-themes";
import { ChevronDown, LogOut, Search, SunMoon } from "lucide-react";
import { useAuth } from "@/contexts/AuthContext";
import Brand from "@/components/Brand";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { CommandDialog, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList, CommandSeparator } from "@/components/ui/command";
import { ThemeChoices } from "@/components/shell/ThemeMenu";
import { accountLinksFor, isCurrent, ROLE_NAMES, spacesFor } from "@/components/shell/navigation";
import { cn } from "@/lib/utils";

const isMac = () => typeof navigator !== "undefined" && /Mac|iPhone|iPad/i.test(navigator.userAgent);

/**
 * The signed-in frame. Top level: the jobs ("spaces") on the ink band.
 * Second level: the pages of the current job on the paper below. On phones the
 * spaces move to a bar at the bottom, within reach of a thumb.
 */
const AppShell = ({ children, note }: { children: ReactNode; note?: ReactNode }) => {
  const { user, userRole, signOut } = useAuth();
  const { resolvedTheme, setTheme } = useTheme();
  const { pathname } = useLocation();
  const navigate = useNavigate();
  const [paletteOpen, setPaletteOpen] = useState(false);

  const spaces = spacesFor(userRole);
  const account = accountLinksFor(userRole);
  const current = spaces.find((s) => s.items.some((i) => isCurrent(pathname, i.url)));
  const email = user?.email ?? "";
  const roleName = (userRole && ROLE_NAMES[userRole]) || "Account";
  const darkNow = resolvedTheme === "dark";

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);

  const go = (url: string) => {
    setPaletteOpen(false);
    navigate(url);
  };

  return (
    <div className="flex min-h-screen flex-col bg-background">
      <a
        href="#main"
        className="sr-only z-[60] rounded-md bg-card px-3 py-2 text-sm font-medium text-foreground shadow-medium focus:not-sr-only focus:fixed focus:left-4 focus:top-4"
      >
        Skip to content
      </a>

      <header className="sticky top-0 z-30">
        <div className="on-spine">
          <div className="mx-auto flex h-16 max-w-[1320px] items-center gap-4 px-4 sm:px-6">
            <Brand markOnlyOnSmall />

            <nav aria-label="Main" className="ml-4 hidden h-full items-stretch gap-1 md:flex">
              {spaces.map((space) => {
                const active = space === current;
                return (
                  <Link
                    key={space.title}
                    to={space.items[0].url}
                    aria-current={active ? "true" : undefined}
                    className={cn(
                      "relative mt-2.5 flex items-center gap-2 rounded-t-xl px-3.5 pb-2 text-[0.9375rem] font-medium transition-colors lg:px-4",
                      active ? "bg-background text-foreground [&:focus-visible]:outline-ring" : "text-spine-muted hover:text-spine-foreground",
                    )}
                  >
                    <space.icon className="hidden h-4 w-4 lg:block" aria-hidden="true" />
                    {space.title}
                  </Link>
                );
              })}
            </nav>

            <div className="ml-auto flex items-center gap-2">
              <button
                type="button"
                onClick={() => setPaletteOpen(true)}
                aria-label="Search pages and actions"
                className="inline-flex h-10 items-center gap-2 rounded-lg border border-spine-foreground/20 px-3 text-sm text-spine-muted transition-colors hover:border-spine-foreground/50 hover:text-spine-foreground"
              >
                <Search className="h-4 w-4" aria-hidden="true" />
                <span className="hidden xl:inline">Go to</span>
                <kbd className="hidden font-mono text-xs xl:inline">{isMac() ? "⌘K" : "Ctrl K"}</kbd>
              </button>

              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <button
                    type="button"
                    aria-label="Account menu"
                    className="inline-flex h-10 items-center gap-2 rounded-lg px-1.5 text-sm transition-colors hover:bg-spine-foreground/10"
                  >
                    <span className="flex h-8 w-8 items-center justify-center rounded-full bg-spine-foreground text-sm font-bold text-spine">
                      {(email || roleName).charAt(0).toUpperCase()}
                    </span>
                    <span className="hidden max-w-[10rem] truncate lg:inline">{roleName}</span>
                    <ChevronDown className="hidden h-4 w-4 text-spine-muted lg:block" aria-hidden="true" />
                  </button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="w-72">
                  <DropdownMenuLabel className="space-y-0.5 font-normal">
                    <p className="truncate font-semibold" title={email || undefined}>
                      {email || "Your account"}
                    </p>
                    <p className="field-label">{roleName}</p>
                  </DropdownMenuLabel>
                  <DropdownMenuSeparator />
                  {account.map((link) => (
                    <DropdownMenuItem key={link.url} asChild className="h-9 cursor-pointer">
                      <Link to={link.url} aria-current={pathname === link.url ? "page" : undefined}>
                        {link.title}
                      </Link>
                    </DropdownMenuItem>
                  ))}
                  <DropdownMenuSeparator />
                  <ThemeChoices />
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onSelect={() => signOut()} className="h-9 cursor-pointer gap-2 text-destructive focus:text-destructive">
                    <LogOut className="h-4 w-4" aria-hidden="true" /> Sign out
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          </div>
        </div>

        {current && current.items.length > 1 && (
          <nav aria-label={`${current.title} pages`} className="border-b border-border bg-background">
            <ul className="no-scrollbar mx-auto flex max-w-[1320px] gap-1 overflow-x-auto px-4 py-2 sm:px-6">
              {current.items.map((item) => {
                const active = isCurrent(pathname, item.url);
                return (
                  <li key={item.url} className="shrink-0">
                    <Link
                      to={item.url}
                      aria-current={active ? "page" : undefined}
                      className={cn(
                        "block rounded-full px-4 py-1.5 text-sm transition-colors",
                        active ? "bg-foreground font-semibold text-background" : "text-muted-foreground hover:bg-muted hover:text-foreground",
                      )}
                    >
                      {item.title}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </nav>
        )}
      </header>

      <main id="main" tabIndex={-1} className="min-w-0 flex-1 focus:outline-none">
        {children}
      </main>

      <footer className="pb-24 md:pb-0">
        {note && <p className="mx-auto max-w-[1320px] px-4 py-5 text-[0.8125rem] leading-relaxed text-muted-foreground sm:px-6">{note}</p>}
      </footer>

      <nav aria-label="Main" className="on-spine fixed inset-x-0 bottom-0 z-30 pb-[env(safe-area-inset-bottom)] md:hidden">
        <ul className="grid h-16" style={{ gridTemplateColumns: `repeat(${spaces.length}, minmax(0, 1fr))` }}>
          {spaces.map((space) => {
            const active = space === current;
            return (
              <li key={space.title}>
                <Link
                  to={space.items[0].url}
                  aria-current={active ? "true" : undefined}
                  className={cn("flex h-full flex-col items-center justify-center gap-1 text-xs", active ? "font-bold text-spine-foreground" : "text-spine-muted")}
                >
                  <span className={cn("flex h-7 w-12 items-center justify-center rounded-full", active && "bg-spine-foreground text-spine")}>
                    <space.icon className="h-[1.125rem] w-[1.125rem]" aria-hidden="true" />
                  </span>
                  <span className="max-w-full truncate px-0.5">{space.title}</span>
                </Link>
              </li>
            );
          })}
        </ul>
      </nav>

      <CommandDialog open={paletteOpen} onOpenChange={setPaletteOpen}>
        <CommandInput placeholder="Where do you want to go?" />
        <CommandList>
          <CommandEmpty>No page matches that. Try a different word.</CommandEmpty>
          {spaces.map((space) => (
            <CommandGroup key={space.title} heading={space.title}>
              {space.items.map((item) => (
                <CommandItem key={item.url} value={`${space.title} ${item.title}`} onSelect={() => go(item.url)}>
                  <space.icon className="mr-3 h-4 w-4 text-primary" aria-hidden="true" />
                  {item.title}
                </CommandItem>
              ))}
            </CommandGroup>
          ))}
          <CommandSeparator />
          <CommandGroup heading="Account">
            {account.map((link) => (
              <CommandItem key={link.url} value={link.title} onSelect={() => go(link.url)}>
                {link.title}
              </CommandItem>
            ))}
            <CommandItem
              value="Switch theme appearance dark light"
              onSelect={() => {
                setTheme(darkNow ? "light" : "dark");
                setPaletteOpen(false);
              }}
            >
              <SunMoon className="mr-3 h-4 w-4 text-primary" aria-hidden="true" />
              {darkNow ? "Switch to light theme" : "Switch to dark theme"}
            </CommandItem>
            <CommandItem value="Sign out" onSelect={() => { setPaletteOpen(false); signOut(); }}>
              <LogOut className="mr-3 h-4 w-4 text-primary" aria-hidden="true" />
              Sign out
            </CommandItem>
          </CommandGroup>
        </CommandList>
      </CommandDialog>
    </div>
  );
};

export default AppShell;
