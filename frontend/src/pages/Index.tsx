import { useEffect } from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Brand, BrandMark } from "@/components/Brand";
import {
  ArrowRight,
  ShieldCheck,
  FileCheck,
  Fingerprint,
  Lock,
  QrCode,
  GraduationCap,
  Landmark,
  SearchCheck,
  ScanSearch,
  Share2,
  FilePlus2,
} from "lucide-react";

/* ── Hero certificate visual (pure product story, no stock imagery) ──────── */

const SampleCertificate = () => (
  <div className="relative mx-auto w-full max-w-sm -rotate-2 rounded-xl border border-border bg-card p-6 shadow-strong transition-transform duration-500 hover:rotate-0 hover:scale-[1.02]">
    {/* Wax-seal mark, out on the paper edge */}
    <div className="absolute -right-4 -top-4">
      <BrandMark className="h-11 w-11 rounded-full shadow-medium" />
    </div>

    <div className="flex items-center justify-between">
      <span className="font-display text-sm font-semibold text-foreground">SecureCertify</span>
      <span className="rotate-3 rounded border-2 border-seal px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-[0.2em] text-seal">
        Verified
      </span>
    </div>

    <div className="my-5 border-y border-dashed border-border/70 py-5">
      <p className="font-display text-2xl font-semibold leading-snug tracking-tight">
        Bachelor of Science in Computer Science
      </p>
      <p className="mt-2 text-sm text-muted-foreground">
        Awarded to <span className="font-medium text-foreground">Ada Okafor</span>
        <span className="font-mono text-xs"> · SC-2024-00871</span>
      </p>
    </div>

    <div className="flex items-end justify-between gap-4">
      <div className="space-y-1 text-xs text-muted-foreground">
        <p>
          Issued by <span className="font-medium text-foreground">Lagos Institute of Tech</span>
        </p>
        <p className="font-mono text-[10px]">sha256:9f2c…b1e4 · ledger #4211</p>
      </div>
      <div className="flex shrink-0 items-center gap-1.5">
        <Fingerprint className="h-4 w-4 text-secondary" />
        <QrCode className="h-5 w-5 text-secondary" />
      </div>
    </div>

    <div className="mt-4 flex items-center gap-1.5 text-xs font-medium text-success">
      <ShieldCheck className="h-4 w-4" />
      Lifecycle: valid · fingerprint matches
    </div>
  </div>
);

/* ── Trust strip — technical commitments, no fake logos ─────────────────── */

const TRUST_CHIPS = ["SHA-256 fingerprints", "Ledger-anchored", "Role-scoped access", "QR-auditable"];

/* ── Feature grid ────────────────────────────────────────────────────────── */

const FEATURES = [
  {
    index: "01",
    icon: FileCheck,
    title: "Issue certificates",
    body: "Providers upload and issue records in seconds. Each file is fingerprinted the moment it lands.",
    tone: "text-primary bg-primary/10",
  },
  {
    index: "02",
    icon: QrCode,
    title: "Verify by QR, no account",
    body: "Every certificate carries a QR anyone can scan to check its verdict instantly — without exposing the file.",
    tone: "text-secondary bg-secondary/15",
  },
  {
    index: "03",
    icon: Fingerprint,
    title: "Tamper detection",
    body: "SHA-256 on upload and a tamper-evident ledger mean any change to the file is caught and reported.",
    tone: "text-seal bg-seal/10",
  },
  {
    index: "04",
    icon: Lock,
    title: "Controlled sharing",
    body: "Students choose exactly which certificates an interviewer sees, with optional expiry and instant revoke.",
    tone: "text-success bg-success/10",
  },
];

/* ── How it works ────────────────────────────────────────────────────────── */

const STEPS = [
  {
    icon: Landmark,
    title: "Issue",
    body: "A provider uploads the record. The file is fingerprinted and the entry lands on the ledger.",
    meta: "provider · one upload",
  },
  {
    icon: Share2,
    title: "Share",
    body: "The student grants an interviewer access to selected certificates, with permissions and expiry.",
    meta: "student · full control",
  },
  {
    icon: ScanSearch,
    title: "Verify",
    body: "Anyone scans the QR or searches the UID. The verdict is computed from the records, not from the file.",
    meta: "public · no account",
  },
];

/* ── Persona section — who it is for ─────────────────────────────────────── */

const PERSONAS = [
  {
    icon: GraduationCap,
    role: "Students",
    points: ["Hold every certificate in one registry", "Share selected records with interviewers", "Revoke or expire access at any time"],
  },
  {
    icon: Landmark,
    role: "Providers",
    points: ["Issue certificate records in one step", "Watch validity, integrity and ledger status", "Keep an append-only audit of every action"],
  },
  {
    icon: SearchCheck,
    role: "Interviewers",
    points: ["Verify a QR or UID in seconds", "Read machine-computed verdicts", "See what the student chose to share — nothing more"],
  },
];

const Index = () => {
  const navigate = useNavigate();
  const { user, userRole, loading } = useAuth();

  useEffect(() => {
    if (!loading && user) {
      if (userRole === null) return;
      navigate(userRole === "certificate_provider" ? "/provider" : "/dashboard");
    }
  }, [user, loading, userRole, navigate]);

  return (
    <div className="min-h-screen bg-background">
      {/* ── Top bar ──────────────────────────────────────────────────── */}
      <header className="border-b border-border/70 bg-card/70 backdrop-blur-sm">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3.5">
          <Brand />
          <div className="flex items-center gap-2 sm:gap-3">
            <Button
              asChild
              variant="ghost"
              size="sm"
              className="text-sm text-muted-foreground hover:text-foreground"
            >
              <a href="#verify" onClick={(e) => { e.preventDefault(); navigate("/dashboard/verify"); }}>
                Verify a certificate
              </a>
            </Button>
            <Button asChild size="sm">
              <a href="#signin" onClick={(e) => { e.preventDefault(); navigate("/auth"); }}>
                Sign in
              </a>
            </Button>
          </div>
        </div>
      </header>

      {/* ── Hero ─────────────────────────────────────────────────────── */}
      <section className="relative overflow-hidden">
        <div className="bg-grid absolute inset-0" aria-hidden />
        <div className="absolute inset-x-0 top-0 h-px bg-border" aria-hidden />
        <div className="relative mx-auto grid max-w-6xl items-center gap-12 px-4 py-16 md:py-24 lg:grid-cols-2">
          <div className="animate-fade-up max-w-xl">
            <p className="text-[11px] font-semibold uppercase tracking-[0.22em] text-secondary">
              Certificate registry · educational records
            </p>
            <h1 className="text-balance mt-4 font-display text-4xl font-semibold leading-[1.05] tracking-tight text-foreground sm:text-5xl md:text-6xl">
              Trust, stamped on every certificate.
            </h1>
            <p className="mt-5 max-w-lg text-lg leading-relaxed text-muted-foreground">
              SecureCertify makes it simple to issue, share, and verify educational
              certificates — every file fingerprinted, ledger-anchored, and scannable
              by anyone, without an account.
            </p>
            <div className="mt-8 flex flex-col gap-3 sm:flex-row sm:items-center">
              <Button size="lg" className="shadow-medium" onClick={() => navigate("/auth")}>
                Get started
                <ArrowRight className="ml-2 h-4 w-4" />
              </Button>
              <Button
                size="lg"
                variant="outline"
                onClick={() => navigate("/dashboard/verify")}
              >
                <ShieldCheck className="mr-2 h-5 w-5 text-secondary" />
                Verify a certificate
              </Button>
            </div>
            <p className="mt-4 text-sm text-muted-foreground">
              Verification is public — no account required.
            </p>
          </div>

          <div className="animate-fade-in px-2 py-6 [animation-delay:150ms] lg:py-0">
            <SampleCertificate />
          </div>
        </div>
      </section>

      {/* ── Trust strip ──────────────────────────────────────────────── */}
      <section className="border-y border-border/70 bg-card/60">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-center gap-x-8 gap-y-3 px-4 py-5">
          <span className="text-xs font-semibold uppercase tracking-[0.18em] text-muted-foreground">
            Built on
          </span>
          {TRUST_CHIPS.map((chip) => (
            <span key={chip} className="font-mono text-xs font-medium text-foreground/80">
              {chip}
            </span>
          ))}
        </div>
      </section>

      {/* ── How it works ─────────────────────────────────────────────── */}
      <section className="mx-auto max-w-6xl px-4 py-16 md:py-20">
        <div className="mb-12 max-w-2xl">
          <p className="text-[11px] font-semibold uppercase tracking-[0.22em] text-secondary">
            The workflow
          </p>
          <h2 className="mt-3 font-display text-3xl font-semibold tracking-tight md:text-4xl">
            Issue. Share. Verify.
          </h2>
          <p className="mt-3 text-muted-foreground">
            A single, understandable loop that every role fits into — no jargon to decode.
          </p>
        </div>

        <ol className="grid gap-4 lg:grid-cols-3 lg:gap-6">
          {STEPS.map((step, i) => (
            <li
              key={step.title}
              className="gradient-card relative rounded-xl border border-border/70 p-6 shadow-soft"
            >
              <span className="absolute right-5 top-5 font-display text-4xl font-semibold text-primary/10">
                {String(i + 1).padStart(2, "0")}
              </span>
              <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-primary text-primary-foreground">
                <step.icon className="h-5 w-5" />
              </div>
              <h3 className="mt-4 font-display text-xl font-semibold tracking-tight">{step.title}</h3>
              <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{step.body}</p>
              <p className="mt-4 font-mono text-[11px] uppercase tracking-wider text-secondary">
                {step.meta}
              </p>
            </li>
          ))}
        </ol>
      </section>

      {/* ── Features — four corners of trust ─────────────────────────── */}
      <section className="border-y border-border/70 bg-card/50">
        <div className="mx-auto max-w-6xl px-4 py-16 md:py-20">
          <div className="mb-12 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between">
            <div className="max-w-2xl">
              <p className="text-[11px] font-semibold uppercase tracking-[0.22em] text-secondary">
                Why it can be trusted
              </p>
              <h2 className="mt-3 font-display text-3xl font-semibold tracking-tight md:text-4xl">
                Four corners of trust
              </h2>
              <p className="mt-3 text-muted-foreground">
                Every record is checked at every step — the verdicts come from the
                server, never from the browser.
              </p>
            </div>
            <Button asChild variant="outline" size="sm">
              <a href="#cta" onClick={(e) => { e.preventDefault(); navigate("/auth"); }}>
                Join the registry <ArrowRight className="ml-2 h-4 w-4" />
              </a>
            </Button>
          </div>

          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            {FEATURES.map((f) => (
              <article
                key={f.index}
                className="group rounded-xl border border-border/70 bg-card p-6 shadow-soft transition-shadow duration-300 hover:shadow-medium"
              >
                <div className="flex items-center justify-between">
                  <div className={`flex h-10 w-10 items-center justify-center rounded-lg ${f.tone}`}>
                    <f.icon className="h-5 w-5" />
                  </div>
                  <span className="font-mono text-xs text-muted-foreground/70">{f.index}</span>
                </div>
                <h3 className="mt-5 font-display text-lg font-semibold tracking-tight">{f.title}</h3>
                <p className="mt-2 text-sm leading-relaxed text-muted-foreground">{f.body}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      {/* ── Who it's for ─────────────────────────────────────────────── */}
      <section className="mx-auto max-w-6xl px-4 py-16 md:py-20">
        <div className="mb-12 max-w-2xl">
          <p className="text-[11px] font-semibold uppercase tracking-[0.22em] text-secondary">
            For everyone in the loop
          </p>
          <h2 className="mt-3 font-display text-3xl font-semibold tracking-tight md:text-4xl">
            One platform, three honest roles.
          </h2>
        </div>

        <div className="grid gap-4 lg:grid-cols-3 lg:gap-6">
          {PERSONAS.map((p) => (
            <article key={p.role} className="rounded-xl border border-border/70 bg-card p-6 shadow-soft">
              <div className="flex items-center gap-3">
                <div className="flex h-10 w-10 items-center justify-center rounded-lg bg-muted text-foreground">
                  <p.icon className="h-5 w-5" />
                </div>
                <h3 className="font-display text-lg font-semibold tracking-tight">{p.role}</h3>
              </div>
              <ul className="mt-4 space-y-2.5">
                {p.points.map((pt) => (
                  <li key={pt} className="flex gap-2.5 text-sm leading-relaxed text-muted-foreground">
                    <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-secondary" />
                    {pt}
                  </li>
                ))}
              </ul>
            </article>
          ))}
        </div>
      </section>

      {/* ── CTA ──────────────────────────────────────────────────────── */}
      <section className="mx-auto max-w-6xl px-4 pb-16 md:pb-20" id="cta">
        <div className="gradient-hero relative overflow-hidden rounded-2xl px-6 py-14 text-center text-primary-foreground md:py-16">
          <div className="bg-grid absolute inset-0 opacity-20" aria-hidden />
          <div className="relative mx-auto max-w-2xl">
            <p className="font-mono text-xs uppercase tracking-[0.24em] text-primary-foreground/60">
              The registry is open
            </p>
            <h2 className="text-balance mt-4 font-display text-3xl font-semibold tracking-tight md:text-4xl">
              Put the institution&apos;s word on record.
            </h2>
            <p className="mx-auto mt-4 max-w-lg text-primary-foreground/75">
              Create your account and issue the first certificate in under a minute.
            </p>
            <div className="mt-8 flex flex-col items-center justify-center gap-3 sm:flex-row">
              <Button
                size="lg"
                variant="secondary"
                className="shadow-strong"
                onClick={() => navigate("/auth")}
              >
                Create your account
                <ArrowRight className="ml-2 h-5 w-5" />
              </Button>
              <Button
                size="lg"
                variant="outline"
                onClick={() => navigate("/dashboard/verify")}
                className="border-primary-foreground/30 bg-white/5 text-primary-foreground hover:bg-white/10 hover:text-primary-foreground"
              >
                <ShieldCheck className="mr-2 h-5 w-5" />
                Verify a certificate
              </Button>
            </div>
          </div>
        </div>
      </section>

      {/* ── Footer ───────────────────────────────────────────────────── */}
      <footer className="border-t border-border/70">
        <div className="mx-auto flex max-w-6xl flex-col items-center justify-between gap-4 px-4 py-8 sm:flex-row">
          <div className="flex items-center gap-2">
            <BrandMark className="h-7 w-7 rounded-md" />
            <span className="font-display text-sm font-semibold text-foreground">SecureCertify</span>
          </div>
          <p className="text-center text-xs text-muted-foreground">
            &copy; {new Date().getFullYear()} SecureCertify. Issued records are auditable; verification is public.
          </p>
          <Badge variant="outline" className="font-mono text-[10px] font-medium">
            local integrity ledger
          </Badge>
        </div>
      </footer>
    </div>
  );
};

export default Index;