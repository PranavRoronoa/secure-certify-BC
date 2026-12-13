import { FormEvent, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Check, X } from "lucide-react";
import { cn } from "@/lib/utils";
import { RecordStub, VerdictPlate } from "@/components/PageParts";
import PublicLayout from "@/components/shell/PublicLayout";

/* ── Sample verdicts ── */

type SampleKey = "valid" | "revoked" | "altered" | "expired";

const SAMPLES: Record<
  SampleKey,
  { tab: string; state: SampleKey; headline: string; line: string; checks: { ok: boolean; text: string }[] }
> = {
  valid: {
    tab: "Valid",
    state: "valid",
    headline: "This certificate checks out.",
    line: "Issued by the institution, in date, and still in force.",
    checks: [
      { ok: true, text: "Issuer record found" },
      { ok: true, text: "File matches its fingerprint" },
      { ok: true, text: "Not revoked, not expired" },
    ],
  },
  revoked: {
    tab: "Revoked",
    state: "revoked",
    headline: "The issuer withdrew this one.",
    line: "It was real once, but you should not rely on it.",
    checks: [
      { ok: true, text: "Issuer record found" },
      { ok: true, text: "File matches its fingerprint" },
      { ok: false, text: "Revoked by the issuer" },
    ],
  },
  altered: {
    tab: "Altered",
    state: "altered",
    headline: "The file was changed after issue.",
    line: "Its fingerprint no longer matches what the issuer recorded.",
    checks: [
      { ok: true, text: "Issuer record found" },
      { ok: false, text: "File does not match its fingerprint" },
      { ok: true, text: "Not revoked, not expired" },
    ],
  },
  expired: {
    tab: "Expired",
    state: "expired",
    headline: "Its validity period has ended.",
    line: "A genuine record whose valid-until date has passed.",
    checks: [
      { ok: true, text: "Issuer record found" },
      { ok: true, text: "File matches its fingerprint" },
      { ok: false, text: "Validity period has ended" },
    ],
  },
};

const SampleSheet = () => {
  const [key, setKey] = useState<SampleKey>("valid");
  const s = SAMPLES[key];
  return (
    <figure className="min-w-0 text-foreground">
      <div role="tablist" aria-label="Sample results" className="mb-3 flex flex-wrap gap-1">
        {(Object.keys(SAMPLES) as SampleKey[]).map((k) => (
          <button
            key={k}
            role="tab"
            type="button"
            aria-selected={key === k}
            onClick={() => setKey(k)}
            className={cn(
              "h-9 rounded-full px-4 text-sm font-semibold transition-colors",
              key === k ? "bg-spine-foreground text-spine" : "text-spine-muted hover:text-spine-foreground",
            )}
          >
            {SAMPLES[k].tab}
          </button>
        ))}
      </div>
      <div role="tabpanel">
        <VerdictPlate key={key} state={s.state} seed="specimen-certificate" title={s.headline} description={s.line}>
          <ul className="space-y-2 text-sm">
            {s.checks.map((c) => (
              <li key={c.text} className="flex items-center gap-2.5">
                <span
                  aria-hidden="true"
                  className={cn(
                    "flex h-5 w-5 shrink-0 items-center justify-center rounded-full",
                    c.ok ? "bg-success text-success-foreground" : "bg-destructive text-destructive-foreground",
                  )}
                >
                  {c.ok ? <Check className="h-3 w-3" strokeWidth={3} /> : <X className="h-3 w-3" strokeWidth={3} />}
                </span>
                <span className="sr-only">{c.ok ? "Passed: " : "Failed: "}</span>
                {c.text}
              </li>
            ))}
          </ul>
        </VerdictPlate>
      </div>
      <figcaption className="mt-3 text-[0.8125rem] text-spine-muted">Sample result for illustration. It holds no real person’s data.</figcaption>
    </figure>
  );
};

const STEPS = [
  { title: "An institution issues it", body: "The record is uploaded and the file is fingerprinted with SHA-256, so any later change to it can be detected." },
  { title: "The student shares it", body: "Students choose which certificates an interviewer can open, what they may do with them, and until when." },
  { title: "Anyone checks it", body: "Scan the QR code or paste the link. The answer is worked out on the server from the records, never from the file you were handed." },
];

const MEANINGS = [
  { tone: "valid" as const, label: "Valid", meaning: "Issued, in date and still in force." },
  { tone: "expired" as const, label: "Expired", meaning: "A real record whose validity period has ended." },
  { tone: "revoked" as const, label: "Revoked", meaning: "Withdrawn by the issuer. Do not rely on it." },
  { tone: "altered" as const, label: "Altered", meaning: "The file no longer matches its recorded fingerprint." },
];

const tokenFromRaw = (raw: string) => {
  const v = raw.trim();
  try {
    return new URL(v).searchParams.get("token") || v;
  } catch {
    return v;
  }
};

const Index = () => {
  const navigate = useNavigate();
  const { user, userRole, loading } = useAuth();
  const [tokenInput, setTokenInput] = useState("");

  useEffect(() => {
    if (!loading && user) {
      navigate(userRole === "certificate_provider" ? "/provider" : "/dashboard");
    }
  }, [user, loading, userRole, navigate]);

  const handleVerify = (e: FormEvent) => {
    e.preventDefault();
    const token = tokenFromRaw(tokenInput);
    navigate(token ? `/dashboard/verify?token=${encodeURIComponent(token)}` : "/dashboard/verify");
  };

  return (
    <PublicLayout>
      <section className="on-spine">
        <div className="mx-auto grid max-w-[1320px] items-center gap-12 px-4 pb-16 pt-10 sm:px-6 lg:grid-cols-[1.05fr_1fr] lg:gap-16 lg:pb-24 lg:pt-16">
          <div className="min-w-0">
            <h1 className="text-[2.75rem] font-extrabold leading-[1.02] tracking-[-0.035em] sm:text-[4rem] lg:text-[4.5rem]">
              Does this certificate hold up?
            </h1>
            <p className="text-pretty mt-5 max-w-xl text-lg leading-relaxed text-spine-muted">
              Paste its link or code. We compare it with the issuer’s own records and answer in plain words. No account needed.
            </p>

            <form onSubmit={handleVerify} className="mt-8 max-w-xl" aria-label="Verify a certificate">
              <Label htmlFor="hero-token" className="text-spine-foreground">
                Certificate link or code
              </Label>
              <div className="mt-2 flex flex-col gap-2 rounded-2xl bg-card p-2 sm:flex-row">
                <input
                  id="hero-token"
                  value={tokenInput}
                  onChange={(e) => setTokenInput(e.target.value)}
                  placeholder="Paste the link from the QR code"
                  autoComplete="off"
                  spellCheck={false}
                  className="h-12 min-w-0 flex-1 rounded-xl bg-transparent px-3 text-base text-foreground placeholder:text-muted-foreground focus-visible:!outline-ring"
                />
                <Button type="submit" size="lg" className="h-12 rounded-xl px-6 text-base focus-visible:!outline-ring">
                  Check certificate
                </Button>
              </div>
            </form>
            <p className="mt-4 text-sm text-spine-muted">
              <Link to="/auth" className="font-semibold text-spine-foreground underline underline-offset-4">
                Sign in
              </Link>{" "}
              to share or issue certificates.
            </p>
          </div>
          <SampleSheet />
        </div>
      </section>

      <section className="mx-auto max-w-[1320px] px-4 py-16 sm:px-6 lg:py-20">
        <h2 className="text-[2rem] font-extrabold leading-tight tracking-[-0.02em]">How a certificate travels</h2>
        <ol className="mt-8 grid gap-8 md:grid-cols-3 md:gap-0">
          {STEPS.map((step, i) => (
            <li key={step.title} className="md:pr-10">
              <div className="flex items-center gap-3">
                <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-primary text-lg font-extrabold text-primary-foreground">
                  {i + 1}
                </span>
                {i < STEPS.length - 1 && <span aria-hidden="true" className="hidden h-px flex-1 bg-border md:block" />}
              </div>
              <h3 className="mt-4 text-xl font-bold">{step.title}</h3>
              <p className="mt-2 leading-relaxed text-muted-foreground">{step.body}</p>
            </li>
          ))}
        </ol>
      </section>

      <section className="mx-auto max-w-[1320px] px-4 pb-16 sm:px-6 lg:pb-24">
        <h2 className="text-[2rem] font-extrabold leading-tight tracking-[-0.02em]">What each result means</h2>
        <p className="mt-2 text-muted-foreground">The same words and colours appear everywhere in the app.</p>
        <ul className="mt-8 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {MEANINGS.map((v) => (
            <li key={v.label} className="sheet-surface flex overflow-hidden">
              <RecordStub seed="specimen-certificate" tone={v.tone} className="w-20" />
              <div className="p-4">
                <h3 className="text-lg font-bold">{v.label}</h3>
                <p className="mt-1 text-sm leading-relaxed text-muted-foreground">{v.meaning}</p>
              </div>
            </li>
          ))}
        </ul>
        <div className="mt-10 flex flex-wrap gap-3">
          <Button asChild size="lg">
            <Link to="/auth?mode=signup">Create an account</Link>
          </Button>
          <Button asChild size="lg" variant="outline">
            <Link to="/track">Track a certificate</Link>
          </Button>
        </div>
      </section>
    </PublicLayout>
  );
};

export default Index;
