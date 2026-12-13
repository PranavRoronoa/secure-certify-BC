import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { AlertCircle, ScanLine } from "lucide-react";
import { format } from "date-fns";
import PublicLayout from "@/components/shell/PublicLayout";
import { PageContainer, PageHeader, EmptyState, KV, KVList, Panel, TermHint } from "@/components/PageParts";
import { Rosette } from "@/components/record/Rosette";
import { ValidityBadge } from "@/components/CertificateBadges";
import { getErrorMessage } from "@/lib/errors";
import { trackByRegistrationNumber, type PublicTrackingSummary } from "@/lib/trackingApi";
import { TrackingTimeline } from "@/components/tracking/TrackingTimeline";
import { TrackingStateBadge } from "@/utils/trackingStatus";

const TrackCertificate = () => {
  const [searchParams] = useSearchParams();
  const [registrationNumber, setRegistrationNumber] = useState(searchParams.get("r") ?? "");
  const [token, setToken] = useState(searchParams.get("t") ?? "");
  const [summary, setSummary] = useState<PublicTrackingSummary | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [isLoading, setIsLoading] = useState(false);
  const [hasSearched, setHasSearched] = useState(false);

  const lookup = useCallback(async (registration: string, capability?: string) => {
    const trimmed = registration.trim();
    if (!trimmed) {
      setError("Enter the registration number printed on the certificate.");
      return;
    }
    setIsLoading(true);
    setError(null);
    try {
      const result = await trackByRegistrationNumber(trimmed, capability || undefined);
      setSummary(result);
      setHasSearched(true);
    } catch (err) {
      setSummary(null);
      setHasSearched(true);
      setError(getErrorMessage(err, "Could not look up that certificate"));
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    const registration = searchParams.get("r");
    if (registration) void lookup(registration, searchParams.get("t") ?? undefined);
  }, []);

  const steps = summary
    ? summary.steps.map((step) => ({
        key: step.key,
        label: step.label,
        state: step.state,
        at: null,
        actor: null,
        description: undefined,
      }))
    : [];

  return (
    <PublicLayout>
      <PageContainer className="max-w-3xl space-y-5">
        <PageHeader
          title="Track a certificate"
          description="Enter the registration number from the certificate, together with the tracking token from its link or QR code, to see how far through its journey it is."
        />

        <form className="sheet-surface space-y-4 p-5 sm:p-7" onSubmit={(event) => { event.preventDefault(); void lookup(registrationNumber, token); }}>
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-2">
              <Label htmlFor="tracking-registration">Registration number</Label>
              <Input id="tracking-registration" value={registrationNumber} onChange={(event) => setRegistrationNumber(event.target.value)} placeholder="For example CERT-2026-00001" autoComplete="off" spellCheck={false} className="font-mono" />
            </div>
            <div className="space-y-2">
              <Label htmlFor="tracking-token">Tracking token</Label>
              <Input id="tracking-token" value={token} onChange={(event) => setToken(event.target.value)} placeholder="Paste it from the link or QR code" autoComplete="off" spellCheck={false} />
            </div>
          </div>
          <p className="field-label">The registration number is printed on the certificate. The token acts as proof that you were given the document.</p>
          <Button type="submit" size="lg" disabled={isLoading} className="w-full">
            <ScanLine className="h-5 w-5" aria-hidden />
            {isLoading ? "Looking up…" : "Track this certificate"}
          </Button>
        </form>

        {error && (
          <div role="alert" className="flex items-start gap-3 rounded-2xl border border-destructive/40 bg-destructive/10 p-4">
            <AlertCircle className="mt-0.5 h-5 w-5 shrink-0 text-destructive" aria-hidden />
            <p className="text-sm">{error}</p>
          </div>
        )}

        {summary && (
          <Panel>
            <div className="on-spine flex items-center gap-4 p-5">
              <Rosette seed={summary.registrationNumber || registrationNumber} className="h-16 w-16" settle />
              <div className="min-w-0">
                <h2 className="break-words text-xl font-extrabold">{summary.certificateName || "Certificate"}</h2>
                <p className="break-words text-sm text-spine-muted">
                  <span className="font-mono">{summary.registrationNumber || registrationNumber}</span>
                  {summary.studentUid && <>, student <span className="font-mono">{summary.studentUid}</span></>}
                </p>
              </div>
            </div>
            <div className="space-y-6 p-5">
              <div className="flex flex-wrap items-center gap-2">
                <TrackingStateBadge state={summary.trackingState} />
                <ValidityBadge result={summary.validity} />
              </div>
              <KVList>
                <KV label="Issued">{summary.issuedAt ? format(new Date(summary.issuedAt), "d MMM yyyy") : "—"}</KV>
                <KV label="Valid until">{summary.validUntil ? format(new Date(summary.validUntil), "d MMM yyyy") : "—"}</KV>
                <KV label="Times viewed">{summary.counts.views}</KV>
                <KV label="Times downloaded">{summary.counts.downloads}</KV>
              </KVList>
              <div>
                <h3 className="mb-3 text-lg font-bold">Certificate journey</h3>
                <TrackingTimeline steps={steps} currentStep={summary.currentStep} />
              </div>
              <TermHint>This view shows the certificate’s public journey only. Who viewed it, and every internal action taken on it, are recorded separately and shared only with the student, the issuing provider and an administrator.</TermHint>
              <p className="field-label">Each step is written once, when it happens, and cannot be edited or removed afterwards. If a step is missing, it did not happen.</p>
            </div>
          </Panel>
        )}

        {hasSearched && !summary && !error && (
          <EmptyState icon={ScanLine} title="Nothing to show" description="No certificate matched those details." />
        )}
      </PageContainer>
    </PublicLayout>
  );
};

export default TrackCertificate;
