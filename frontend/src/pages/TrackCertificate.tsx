import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { AlertCircle, ScanLine, ShieldCheck } from "lucide-react";
import { format } from "date-fns";
import PublicLayout from "@/components/PublicLayout";
import { PageContainer, EmptyState, TermHint } from "@/components/PageParts";
import { ValidityBadge } from "@/components/CertificateBadges";
import { getErrorMessage } from "@/lib/errors";
import { trackByRegistrationNumber, type PublicTrackingSummary } from "@/lib/trackingApi";
import { TrackingTimeline } from "@/components/tracking/TrackingTimeline";
import { TrackingStateBadge } from "@/utils/trackingStatus";

/*
 * The public tracker.
 *
 * A verifier holding the certificate in their hand enters the registration
 * number, and either pastes the tracking token from the QR link or scans the QR
 * code. This is the same page the printed tracking URL opens, with `?r=`
 * (registration) and `?t=` (token) pre-filled — so the QR code on the document
 * needs no separate route.
 *
 * The number alone is not a credential. It is sequential and printed on the
 * face of the document, so the server refuses a lookup that has neither a token
 * nor an authorised session, and this page says so rather than pretending the
 * search will work. That is also why the summary is deliberately thin: no
 * timeline, no actor names, no per-viewer log — see server/routes/certificateTracking.js
 * for what the public audience is allowed to see.
 */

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

  // Deep link from the printed QR/tracking URL: run the lookup once on mount.
  useEffect(() => {
    const registration = searchParams.get("r");
    if (registration) void lookup(registration, searchParams.get("t") ?? undefined);
    // Intentionally mount-only: re-running on every keystroke would let a
    // pasted link fire a request per render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const steps = summary
    ? summary.steps.map((step) => ({
        key: step.key,
        label: step.label,
        state: step.state,
        at: null,
        actor: null,
        // Public steps carry no per-step timestamp: showing "issued on the
        // 4th" alongside the exact issued_at would invite date correlation.
        description: undefined,
      }))
    : [];

  return (
    <PublicLayout>
      <PageContainer>
        <div className="mx-auto max-w-2xl space-y-6">
          <div>
            <h1 className="text-3xl font-bold tracking-tight">Track a certificate</h1>
            <p className="mt-1.5 text-muted-foreground">
              Enter the registration number from the certificate, together with the tracking token
              from its link or QR code, to see how far through its journey it is.
            </p>
          </div>

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-lg">
                <ScanLine className="h-4 w-4" aria-hidden />
                Find a certificate
              </CardTitle>
              <CardDescription>
                The registration number is printed on the certificate. The token comes from the
                tracking link or QR code, and acts as proof that you were given the document.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form
                className="space-y-4"
                onSubmit={(event) => {
                  event.preventDefault();
                  void lookup(registrationNumber, token);
                }}
              >
                <div className="space-y-2">
                  <Label htmlFor="tracking-registration">Registration number</Label>
                  <Input
                    id="tracking-registration"
                    value={registrationNumber}
                    onChange={(event) => setRegistrationNumber(event.target.value)}
                    placeholder="e.g. CERT-2025-0001"
                    autoComplete="off"
                    spellCheck={false}
                  />
                </div>

                <div className="space-y-2">
                  <Label htmlFor="tracking-token">Tracking token (from the link or QR code)</Label>
                  <Input
                    id="tracking-token"
                    value={token}
                    onChange={(event) => setToken(event.target.value)}
                    placeholder="Paste the tracking token"
                    autoComplete="off"
                    spellCheck={false}
                  />
                </div>

                <Button type="submit" disabled={isLoading} className="w-full">
                  {isLoading ? "Looking up…" : "Track this certificate"}
                </Button>
              </form>
            </CardContent>
          </Card>

          {error && (
            <Card className="border-destructive/50">
              <CardContent className="flex items-start gap-3 pt-5">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-destructive" aria-hidden />
                <p className="text-sm">{error}</p>
              </CardContent>
            </Card>
          )}

          {summary && (
            <Card>
              <CardHeader>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <CardTitle className="text-lg">{summary.certificateName || "Certificate"}</CardTitle>
                    <CardDescription>
                      <span className="font-mono">{summary.registrationNumber || registrationNumber}</span>
                      {summary.studentUid && (
                        <>
                          {" · Student "}
                          <span className="font-mono">{summary.studentUid}</span>
                        </>
                      )}
                    </CardDescription>
                  </div>
                  <div className="flex items-center gap-2">
                    <TrackingStateBadge state={summary.trackingState} />
                    <ValidityBadge result={summary.validity} />
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-5">
                <dl className="grid grid-cols-2 gap-4 sm:grid-cols-4">
                  <div>
                    <dt className="text-xs text-muted-foreground">Issued</dt>
                    <dd className="mt-0.5 text-sm">
                      {summary.issuedAt ? format(new Date(summary.issuedAt), "d MMM yyyy") : "—"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-xs text-muted-foreground">Valid until</dt>
                    <dd className="mt-0.5 text-sm">
                      {summary.validUntil ? format(new Date(summary.validUntil), "d MMM yyyy") : "—"}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-xs text-muted-foreground">Times viewed</dt>
                    <dd className="mt-0.5 font-mono text-sm tabular-nums">{summary.counts.views}</dd>
                  </div>
                  <div>
                    <dt className="text-xs text-muted-foreground">Times downloaded</dt>
                    <dd className="mt-0.5 font-mono text-sm tabular-nums">{summary.counts.downloads}</dd>
                  </div>
                </dl>

                <div>
                  <h3 className="mb-3 text-sm font-medium">Certificate journey</h3>
                  <TrackingTimeline steps={steps} currentStep={summary.currentStep} />
                </div>

                <TermHint>
                  This view shows the certificate&apos;s public journey only. Who viewed it, and
                  every internal action taken on it, are recorded separately and shared only with
                  the student, the issuing provider and an administrator.
                </TermHint>

                <div className="flex items-start gap-2 rounded-lg border border-success/30 bg-success/5 px-3 py-2">
                  <ShieldCheck className="mt-0.5 h-4 w-4 shrink-0 text-success" aria-hidden />
                  <p className="text-xs">
                    Each step is written once, when it happens, and cannot be edited or removed
                    afterwards. If a step is missing, it did not happen.
                  </p>
                </div>
              </CardContent>
            </Card>
          )}

          {hasSearched && !summary && !error && (
            <EmptyState
              icon={ScanLine}
              title="Nothing to show"
              description="No certificate matched those details."
            />
          )}
        </div>
      </PageContainer>
    </PublicLayout>
  );
};

export default TrackCertificate;
