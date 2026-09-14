import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useQueryClient, useQuery } from "@tanstack/react-query";
import { useCertificateDetails } from "@/hooks/useCertificateDetails";
import ProviderLayout from "@/components/provider/ProviderLayout";
import { PageContainer, PageHeader, LoadingState, EmptyState, SoftSection, TermHint } from "@/components/PageParts";
import { EventActionBadge } from "@/components/provider/ActivityRow";
import {
  ValidityStatusBadge,
  IntegrityStatusBadge,
  LedgerStatusBadge,
  IssuedStatusBadge,
} from "@/utils/certificateStatus";
import { formatDateTime, formatDate, formatFileSize, capitalize } from "@/utils/certificateFormatters";
import {
  anchorCertificateOnBlockchain,
  verifyCertificateIntegrity,
  verifyCertificateOnBlockchain,
  revokeCertificate,
  supersedeCertificate,
  reconcileCertificateBlockchain,
  fetchCertificateEvents,
  CertificateEvent,
} from "@/lib/certificateAccess";
import { useProviderCertificates } from "@/hooks/useProviderCertificates";
import {
  openCertificateFile,
  downloadCertificateFile,
} from "@/lib/certificateAccess";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { cn } from "@/lib/utils";
import { QRCodeSVG } from "qrcode.react";
import {
  ArrowLeft,
  Download,
  Eye,
  Fingerprint,
  ShieldCheck,
  Ban,
  Replace,
  RotateCw,
  Link2,
  History,
  Share2,
  FileText,
  QrCode,
  CornerDownRight,
} from "lucide-react";

type TabId = "overview" | "security" | "history" | "sharing";

const TABS: { id: TabId; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "security", label: "Security" },
  { id: "history", label: "History" },
  { id: "sharing", label: "Sharing" },
];

const ProviderCertificateDetails = () => {
  const { id } = useParams<{ id: string }>();
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [tab, setTab] = useState<TabId>("overview");
  const [anchorOpen, setAnchorOpen] = useState(false);
  const [revokeOpen, setRevokeOpen] = useState(false);
  const [supersedeOpen, setSupersedeOpen] = useState(false);
  const [replacementId, setReplacementId] = useState("");
  const [busy, setBusy] = useState(false);

  const { data: cert, isLoading, error } = useCertificateDetails(id);

  const eventsQuery = useQuery({
    queryKey: ["certificate-events", id ?? "none"],
    queryFn: () => fetchCertificateEvents(id as string),
    enabled: Boolean(id) && tab === "history",
  });

  const replacementsQuery = useProviderCertificates({ perPage: 100, page: 1 });

  const refresh = () => {
    queryClient.invalidateQueries({ queryKey: ["certificate-details", id] });
    queryClient.invalidateQueries({ queryKey: ["certificate-events", id] });
    queryClient.invalidateQueries({ queryKey: ["provider-dashboard"] });
    queryClient.invalidateQueries({ queryKey: ["provider-certificates"] });
  };

  if (isLoading) {
    return (
      <ProviderLayout>
        <PageContainer><LoadingState label="Loading certificate details..." /></PageContainer>
      </ProviderLayout>
    );
  }

  if (error || !cert) {
    return (
      <ProviderLayout>
        <PageContainer>
          <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-4 text-sm text-destructive">
            {getErrorMessage(error, "This certificate could not be loaded — it may have been removed or you may not have access.")}
          </div>
        </PageContainer>
      </ProviderLayout>
    );
  }

  const handleAnchor = async () => {
    setBusy(true);
    try {
      const result = await anchorCertificateOnBlockchain(cert.id);
      toast({
        title: result.alreadyAnchored ? "Already anchored" : "Certificate anchored",
        description: result.alreadyAnchored
          ? "This certificate was already recorded on the Local Integrity Ledger."
          : `Fingerprint recorded with reference ${result.certificateReference}.`,
      });
      setAnchorOpen(false);
      refresh();
    } catch (err) {
      toast({ title: "Could not anchor", description: getErrorMessage(err), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyIntegrity = async () => {
    setBusy(true);
    try {
      const result = await verifyCertificateIntegrity(cert.id);
      toast({
        title: "Integrity verified",
        description: result.result === "MATCH"
          ? "The current file matches the fingerprint recorded at issuance."
          : `The server reports: ${result.result}.`,
        variant: result.result === "MATCH" ? "default" : "destructive",
      });
      refresh();
    } catch (err) {
      toast({ title: "Verification failed", description: getErrorMessage(err), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyLedger = async () => {
    setBusy(true);
    try {
      const result = await verifyCertificateOnBlockchain(cert.id);
      toast({ title: "Ledger check complete", description: `Verdict: ${result.result}.`, variant: result.result === "MATCH" ? "default" : "destructive" });
      refresh();
    } catch (err) {
      toast({ title: "Ledger check failed", description: getErrorMessage(err), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const handleReconcile = async () => {
    setBusy(true);
    try {
      const result = await reconcileCertificateBlockchain(cert.id, true);
      toast({
        title: result.retrySynced ? "Blockchain sync recovered" : "Reconciliation complete",
        description: `State reported: ${result.state}.`,
      });
      refresh();
    } catch (err) {
      toast({ title: "Reconciliation failed", description: getErrorMessage(err), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const handleRevoke = async () => {
    setBusy(true);
    try {
      const result = await revokeCertificate(cert.id);
      toast({ title: result.alreadyRevoked ? "Already revoked" : "Certificate revoked", description: "The certificate will now report as revoked to any verifier." });
      setRevokeOpen(false);
      refresh();
    } catch (err) {
      toast({ title: "Could not revoke", description: getErrorMessage(err), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const handleSupersede = async () => {
    if (!replacementId) return;
    setBusy(true);
    try {
      const result = await supersedeCertificate(cert.id, replacementId);
      toast({
        title: "Certificate superseded",
        description: `${cert.certificateName} now points to its replacement. The original record is preserved.`,
      });
      setSupersedeOpen(false);
      setReplacementId("");
      refresh();
    } catch (err) {
      toast({ title: "Could not supersede", description: getErrorMessage(err), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const candidates = (replacementsQuery.data?.rows || []).filter(
    (r) => r.id !== cert.id && r.status !== "revoked" && r.status !== "superseded",
  );

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title={cert.certificateName}
          description={`Issued to student ${cert.studentUid} · ${formatDate(cert.issuedAt)}`}
          actions={
            <Button variant="ghost" asChild>
              <Link to="/provider/certificates"><ArrowLeft className="mr-2 h-4 w-4" /> Back to list</Link>
            </Button>
          }
        />

        <div className="mb-6 flex flex-wrap items-center gap-2">
          <IssuedStatusBadge status={cert.status} />
          <ValidityStatusBadge result={cert.validity.result} />
          <IntegrityStatusBadge result={cert.integrity.result} />
          <LedgerStatusBadge result={cert.ledger.result} />
          {cert.integrity.result === "MISMATCH" && <Badge variant="destructive">Tampered — review</Badge>}
        </div>

        {/* Action bar */}
        <div className="mb-6 flex flex-wrap gap-2">
          <Button size="sm" variant="outline" onClick={() => openCertificateFile(cert.id)} disabled={cert.file.missing}>
            <Eye className="mr-2 h-4 w-4" /> View
          </Button>
          <Button size="sm" variant="outline" onClick={() => downloadCertificateFile(cert.id, cert.file.fileName || "certificate.pdf")} disabled={cert.file.missing}>
            <Download className="mr-2 h-4 w-4" /> Download
          </Button>
          {cert.ledger.result !== "MATCH" && (
            <Button size="sm" variant="secondary" onClick={() => setAnchorOpen(true)}>
              <ShieldCheck className="mr-2 h-4 w-4" /> Protect on ledger
            </Button>
          )}
          {cert.status !== "revoked" && cert.status !== "superseded" && cert.validity.result !== "SUPERSEDED" && (
            <Button size="sm" variant="secondary" onClick={() => setSupersedeOpen(true)}>
              <Replace className="mr-2 h-4 w-4" /> Supersede
            </Button>
          )}
          {cert.status === "issued" && (
            <Button size="sm" variant="destructive" onClick={() => setRevokeOpen(true)}>
              <Ban className="mr-2 h-4 w-4" /> Revoke
            </Button>
          )}
        </div>

        {/* Tabs */}
        <div className="mb-4 flex gap-1 border-b border-border">
          {TABS.map((t) => (
            <button
              key={t.id}
              onClick={() => setTab(t.id)}
              className={cn(
                "border-b-2 px-3 py-2 text-sm transition-colors",
                tab === t.id
                  ? "border-primary font-medium text-primary"
                  : "border-transparent text-muted-foreground hover:text-foreground",
              )}
            >
              {t.label}
            </button>
          ))}
        </div>

        {tab === "overview" && (
          <div className="grid gap-6 lg:grid-cols-3">
            <SoftSection className="lg:col-span-2">
              <h3 className="mb-3 text-sm font-semibold text-muted-foreground">Certificate record</h3>
              <dl className="grid grid-cols-[160px_1fr] gap-y-2 text-sm">
                <dt className="text-muted-foreground">Certificate ID</dt><dd className="font-mono text-xs leading-6">{cert.id}</dd>
                <dt className="text-muted-foreground">Student UID</dt><dd>{cert.studentUid}</dd>
                <dt className="text-muted-foreground">File</dt>
                <dd>
                  {cert.file.missing
                    ? <span className="text-destructive">Missing on server</span>
                    : <span>{cert.file.fileName} · {formatFileSize(cert.file.fileSize)}</span>}
                </dd>
                <dt className="text-muted-foreground">Type</dt><dd>{cert.fileType.toUpperCase()}</dd>
                <dt className="text-muted-foreground">Issued</dt><dd>{formatDateTime(cert.issuedAt)}</dd>
                <dt className="text-muted-foreground">Valid until</dt>
                <dd>{cert.validity.validUntil ? formatDate(cert.validity.validUntil) : "— (no expiry)"}</dd>
                <dt className="text-muted-foreground">Issuing provider</dt><dd>{cert.providerName || "—"}</dd>
                <dt className="text-muted-foreground">Last verified</dt>
                <dd>{cert.lastIntegrityVerified ? formatDateTime(cert.lastIntegrityVerified.at) : "never"}</dd>
              </dl>

              {(cert.supersedes || cert.supersededBy) && (
                <div className="mt-4 space-y-2 border-t border-border/40 pt-4">
                  {cert.supersedes && (
                    <p className="text-sm">
                      <CornerDownRight className="mr-1 inline h-4 w-4 text-muted-foreground" />
                      Replaces a previously issued certificate.
                    </p>
                  )}
                  {cert.supersededBy && (
                    <p className="text-sm text-warning-foreground">
                      <CornerDownRight className="mr-1 inline h-4 w-4" />
                      Superseded by{" "}
                      <Link className="text-primary underline" to={`/provider/certificates/${cert.supersededBy.certificateId}`}>
                        {cert.supersededBy.certificateName || "replacement certificate"}
                      </Link>
                    </p>
                  )}
                </div>
              )}
            </SoftSection>

            {cert.qrToken && (
              <SoftSection>
                <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-muted-foreground">
                  <QrCode className="h-4 w-4" /> QR verification reference
                </h3>
                <div className="flex justify-center">
                  <div className="rounded-lg border border-border bg-white p-3">
                    <QRCodeSVG value={cert.qrToken} size={160} />
                  </div>
                </div>
                <p className="mt-3 text-center font-mono text-xs text-muted-foreground break-all">{cert.qrToken}</p>
                <TermHint className="mt-2 text-center">
                  Anyone who scans or enters this code can verify the certificate without an account
                  — no file content is exposed.
                </TermHint>
              </SoftSection>
            )}
          </div>
        )}

        {tab === "security" && (
          <div className="grid gap-6 lg:grid-cols-2">
            <SoftSection>
              <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-muted-foreground">
                <Fingerprint className="h-4 w-4" /> File integrity (SHA-256)
              </h3>
              <dl className="grid grid-cols-[140px_1fr] gap-y-2 text-sm">
                <dt className="text-muted-foreground">Verdict</dt><dd><IntegrityStatusBadge result={cert.integrity.result} /></dd>
                <dt className="text-muted-foreground">Stored hash</dt>
                <dd className="break-all font-mono text-xs leading-6">{cert.integrity.storedHash || "—"}</dd>
                {cert.integrity.computedHash && cert.integrity.computedHash !== cert.integrity.storedHash && (
                  <>
                    <dt className="text-muted-foreground">Current file hash</dt>
                    <dd className="break-all font-mono text-xs leading-6 text-destructive">{cert.integrity.computedHash}</dd>
                  </>
                )}
              </dl>
              <Button size="sm" variant="outline" className="mt-3" onClick={handleVerifyIntegrity} disabled={busy || cert.file.missing}>
                <RotateCw className="mr-2 h-4 w-4" /> Re-verify now
              </Button>
              <TermHint className="mt-2">
                Rehashing is always performed on the server against the stored bytes — never from a
                hash supplied by this browser.
              </TermHint>
            </SoftSection>

            <SoftSection>
              <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-muted-foreground">
                <Link2 className="h-4 w-4" /> Local Integrity Ledger
              </h3>
              <dl className="grid grid-cols-[140px_1fr] gap-y-2 text-sm">
                <dt className="text-muted-foreground">Verdict</dt><dd><LedgerStatusBadge result={cert.ledger.result} /></dd>
                <dt className="text-muted-foreground">Anchor hash</dt><dd className="break-all font-mono text-xs leading-6">{cert.ledger.txHash || "—"}</dd>
                <dt className="text-muted-foreground">Anchored at</dt><dd>{cert.ledger.anchoredAt ? formatDateTime(cert.ledger.anchoredAt) : "—"}</dd>
              </dl>
              <div className="mt-3 flex flex-wrap gap-2">
                {cert.ledger.result !== "MATCH" && (
                  <Button size="sm" onClick={() => setAnchorOpen(true)} disabled={busy}>
                    <ShieldCheck className="mr-2 h-4 w-4" /> Protect
                  </Button>
                )}
                <Button size="sm" variant="outline" onClick={handleVerifyLedger} disabled={busy}>
                  <RotateCw className="mr-2 h-4 w-4" /> Re-check ledger
                </Button>
                <Button size="sm" variant="outline" onClick={handleReconcile} disabled={busy}>
                  <RotateCw className="mr-2 h-4 w-4" /> Reconcile
                </Button>
              </div>
              <TermHint className="mt-2">
                Anchors live on this platform&apos;s internal tamper-evident ledger — bookkeeping
                that&apos;s still verifiable, but it is not a public blockchain.
              </TermHint>
            </SoftSection>
          </div>
        )}

        {tab === "history" && (
          <SoftSection>
            <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-muted-foreground">
              <History className="h-4 w-4" /> Event history
            </h3>
            {eventsQuery.isLoading && <LoadingState label="Loading history..." />}
            {eventsQuery.data && eventsQuery.data.length === 0 && (
              <EmptyState icon={History} title="No recorded events" description="This certificate has no audit events yet." />
            )}
            {eventsQuery.data && eventsQuery.data.length > 0 && (
              <ul className="divide-y divide-border/40">
                {eventsQuery.data.map((ev: CertificateEvent, i: number) => (
                  <li key={`${ev.action}-${ev.at}-${i}`} className="flex items-start justify-between gap-4 py-2">
                    <div className="flex items-center gap-2">
                      <EventActionBadge action={ev.action} />
                      <span className="text-sm text-muted-foreground">
                        by <span className="font-medium text-foreground">{ev.by || "system"}</span>
                      </span>
                    </div>
                    <span className="shrink-0 text-xs text-muted-foreground">{formatDateTime(ev.at)}</span>
                  </li>
                ))}
              </ul>
            )}
            <TermHint className="mt-2">
              Events are append-only and cannot be edited or deleted by providers. Revocation and
              supersession records stay here permanently.
            </TermHint>
          </SoftSection>
        )}

        {tab === "sharing" && (
          <SoftSection className="max-w-2xl">
            <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-muted-foreground">
              <Share2 className="h-4 w-4" /> Sharing and access
            </h3>
            <Card>
              <CardHeader>
                <div className="flex items-center gap-2">
                  <FileText className="h-5 w-5 text-primary" />
                  <CardTitle className="text-base">Student-controlled access</CardTitle>
                </div>
                <CardDescription>
                  You do not control how students share this certificate with third parties.
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-3 text-sm text-muted-foreground">
                <p>
                  The student who owns this certificate decides who can view it — for example an
                  interviewer verifying an application. They choose the share&apos;s permissions,
                  set any expiry, and can revoke it at any time without asking you.
                </p>
                <p>
                  As the issuing provider you can always view, verify, protect, revoke or supersede
                  the certificate itself. What you cannot do is create or withdraw a share on the
                  student&apos;s behalf — that boundary is enforced by the server.
                </p>
                <ul className="list-inside list-disc space-y-1 text-xs">
                  <li>Share permissions are &quot;view&quot;, &quot;verify&quot; and &quot;download&quot;.</li>
                  <li>Expired or revoked certificates stay readable by their owner but cannot be shared further.</li>
                  <li>Revoking or superseding this certificate does not delete any prior audit history.</li>
                </ul>
              </CardContent>
            </Card>
          </SoftSection>
        )}

        {/* Anchor dialog */}
        <AlertDialog open={anchorOpen} onOpenChange={setAnchorOpen}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Protect this certificate on the ledger?</AlertDialogTitle>
              <AlertDialogDescription>
                This records the certificate&apos;s SHA-256 fingerprint on the platform&apos;s Local
                Integrity Ledger, so anyone can later confirm the file has not been altered. Adding
                an anchor does not change access to the certificate.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
              <AlertDialogAction onClick={handleAnchor} disabled={busy}>
                {busy ? "Protecting..." : "Protect certificate"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>

        {/* Revoke dialog */}
        <AlertDialog open={revokeOpen} onOpenChange={setRevokeOpen}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Revoke this certificate?</AlertDialogTitle>
              <AlertDialogDescription>
                Once revoked, this certificate will report as revoked to every verifier. The file
                remains viewable by the student and the audit history is preserved. Are you sure?
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
              <AlertDialogAction className="bg-destructive text-destructive-foreground hover:bg-destructive/90" onClick={handleRevoke} disabled={busy}>
                {busy ? "Revoking..." : "Yes, revoke"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>

        {/* Supersede dialog */}
        <Dialog open={supersedeOpen} onOpenChange={setSupersedeOpen}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Supersede this certificate</DialogTitle>
              <DialogDescription>
                Replaces this certificate with a corrected one you have already issued. The original
                stays a preserved, historically accurate record that reports as superseded.
              </DialogDescription>
            </DialogHeader>
            <div className="space-y-2">
              {candidates.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  No eligible replacement certificate found. You need an issued, non-superseded
                  certificate that has not already been revoked.
                </p>
              ) : (
                candidates.map((c) => (
                  <button
                    key={c.id}
                    onClick={() => setReplacementId(c.id)}
                    className={cn(
                      "w-full rounded-md border px-3 py-2 text-left text-sm transition-colors",
                      replacementId === c.id
                        ? "border-primary bg-primary/5"
                        : "border-border hover:bg-muted/40",
                    )}
                  >
                    <span className="font-medium">{c.certificateName}</span>
                    <span className="ml-2 text-xs text-muted-foreground">Student {c.studentUid}</span>
                  </button>
                ))
              )}
            </div>
            <DialogFooter>
              <Button variant="outline" onClick={() => setSupersedeOpen(false)} disabled={busy}>Cancel</Button>
              <Button onClick={handleSupersede} disabled={!replacementId || busy}>
                {busy ? "Superseding..." : "Replace with selected"}
              </Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderCertificateDetails;