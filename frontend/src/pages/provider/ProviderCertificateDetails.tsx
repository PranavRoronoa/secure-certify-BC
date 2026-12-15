import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useQueryClient, useQuery } from "@tanstack/react-query";
import { useCertificateDetails } from "@/hooks/useCertificateDetails";
import { useProviderCertificates } from "@/hooks/useProviderCertificates";
import ProviderLayout from "@/components/shell/ProviderLayout";
import SignaturePanel from "@/components/provider/SignaturePanel";
import { EmptyState, HashChip, KV, KVList, LoadingState, PageContainer, Panel, PanelHeader, TermHint } from "@/components/PageParts";
import { Rosette } from "@/components/record/Rosette";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import {
  ValidityStatusBadge,
  IntegrityStatusBadge,
  LedgerStatusBadge,
  IssuedStatusBadge,
} from "@/utils/certificateStatus";
import { formatDateTime, formatDate, formatFileSize } from "@/utils/certificateFormatters";
import {
  anchorCertificateOnBlockchain,
  verifyCertificateIntegrity,
  verifyCertificateOnBlockchain,
  revokeCertificate,
  supersedeCertificate,
  reconcileCertificateBlockchain,
  fetchCertificateEvents,
  openCertificateFile,
  downloadCertificateFile,
} from "@/lib/certificateAccess";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import {
  Dialog,
  DialogContent,
  DialogDescription,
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
  ArrowLeft, Download, Eye, ShieldCheck, Ban, Replace, RotateCw, History, CornerDownRight,
} from "lucide-react";

const ProviderCertificateDetails = () => {
  const { id } = useParams<{ id: string }>();
  const { toast } = useToast();
  const queryClient = useQueryClient();

  const [tab, setTab] = useState("overview");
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
        <PageContainer><LoadingState label="Loading certificate details…" /></PageContainer>
      </ProviderLayout>
    );
  }

  if (error || !cert) {
    return (
      <ProviderLayout>
        <PageContainer>
          <div role="alert" className="rounded-2xl border border-destructive/40 bg-destructive/10 p-5 text-destructive">
            {getErrorMessage(error, "This certificate could not be loaded. It may have been removed, or you may not have access.")}
          </div>
          <Button variant="outline" className="mt-4" asChild>
            <Link to="/provider/certificates"><ArrowLeft className="h-4 w-4" /> Back to records</Link>
          </Button>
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
        description: result.alreadyAnchored ? "This certificate was already recorded on the ledger." : `Fingerprint recorded with reference ${result.certificateReference}.`,
      });
      setAnchorOpen(false);
      refresh();
    } catch (err) {
      toast({ title: "Could not anchor", description: getErrorMessage(err, "The certificate could not be anchored"), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const handleVerifyIntegrity = async () => {
    setBusy(true);
    try {
      const result = await verifyCertificateIntegrity(cert.id);
      toast({
        title: result.result === "MATCH" ? "Integrity verified" : "Integrity check needs attention",
        description: result.result === "MATCH" ? "The current file matches the fingerprint recorded at issuance." : `The server reports: ${result.result}.`,
        variant: result.result === "MATCH" ? "default" : "destructive",
      });
      refresh();
    } catch (err) {
      toast({ title: "Verification failed", description: getErrorMessage(err, "The integrity check could not be run"), variant: "destructive" });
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
      toast({ title: "Ledger check failed", description: getErrorMessage(err, "The ledger could not be checked"), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const handleReconcile = async () => {
    setBusy(true);
    try {
      const result = await reconcileCertificateBlockchain(cert.id, true);
      toast({ title: result.retrySynced ? "Ledger sync recovered" : "Reconciliation complete", description: `State reported: ${result.state}.` });
      refresh();
    } catch (err) {
      toast({ title: "Reconciliation failed", description: getErrorMessage(err, "The certificate could not be reconciled"), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const handleFile = async (action: () => Promise<unknown>) => {
    try {
      await action();
    } catch (err) {
      toast({ title: "File unavailable", description: getErrorMessage(err, "The certificate file could not be retrieved"), variant: "destructive" });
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
      toast({ title: "Could not revoke", description: getErrorMessage(err, "The certificate could not be revoked"), variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const handleSupersede = async () => {
    if (!replacementId) return;
    setBusy(true);
    try {
      const result = await supersedeCertificate(cert.id, replacementId);
      toast({ title: "Certificate superseded", description: `${cert.certificateName} now points to its replacement. The original record is preserved.` });
      setSupersedeOpen(false);
      setReplacementId("");
      refresh();
    } catch (err) {
      toast({ title: "Could not supersede", description: getErrorMessage(err, "The certificate could not be superseded"), variant: "destructive" });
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
        <Button variant="ghost" size="sm" className="-ml-2 mb-3" asChild>
          <Link to="/provider/certificates"><ArrowLeft className="h-4 w-4" /> Back to records</Link>
        </Button>

        <header className="sheet-surface mb-6 overflow-hidden">
          <div className="on-spine flex flex-col gap-4 p-5 sm:flex-row sm:items-center sm:p-7">
            <Rosette seed={cert.id} className="h-20 w-20 sm:h-24 sm:w-24" settle />
            <div className="min-w-0">
              <h1 className="break-words text-2xl font-extrabold leading-tight sm:text-3xl">{cert.certificateName}</h1>
              <p className="mt-1 text-spine-muted">Issued to student <span className="font-mono">{cert.studentUid}</span> on {formatDate(cert.issuedAt)}</p>
            </div>
          </div>
          <div className="flex flex-col gap-4 p-5 lg:flex-row lg:items-center lg:justify-between">
            <div className="flex flex-wrap items-center gap-2">
              <IssuedStatusBadge status={cert.status} />
              <ValidityStatusBadge result={cert.validity.result} />
              <IntegrityStatusBadge result={cert.integrity.result} />
              <LedgerStatusBadge result={cert.ledger.result} />
              {cert.integrity.result === "MISMATCH" && <Badge variant="destructive">Tampered, review</Badge>}
            </div>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant="outline" onClick={() => handleFile(() => openCertificateFile(cert.id))} disabled={cert.file.missing}>
                <Eye className="h-4 w-4" /> View
              </Button>
              <Button size="sm" variant="outline" onClick={() => handleFile(() => downloadCertificateFile(cert.id, cert.file.fileName || "certificate.pdf"))} disabled={cert.file.missing}>
                <Download className="h-4 w-4" /> Download
              </Button>
              {cert.ledger.result !== "MATCH" && (
                <Button size="sm" onClick={() => setAnchorOpen(true)}>
                  <ShieldCheck className="h-4 w-4" /> Protect on ledger
                </Button>
              )}
              {cert.status !== "revoked" && cert.status !== "superseded" && cert.validity.result !== "SUPERSEDED" && (
                <Button size="sm" variant="outline" onClick={() => setSupersedeOpen(true)}>
                  <Replace className="h-4 w-4" /> Supersede
                </Button>
              )}
              {cert.status === "issued" && (
                <Button size="sm" variant="destructive" onClick={() => setRevokeOpen(true)}>
                  <Ban className="h-4 w-4" /> Revoke
                </Button>
              )}
            </div>
          </div>
        </header>

        <Tabs value={tab} onValueChange={setTab}>
          <TabsList>
            <TabsTrigger value="overview">Overview</TabsTrigger>
            <TabsTrigger value="security">Security</TabsTrigger>
            <TabsTrigger value="history">History</TabsTrigger>
            <TabsTrigger value="sharing">Sharing</TabsTrigger>
          </TabsList>

          <TabsContent value="overview">
            <div className="grid items-start gap-5 lg:grid-cols-3">
              <Panel className="lg:col-span-2">
                <PanelHeader title="Certificate record" />
                <div className="p-5">
                  <KVList>
                    <KV label="Certificate ID" mono>{cert.id}</KV>
                    <KV label="Student UID" mono>{cert.studentUid}</KV>
                    <KV label="File">
                      {cert.file.missing ? <span className="text-destructive">Missing on server</span> : <span className="break-all">{cert.file.fileName} ({formatFileSize(cert.file.fileSize)})</span>}
                    </KV>
                    <KV label="Type">{cert.fileType.toUpperCase()}</KV>
                    <KV label="Issued">{formatDateTime(cert.issuedAt)}</KV>
                    <KV label="Valid until">{cert.validity.validUntil ? formatDate(cert.validity.validUntil) : "No expiry"}</KV>
                    <KV label="Issuing provider">{cert.providerName || "—"}</KV>
                    <KV label="Last verified">{cert.lastIntegrityVerified ? formatDateTime(cert.lastIntegrityVerified.at) : "Never"}</KV>
                  </KVList>
                  {(cert.supersedes || cert.supersededBy) && (
                    <div className="mt-4 space-y-2 border-t border-border pt-4 text-sm">
                      {cert.supersedes && (
                        <p><CornerDownRight className="mr-1 inline h-4 w-4 text-muted-foreground" /> Replaces a previously issued certificate.</p>
                      )}
                      {cert.supersededBy && (
                        <p><CornerDownRight className="mr-1 inline h-4 w-4" /> Superseded by <Link className="font-semibold text-primary underline underline-offset-4" to={`/provider/certificates/${cert.supersededBy.certificateId}`}>{cert.supersededBy.certificateName || "replacement certificate"}</Link></p>
                      )}
                    </div>
                  )}
                </div>
              </Panel>
              {cert.qrToken && (
                <Panel>
                  <PanelHeader title="QR verification reference" />
                  <div className="p-5 text-center">
                    <div className="inline-block rounded-xl border border-border bg-white p-3">
                      <QRCodeSVG value={cert.qrToken} size={160} />
                    </div>
                    <p className="hash mt-3 break-all">{cert.qrToken}</p>
                    <TermHint className="mt-3">Anyone who scans or enters this code can verify the certificate without an account. No file content is exposed.</TermHint>
                  </div>
                </Panel>
              )}
            </div>
          </TabsContent>

          <TabsContent value="security">
            <div className="grid items-start gap-5 lg:grid-cols-2">
              <SignaturePanel certificateId={cert.id} />
              <Panel>
                <PanelHeader title="File integrity (SHA-256)" />
                <div className="p-5">
                  <KVList>
                    <KV label="Verdict"><IntegrityStatusBadge result={cert.integrity.result} /></KV>
                    <KV label="Stored hash">{cert.integrity.storedHash ? <HashChip value={cert.integrity.storedHash} label="stored hash" /> : "—"}</KV>
                    {cert.integrity.computedHash && cert.integrity.computedHash !== cert.integrity.storedHash && (
                      <KV label="Current file hash" mono><span className="text-destructive">{cert.integrity.computedHash}</span></KV>
                    )}
                  </KVList>
                  <Button size="sm" variant="outline" className="mt-4" onClick={handleVerifyIntegrity} disabled={busy || cert.file.missing}>
                    <RotateCw className="h-4 w-4" /> Re-verify now
                  </Button>
                  <TermHint className="mt-3">Rehashing is always performed on the server against the stored bytes, never from a hash supplied by this browser.</TermHint>
                </div>
              </Panel>
              <Panel>
                <PanelHeader title="Ledger anchor" />
                <div className="p-5">
                  <KVList>
                    <KV label="Verdict"><LedgerStatusBadge result={cert.ledger.result} /></KV>
                    <KV label="Anchor hash">{cert.ledger.txHash ? <HashChip value={cert.ledger.txHash} label="anchor hash" /> : "—"}</KV>
                    <KV label="Anchored at">{cert.ledger.anchoredAt ? formatDateTime(cert.ledger.anchoredAt) : "—"}</KV>
                  </KVList>
                  <div className="mt-4 flex flex-wrap gap-2">
                    {cert.ledger.result !== "MATCH" && (
                      <Button size="sm" onClick={() => setAnchorOpen(true)} disabled={busy}>
                        <ShieldCheck className="h-4 w-4" /> Protect
                      </Button>
                    )}
                    <Button size="sm" variant="outline" onClick={handleVerifyLedger} disabled={busy}>
                      <RotateCw className="h-4 w-4" /> Re-check ledger
                    </Button>
                    <Button size="sm" variant="outline" onClick={handleReconcile} disabled={busy}>
                      <RotateCw className="h-4 w-4" /> Reconcile
                    </Button>
                  </div>
                  <TermHint className="mt-3">Anchors live on this platform’s internal tamper-evident ledger. The bookkeeping is verifiable, but it is not a public blockchain.</TermHint>
                </div>
              </Panel>
            </div>
          </TabsContent>

          <TabsContent value="history">
            <Panel>
              <PanelHeader title="Event history" />
              <div className="p-5">
                {eventsQuery.isLoading && <LoadingState label="Loading history…" />}
                {eventsQuery.error && (
                  <p role="alert" className="text-sm text-destructive">{getErrorMessage(eventsQuery.error, "Failed to load the event history")}</p>
                )}
                {eventsQuery.data && eventsQuery.data.length === 0 && (
                  <EmptyState className="border-0" icon={History} title="No recorded events" description="This certificate has no audit events yet." />
                )}
                {eventsQuery.data && eventsQuery.data.length > 0 && (
                  <ul className="divide-y divide-border">
                    {eventsQuery.data.map((ev, i) => (
                      <li key={`${ev.action}-${ev.at}-${i}`} className="flex flex-col gap-1 py-3 text-sm sm:flex-row sm:items-center sm:justify-between">
                        <span>
                          <span className="font-bold capitalize">{ev.action.replace(/_/g, " ")}</span>
                          <span className="text-muted-foreground"> by {ev.by || "system"}</span>
                        </span>
                        <span className="field-label shrink-0">{formatDateTime(ev.at)}</span>
                      </li>
                    ))}
                  </ul>
                )}
                <TermHint className="mt-3">Events are append-only and cannot be edited or deleted by providers. Revocation and supersession records stay here permanently.</TermHint>
              </div>
            </Panel>
          </TabsContent>

          <TabsContent value="sharing">
            <Panel className="max-w-2xl">
              <PanelHeader title="The student controls access" description="You do not control how students share this certificate with third parties." />
              <div className="space-y-3 p-5 text-sm text-muted-foreground">
                <p>The student who owns this certificate decides who can view it, for example an interviewer verifying an application. They choose the share’s permissions, set any expiry, and can revoke it at any time without asking you.</p>
                <p>As the issuing provider you can always view, verify, protect, revoke or supersede the certificate itself. What you cannot do is create or withdraw a share on the student’s behalf. That boundary is enforced by the server.</p>
                <ul className="list-inside list-disc space-y-1">
                  <li>Share permissions are view, verify and download.</li>
                  <li>Expired or revoked certificates stay readable by their owner but cannot be shared further.</li>
                  <li>Revoking or superseding this certificate does not delete any prior audit history.</li>
                </ul>
              </div>
            </Panel>
          </TabsContent>
        </Tabs>

        <AlertDialog open={anchorOpen} onOpenChange={setAnchorOpen}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Protect this certificate on the ledger?</AlertDialogTitle>
              <AlertDialogDescription>This records the certificate&apos;s SHA-256 fingerprint on the platform&apos;s ledger, so anyone can later confirm the file has not been altered. Adding an anchor does not change access to the certificate.</AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
              <AlertDialogAction onClick={handleAnchor} disabled={busy}>{busy ? "Protecting…" : "Protect certificate"}</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>

        <AlertDialog open={revokeOpen} onOpenChange={setRevokeOpen}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>Revoke this certificate?</AlertDialogTitle>
              <AlertDialogDescription>Once revoked, this certificate will report as revoked to every verifier. The file remains viewable by the student and the audit history is preserved. Are you sure?</AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={busy}>Cancel</AlertDialogCancel>
              <AlertDialogAction className="bg-destructive text-destructive-foreground hover:bg-destructive/90" onClick={handleRevoke} disabled={busy}>{busy ? "Revoking…" : "Yes, revoke"}</AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>

        <Dialog open={supersedeOpen} onOpenChange={setSupersedeOpen}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Supersede this certificate</DialogTitle>
              <DialogDescription>Replaces this certificate with a corrected one you have already issued. The original stays a preserved, historically accurate record that reports as superseded.</DialogDescription>
            </DialogHeader>
            <div className="max-h-[45vh] space-y-2 overflow-y-auto p-0.5">
              {candidates.length === 0 ? (
                <p className="text-sm text-muted-foreground">No eligible replacement certificate found. You need an issued, non-superseded certificate that has not already been revoked.</p>
              ) : (
                candidates.map((c) => (
                  <button type="button" key={c.id} aria-pressed={replacementId === c.id} onClick={() => setReplacementId(c.id)} className={cn(
                    "w-full rounded-xl border px-3 py-2 text-left text-sm transition-colors",
                    replacementId === c.id ? "border-primary bg-accent" : "border-border hover:border-input",
                  )}>
                    <span className="font-medium">{c.certificateName}</span>
                    <span className="field-label block">Student {c.studentUid}</span>
                  </button>
                ))
              )}
            </div>
            <div className="flex justify-end gap-2 pt-4">
              <Button variant="outline" onClick={() => setSupersedeOpen(false)} disabled={busy}>Cancel</Button>
              <Button onClick={handleSupersede} disabled={!replacementId || busy}>{busy ? "Superseding…" : "Replace with selected"}</Button>
            </div>
          </DialogContent>
        </Dialog>
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderCertificateDetails;
