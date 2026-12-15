import { ReactNode, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import { supabase } from "@/integrations/supabase/client";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ExternalLink, Download, X, QrCode, Sparkles, Loader2, Link2, Ban, AlertTriangle, RotateCw, Fingerprint, Globe, Replace, ChevronDown, Search, Pencil, History, FileText, List, LayoutGrid, ShieldCheck } from "lucide-react";
import DashboardLayout from "@/components/shell/DashboardLayout";
import { EmptyState, HashChip, KV, KVList, LoadingState, PageContainer, PageHeader, RecordStub, StatusBadge, TONE, type RecordTone } from "@/components/PageParts";
import { Rosette } from "@/components/record/Rosette";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { useMediaQuery } from "@/hooks/use-media-query";
import { format } from "date-fns";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { cn } from "@/lib/utils";
import {
  openCertificateFile,
  fetchMyShares,
  fetchMyAccess,
  revokeCertificateAccess,
  fetchCertificateAnalysis,
  anchorCertificateOnBlockchain,
  verifyCertificateOnBlockchain,
  verifyCertificateIntegrity,
  revokeCertificate,
  downloadCertificateFile,
  CertificateShare,
  CertificateAnalysis,
  BlockchainVerifyResult,
  CertificateIntegrityResult,
  IpfsPublishResult,
  SupersedeCertificateResult,
  BlockchainReconcileResult,
  updateCertificateMeta,
  fetchCertificateEvents,
  CertificateEvent,
  UpdateCertificateMetaInput,
} from "@/lib/certificateAccess";
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogDescription,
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
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import {
  CertificateStatusBadge,
  BlockchainBadge,
  IntegrityBadge,
  ChainSyncBadge,
  ValidityBadge,
} from "@/components/CertificateBadges";
import { CertificateAnalysisPanel, CertificateAnalysisScanning } from "@/components/CertificateAnalysisPanel";
import { IpfsPublishPanel } from "@/components/IpfsPublishPanel";
import { SupersedePanel } from "@/components/SupersedePanel";
import { ReconcilePanel } from "@/components/ReconcilePanel";
import { QRCodeSVG } from "qrcode.react";

interface Certificate {
  id: string;
  certificate_name: string;
  student_uid: string;
  file_url: string;
  file_type: string;
  status: string;
  issued_at: string;
  provider_id: string;
  qr_token?: string;
  blockchain_status?: string | null;
  valid_until?: string | null;
}

function formatEventAction(action: string): string {
  const words = (action || "").split("_").filter(Boolean);
  if (words.length === 0) return "Recorded action";
  return words.map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
}

const ActionGroup = ({ title, children }: { title: string; children: ReactNode }) => (
  <div>
    <h3 className="mb-2 text-sm font-bold">{title}</h3>
    <div className="grid grid-cols-1 gap-2 min-[420px]:grid-cols-2">{children}</div>
  </div>
);

const actionClass = "h-auto min-h-10 justify-start whitespace-normal py-2 text-left";

const TechnicalDetails = ({ children }: { children: ReactNode }) => (
  <Collapsible>
    <CollapsibleTrigger asChild>
      <Button
        variant="ghost"
        size="sm"
        className="h-auto w-full justify-between px-2 py-1.5 text-muted-foreground [&[data-state=open]>svg]:rotate-180"
      >
        Technical details
        <ChevronDown className="h-3 w-3 shrink-0" />
      </Button>
    </CollapsibleTrigger>
    <CollapsibleContent className="space-y-1.5 px-2 pb-1 pt-1.5 text-[0.8125rem] text-muted-foreground">
      {children}
    </CollapsibleContent>
  </Collapsible>
);

const Certificates = () => {
  const { user, userRole } = useAuth();
  const { toast } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const [certificates, setCertificates] = useState<Certificate[]>([]);
  const [searchQuery, setSearchQuery] = useState("");
  const [shares, setShares] = useState<CertificateShare[]>([]);
  const [loading, setLoading] = useState(true);
  const [qrCert, setQrCert] = useState<Certificate | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const wide = useMediaQuery("(min-width: 1024px)");
  const [analysisCert, setAnalysisCert] = useState<Certificate | null>(null);
  const [analysisData, setAnalysisData] = useState<CertificateAnalysis | null>(null);
  const [analysisLoading, setAnalysisLoading] = useState(false);
  const [analysisError, setAnalysisError] = useState<string | null>(null);
  const [blockchainCert, setBlockchainCert] = useState<Certificate | null>(null);
  const [blockchainResult, setBlockchainResult] = useState<BlockchainVerifyResult | null>(null);
  const [blockchainLoading, setBlockchainLoading] = useState(false);
  const [blockchainError, setBlockchainError] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<Certificate | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [revokeShareTarget, setRevokeShareTarget] = useState<CertificateShare | null>(null);
  const [integrityCheckingId, setIntegrityCheckingId] = useState<string | null>(null);
  const [integrityResults, setIntegrityResults] = useState<Record<string, CertificateIntegrityResult["result"]>>({});
  const [ipfsCert, setIpfsCert] = useState<Certificate | null>(null);
  const [ipfsResults, setIpfsResults] = useState<Record<string, IpfsPublishResult>>({});
  const [supersedeCert, setSupersedeCert] = useState<Certificate | null>(null);
  const [supersedeResults, setSupersedeResults] = useState<Record<string, SupersedeCertificateResult>>({});
  const [reconcileCert, setReconcileCert] = useState<Certificate | null>(null);
  const [editCert, setEditCert] = useState<Certificate | null>(null);
  const [editName, setEditName] = useState("");
  const [editValidUntil, setEditValidUntil] = useState("");
  const [editSaving, setEditSaving] = useState(false);
  const [activityCert, setActivityCert] = useState<Certificate | null>(null);
  const [activityEvents, setActivityEvents] = useState<CertificateEvent[] | null>(null);
  const [activityLoading, setActivityLoading] = useState(false);
  const [accessMap, setAccessMap] = useState<Record<string, string[]>>({});
  const [view, setView] = useState<"grid" | "list">(() => {
    if (typeof window === "undefined") return "grid";
    return window.localStorage.getItem("certificates-view") === "list" ? "list" : "grid";
  });

  useEffect(() => {
    try {
      window.localStorage.setItem("certificates-view", view);
    } catch {}
  }, [view]);

  useEffect(() => {
    if (user) {
      fetchCertificates();
      if (userRole === "student") {
        loadShares();
      }
    }
  }, [user, userRole]);

  useEffect(() => {
    if (!user || userRole !== "interviewer") return;
    fetchMyAccess()
      .then((entries) => {
        setAccessMap(Object.fromEntries(entries.map((e) => [e.certificateId, e.permissions])));
      })
      .catch(() => setAccessMap({}));
  }, [user, userRole]);

  useEffect(() => {
    const protectId = searchParams.get("protect");
    if (!protectId || certificates.length === 0) return;
    const target = certificates.find((c) => c.id === protectId);
    if (target) {
      handleOpenBlockchain(target);
    }
    const next = new URLSearchParams(searchParams);
    next.delete("protect");
    setSearchParams(next, { replace: true });
  }, [certificates, searchParams]);

  const canDownload = (certId: string) =>
    userRole !== "interviewer" || (accessMap[certId] || []).includes("download");

  const canVerify = (certId: string) =>
    userRole !== "interviewer" || (accessMap[certId] || []).includes("verify");

  const loadShares = async () => {
    try {
      const data = await fetchMyShares();
      setShares(data);
    } catch (error) {
      console.error("Error fetching shares:", error);
    }
  };

  const handleRevoke = async (grantId: string) => {
    try {
      await revokeCertificateAccess(grantId);
      toast({ title: "Access revoked" });
      loadShares();
    } catch (error: any) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to revoke access"),
        variant: "destructive",
      });
    } finally {
      setRevokeShareTarget(null);
    }
  };

  const fetchCertificates = async () => {
    setLoadError(null);
    try {
      let query = supabase.from("certificates").select("*");

      if (userRole === "student") {
        query = query.eq("student_id", user?.id);
      } else if (userRole === "certificate_provider") {
        query = query.eq("provider_id", user?.id);
      }
      // An interviewer's list is scoped by the server to their live grants,
      // which covers both approved requests and direct shares.

      const { data, error } = await query.order("issued_at", { ascending: false });
      if (error) throw error;
      setCertificates(data || []);
    } catch (error) {
      console.error("Error fetching certificates:", error);
      setLoadError(getErrorMessage(error, "Failed to load certificates"));
    } finally {
      setLoading(false);
    }
  };

  const handleShowAnalysis = async (cert: Certificate, reanalyze = false) => {
    setAnalysisCert(cert);
    setAnalysisData(null);
    setAnalysisError(null);
    setAnalysisLoading(true);
    try {
      const data = await fetchCertificateAnalysis(cert.id, reanalyze);
      setAnalysisData(data);
    } catch (error: any) {
      setAnalysisError(getErrorMessage(error, "Failed to load certificate analysis"));
    } finally {
      setAnalysisLoading(false);
    }
  };

  const handleOpenBlockchain = (cert: Certificate) => {
    setBlockchainCert(cert);
    setBlockchainResult(null);
    setBlockchainError(null);
    void handleVerifyBlockchain(cert);
  };

  const handleVerifyBlockchain = async (cert: Certificate) => {
    setBlockchainLoading(true);
    setBlockchainError(null);
    try {
      const result = await verifyCertificateOnBlockchain(cert.id);
      setBlockchainResult(result);
    } catch (error: any) {
      setBlockchainError(getErrorMessage(error, "Failed to verify certificate against the ledger"));
    } finally {
      setBlockchainLoading(false);
    }
  };

  const handleAnchorBlockchain = async (cert: Certificate) => {
    setBlockchainLoading(true);
    setBlockchainError(null);
    try {
      const anchor = await anchorCertificateOnBlockchain(cert.id);
      setCertificates((prev) =>
        prev.map((c) => (c.id === cert.id ? { ...c, blockchain_status: "anchored" } : c)),
      );
      toast(
        anchor.alreadyAnchored
          ? { title: "Already anchored", description: "This certificate was already anchored, so its existing record was kept." }
          : { title: "Anchored on ledger", description: "The certificate’s SHA-256 fingerprint is now recorded on the tamper-evident ledger." },
      );
      await handleVerifyBlockchain(cert);
    } catch (error: any) {
      setBlockchainError(getErrorMessage(error, "Failed to anchor certificate on the ledger"));
    } finally {
      setBlockchainLoading(false);
    }
  };

  const handleRevokeCertificate = async (cert: Certificate) => {
    setRevokingId(cert.id);
    try {
      const result = await revokeCertificate(cert.id);
      const chain = result.blockchain;
      const chainFailed = chain?.attempted === true && chain.synced === false;
      const chainStatusAfterRevoke = chain?.attempted !== true
        ? undefined
        : chain.synced === true ? "revoked" : "revoke_pending";
      setCertificates((prev) =>
        prev.map((c) =>
          c.id === cert.id
            ? { ...c, status: "revoked", ...(chainStatusAfterRevoke ? { blockchain_status: chainStatusAfterRevoke } : {}) }
            : c,
        ),
      );
      toast(
        chainFailed
          ? { title: "Revoked — ledger sync pending", description: "This certificate is revoked and will be reported as revoked in all verification flows. The matching ledger record could not be updated yet." }
          : { title: result.alreadyRevoked ? "Certificate already revoked" : "Certificate revoked", description: "This certificate will now be reported as revoked in all verification flows." },
      );
    } catch (error: any) {
      toast({ title: "Error", description: getErrorMessage(error, "Failed to revoke certificate"), variant: "destructive" });
    } finally {
      setRevokingId(null);
      setRevokeTarget(null);
    }
  };

  const handleCheckIntegrity = async (cert: Certificate) => {
    if (integrityCheckingId) return;
    setIntegrityCheckingId(cert.id);
    try {
      const { result } = await verifyCertificateIntegrity(cert.id);
      setIntegrityResults((prev) => ({ ...prev, [cert.id]: result }));
      const messages: Record<string, { title: string; description: string; destructive?: boolean }> = {
        MATCH: { title: "Integrity verified", description: "This file still matches the SHA-256 fingerprint recorded when it was issued." },
        MISMATCH: { title: "Integrity mismatch", description: "This file no longer matches the SHA-256 fingerprint recorded when it was issued. It may have been altered or replaced.", destructive: true },
        FILE_MISSING: { title: "File unavailable", description: "The certificate file could not be read, so its integrity could not be checked.", destructive: true },
        NO_FINGERPRINT: { title: "No fingerprint on record", description: "This certificate was issued before fingerprinting, so there is nothing to compare against." },
      };
      const message = messages[result] ?? { title: "Integrity check complete", description: "The check finished but returned an unrecognised result." };
      toast({ title: message.title, description: message.description, variant: message.destructive ? "destructive" : undefined });
    } catch (error) {
      toast({ title: "Error", description: getErrorMessage(error, "Failed to check certificate integrity"), variant: "destructive" });
    } finally {
      setIntegrityCheckingId(null);
    }
  };

  const handleOpenEdit = (cert: Certificate) => {
    setEditCert(cert);
    setEditName(cert.certificate_name || "");
    setEditValidUntil(cert.valid_until ? cert.valid_until.slice(0, 10) : "");
  };

  const handleSaveEdit = async () => {
    if (!editCert) return;
    const changes: UpdateCertificateMetaInput = {};
    if (editName.trim() !== (editCert.certificate_name || "")) {
      changes.certificate_name = editName.trim();
    }
    const currentUntil = editCert.valid_until ? editCert.valid_until.slice(0, 10) : "";
    if (editValidUntil !== currentUntil) {
      changes.valid_until = editValidUntil ? `${editValidUntil}T23:59:59.999Z` : null;
    }
    if (Object.keys(changes).length === 0) {
      toast({ title: "No changes", description: "Nothing was changed, so nothing was saved." });
      return;
    }
    setEditSaving(true);
    try {
      const saved = await updateCertificateMeta(editCert.id, changes);
      setCertificates((prev) =>
        prev.map((c) =>
          c.id === saved.id ? { ...c, certificate_name: saved.certificate_name, valid_until: saved.valid_until } : c,
        ),
      );
      toast({ title: "Metadata updated", description: "Verification now uses the updated metadata." });
      setEditCert(null);
    } catch (error) {
      toast({ title: "Error", description: getErrorMessage(error, "Failed to update certificate metadata"), variant: "destructive" });
    } finally {
      setEditSaving(false);
    }
  };

  const handleOpenActivity = async (cert: Certificate) => {
    setActivityCert(cert);
    setActivityEvents(null);
    setActivityLoading(true);
    try {
      setActivityEvents(await fetchCertificateEvents(cert.id));
    } catch (error) {
      toast({ title: "Error", description: getErrorMessage(error, "Failed to load certificate activity"), variant: "destructive" });
      setActivityCert(null);
    } finally {
      setActivityLoading(false);
    }
  };

  const handleSuperseded = (result: SupersedeCertificateResult) => {
    setSupersedeResults((prev) => ({ ...prev, [result.supersededCertificateId]: result }));
    setCertificates((prev) =>
      prev.map((c) =>
        c.id === result.supersededCertificateId ? { ...c, blockchain_status: "superseded" }
        : c.id === result.replacementCertificateId ? { ...c, blockchain_status: "anchored" } : c,
      ),
    );
    toast({ title: "Certificate superseded", description: "This certificate is now recorded as superseded and its replacement has taken its place. The original record is kept." });
  };

  const handleReconciled = (certificateId: string, result: BlockchainReconcileResult) => {
    if (!result.retrySynced) return;
    setCertificates((prev) =>
      prev.map((c) => (c.id === certificateId ? { ...c, blockchain_status: "revoked" } : c)),
    );
    toast({ title: "Ledger record updated", description: "The ledger record now shows this certificate as revoked." });
  };

  const handleIpfsPublished = (certificateId: string, result: IpfsPublishResult) => {
    setIpfsResults((prev) => ({ ...prev, [certificateId]: result }));
    toast({ title: "Published to IPFS", description: "A copy of this certificate is now public and cannot be recalled." });
  };

  const handleOpenFile = async (certificateId: string) => {
    try {
      await openCertificateFile(certificateId);
    } catch (error: any) {
      toast({ title: "Error", description: getErrorMessage(error, "Failed to open certificate file"), variant: "destructive" });
    }
  };

  const handleDownloadFile = async (cert: Certificate) => {
    if (downloadingId) return;
    setDownloadingId(cert.id);
    try {
      const safeName = (cert.certificate_name || "certificate").replace(/[^a-z0-9 _.-]/gi, "_");
      await downloadCertificateFile(cert.id, `${safeName}.${cert.file_type || "pdf"}`);
    } catch (error) {
      toast({ title: "Error", description: getErrorMessage(error, "Failed to download certificate file"), variant: "destructive" });
    } finally {
      setDownloadingId(null);
    }
  };

  if (loading) {
    return (
      <DashboardLayout>
        <PageContainer>
          <LoadingState label="Loading certificates…" />
        </PageContainer>
      </DashboardLayout>
    );
  }

  const normalizedSearch = searchQuery.trim().toLowerCase();
  const filteredCertificates = normalizedSearch
    ? certificates.filter((cert) => cert.certificate_name.toLowerCase().includes(normalizedSearch) || cert.status.toLowerCase().includes(normalizedSearch))
    : certificates;

  const getCertMeta = (cert: Certificate) => {
    const isRevoked = cert.status === "revoked";
    const canRevoke = userRole === "student" || userRole === "certificate_provider" || userRole === "student_admin";
    const isSuperseded = cert.blockchain_status === "superseded";
    const chainSyncPending = cert.blockchain_status === "revoke_pending";
    const expired = typeof cert.valid_until === "string" && new Date(cert.valid_until).getTime() < Date.now();
    // The stub describes the stored record. It never claims a file was checked.
    const tone: RecordTone = isRevoked
      ? "revoked"
      : integrityResults[cert.id] === "MISMATCH"
        ? "altered"
        : isSuperseded || cert.status === "superseded"
          ? "superseded"
          : expired
            ? "expired"
            : "valid";
    const word = tone === "valid" ? (cert.status === "issued" ? "Issued" : cert.status) : TONE[tone].word;
    return {
      isRevoked, canRevoke, canPublishToIpfs: canRevoke, canSupersede: canRevoke, canReconcile: canRevoke,
      isSuperseded, chainSyncPending, expired, tone, word,
    };
  };

  const issuedOn = (cert: Certificate) => (cert.issued_at ? format(new Date(cert.issued_at), "d MMM yyyy") : "not recorded");

  const renderStatusBadges = (cert: Certificate, meta: ReturnType<typeof getCertMeta>) => (
    <div className="flex flex-wrap items-center gap-2">
      <CertificateStatusBadge status={cert.status} />
      {integrityResults[cert.id] && <StatusBadge state={integrityResults[cert.id]} label={integrityResults[cert.id]} />}
      {meta.expired && <StatusBadge state="EXPIRED" label="Expired" />}
      {meta.chainSyncPending && <StatusBadge state="REVOKE_PENDING" label="Ledger sync pending" />}
      {meta.isSuperseded && <StatusBadge state="SUPERSEDED" label="Superseded" />}
      {cert.blockchain_status === "anchored" && <Badge variant="outline">On ledger</Badge>}
      {ipfsResults[cert.id] && <Badge variant="outline">Published to IPFS</Badge>}
    </div>
  );

  const renderSharedWith = (cert: Certificate) =>
    userRole === "student" &&
    shares.some((s) => s.certificateId === cert.id && s.active) && (
      <div>
        <h3 className="mb-2 text-sm font-bold">Shared with</h3>
        <ul className="divide-y divide-border rounded-xl border border-border">
          {shares
            .filter((s) => s.certificateId === cert.id && s.active)
            .map((share) => (
              <li key={share.id} className="flex items-center justify-between gap-2 px-3 py-2 text-sm">
                <div className="min-w-0 flex-1">
                  <p className="truncate font-semibold">{share.interviewerName || share.interviewerEmail || share.interviewerUserCode}</p>
                  {share.expiresAt && <p className="field-label">Expires {format(new Date(share.expiresAt), "PP")}</p>}
                  <p className="field-label">Can {share.permissions.length > 0 ? share.permissions.join(", ") : "No permissions granted"}</p>
                </div>
                <Button variant="ghost" size="icon" className="shrink-0 text-destructive hover:text-destructive" onClick={() => setRevokeShareTarget(share)} aria-label={`Revoke access for ${share.interviewerName || "this interviewer"}`}>
                  <X className="h-4 w-4" />
                </Button>
              </li>
            ))}
        </ul>
      </div>
    );

  /** Everything that can be known about, and done to, one certificate. */
  const renderRecord = (cert: Certificate) => {
    const meta = getCertMeta(cert);
    return (
      <div key={cert.id}>
        <div className={cn("flex items-center gap-4 p-5", TONE[meta.tone].block)}>
          <Rosette seed={cert.id} className="h-20 w-20" settle />
          <div className="min-w-0">
            <h2 className="break-words text-xl font-extrabold leading-tight">{cert.certificate_name}</h2>
            <p className="mt-1 font-semibold capitalize">{meta.word}</p>
          </div>
        </div>
        <div className="space-y-6 p-5">
          {renderStatusBadges(cert, meta)}
          <KVList>
            <KV label="Student UID" mono>{cert.student_uid}</KV>
            <KV label="Issued">{cert.issued_at ? format(new Date(cert.issued_at), "PPP") : "Not recorded"}</KV>
            <KV label="Valid until">{cert.valid_until ? format(new Date(cert.valid_until), "PPP") : "Does not expire"}</KV>
            {cert.id && (
              <KV label="Certificate ID">
                <HashChip value={cert.id} short label="Certificate ID" />
              </KV>
            )}
          </KVList>

          {!cert.id ? (
            <p className="text-sm text-muted-foreground">This is a retired certificate record without a stored file.</p>
          ) : (
            <>
              <ActionGroup title="Open">
                <Button className={actionClass} onClick={() => handleOpenFile(cert.id)}>
                  <ExternalLink className="h-4 w-4" /> View certificate
                </Button>
                {canDownload(cert.id) && !(userRole === "interviewer" && meta.isRevoked) && (
                  <Button variant="outline" className={actionClass} disabled={downloadingId === cert.id} onClick={() => handleDownloadFile(cert)}>
                    {downloadingId === cert.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Download className="h-4 w-4" />}
                    {downloadingId === cert.id ? "Downloading…" : "Download file"}
                  </Button>
                )}
                {userRole === "interviewer" && (meta.isRevoked || !canDownload(cert.id)) && (
                  <p className="field-label col-span-full">
                    {meta.isRevoked ? "Revoked certificates can’t be downloaded." : "The student hasn’t allowed downloads of this certificate."}
                  </p>
                )}
              </ActionGroup>

              {(canVerify(cert.id) || (meta.canReconcile && cert.blockchain_status)) && (
                <ActionGroup title="Check">
                  {canVerify(cert.id) && (
                    <>
                      <Button variant="outline" className={actionClass} disabled={integrityCheckingId === cert.id} onClick={() => handleCheckIntegrity(cert)}>
                        {integrityCheckingId === cert.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Fingerprint className="h-4 w-4" />}
                        {integrityCheckingId === cert.id ? "Checking…" : "Verify integrity"}
                      </Button>
                      <Button variant="outline" className={actionClass} onClick={() => handleShowAnalysis(cert)}>
                        <Sparkles className="h-4 w-4" /> Certificate analysis
                      </Button>
                      <Button variant="outline" className={actionClass} onClick={() => handleOpenBlockchain(cert)}>
                        <Link2 className="h-4 w-4" /> Ledger anchor
                      </Button>
                    </>
                  )}
                  {meta.canReconcile && cert.blockchain_status && (
                    <Button variant="outline" className={actionClass} onClick={() => setReconcileCert(cert)}>
                      <RotateCw className="h-4 w-4" />
                      {meta.chainSyncPending ? "Check ledger status (retry pending)" : "Check ledger status"}
                    </Button>
                  )}
                </ActionGroup>
              )}

              {((userRole === "student" && cert.qr_token) || meta.canPublishToIpfs) && (
                <ActionGroup title="Share">
                  {userRole === "student" && cert.qr_token && (
                    <Button variant="outline" className={actionClass} onClick={() => setQrCert(cert)}>
                      <QrCode className="h-4 w-4" /> Verification QR code
                    </Button>
                  )}
                  {meta.canPublishToIpfs && (
                    <Button variant="outline" className={actionClass} onClick={() => setIpfsCert(cert)}>
                      <Globe className="h-4 w-4" /> Publish public copy
                    </Button>
                  )}
                </ActionGroup>
              )}

              {meta.canRevoke && (
                <ActionGroup title="Manage">
                  <Button variant="outline" className={actionClass} onClick={() => handleOpenEdit(cert)}>
                    <Pencil className="h-4 w-4" /> Edit metadata
                  </Button>
                  <Button variant="outline" className={actionClass} onClick={() => handleOpenActivity(cert)}>
                    <History className="h-4 w-4" /> Certificate activity
                  </Button>
                  {meta.canSupersede && !meta.isSuperseded && (
                    <Button variant="outline" className={actionClass} onClick={() => setSupersedeCert(cert)}>
                      <Replace className="h-4 w-4" /> Supersede certificate
                    </Button>
                  )}
                  {!meta.isRevoked && (
                    <Button variant="outline" className={cn(actionClass, "border-destructive/50 text-destructive hover:border-destructive hover:text-destructive")} disabled={revokingId === cert.id} onClick={() => setRevokeTarget(cert)}>
                      {revokingId === cert.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Ban className="h-4 w-4" />} Revoke certificate
                    </Button>
                  )}
                </ActionGroup>
              )}
            </>
          )}
          {renderSharedWith(cert)}
        </div>
      </div>
    );
  };

  // On wide screens the list keeps its record sheet beside it; otherwise the sheet slides over.
  const inline = wide && view === "list";
  const chosen = certificates.find((c) => c.id === selectedId);
  const inlineRecord = filteredCertificates.find((c) => c.id === selectedId) ?? filteredCertificates[0];
  const sharedCount = (cert: Certificate) => (userRole === "student" ? shares.filter((s) => s.certificateId === cert.id && s.active).length : 0);
  const summary = (cert: Certificate) => (
    <>
      {userRole !== "student" && <>Student {cert.student_uid}, </>}issued {issuedOn(cert)}
      {sharedCount(cert) > 0 && <>, shared with {sharedCount(cert)}</>}
    </>
  );

  return (
    <DashboardLayout>
      <PageContainer>
        <PageHeader
          title={
            userRole === "certificate_provider" ? "Issued certificates"
            : userRole === "student" ? "My certificates"
            : userRole === "interviewer" ? "Shared certificates"
            : "All certificates"
          }
          description={
            userRole === "certificate_provider" ? "Certificates you have issued to students."
            : userRole === "student" ? "Choose a certificate to open, check, share or manage it."
            : userRole === "interviewer" ? "Certificates students have given you access to."
            : "Every certificate in the register."
          }
        />

        {certificates.length > 0 && !loadError && (
          <div className="mb-4 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div className="relative w-full sm:max-w-md">
              <Search className="pointer-events-none absolute left-4 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" aria-hidden="true" />
              <Input
                type="search"
                placeholder="Search by title or status"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="rounded-full pl-11"
                autoComplete="off"
                aria-label="Search certificates by title or status"
              />
            </div>
            <div className="flex items-center justify-between gap-3">
              <p className="field-label" role="status">
                {normalizedSearch ? `${filteredCertificates.length} of ` : ""}
                {certificates.length} certificate{certificates.length === 1 ? "" : "s"}
              </p>
              <div role="group" aria-label="Certificate view" className="inline-flex rounded-full bg-muted p-1">
                {([["list", "List", List], ["grid", "Tiles", LayoutGrid]] as const).map(([value, label, Icon]) => (
                  <button
                    key={value}
                    type="button"
                    aria-pressed={view === value}
                    onClick={() => { setView(value); setSelectedId(null); }}
                    className={cn("inline-flex h-8 items-center gap-1.5 rounded-full px-3 text-sm font-semibold", view === value ? "bg-card shadow-soft" : "text-muted-foreground hover:text-foreground")}
                  >
                    <Icon className="h-4 w-4" aria-hidden="true" /> {label}
                  </button>
                ))}
              </div>
            </div>
          </div>
        )}

        {loadError ? (
          <div role="alert" className="sheet-surface p-6">
            <p className="flex items-center gap-2 font-bold text-destructive">
              <AlertTriangle className="h-4 w-4" /> Could not load certificates
            </p>
            <p className="mt-1 text-sm text-muted-foreground">{loadError}</p>
            <Button variant="outline" className="mt-4" onClick={fetchCertificates}>
              <RotateCw className="h-4 w-4" /> Try again
            </Button>
          </div>
        ) : certificates.length === 0 ? (
          <EmptyState
            icon={FileText}
            title="No certificates found"
            description={userRole === "student" ? "Certificates issued to you will appear here." : userRole === "interviewer" ? "Certificates appear here after a student approves your request or shares with you." : "Certificates will appear here once they are issued."}
          />
        ) : filteredCertificates.length === 0 ? (
          <EmptyState
            icon={Search}
            title="No matching certificates"
            description="Try a different title or status."
            action={<Button variant="outline" onClick={() => setSearchQuery("")}>Clear search</Button>}
          />
        ) : view === "grid" ? (
          <ul className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {filteredCertificates.map((cert) => {
              const meta = getCertMeta(cert);
              return (
                <li key={cert.id ?? cert.file_url}>
                  <button type="button" onClick={() => setSelectedId(cert.id)} className="sheet-surface flex h-full w-full flex-col overflow-hidden text-left transition-colors hover:border-primary">
                    <RecordStub seed={cert.id} tone={meta.tone} className="h-32 w-full" />
                    <span className="flex flex-1 flex-col gap-1 p-4">
                      <span className="break-words font-bold">{cert.certificate_name}</span>
                      <span className="field-label">{summary(cert)}</span>
                      <span className={cn("mt-auto pt-2 text-sm font-bold capitalize", TONE[meta.tone].text)}>{meta.word}</span>
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        ) : (
          <div className="items-start gap-6 lg:grid lg:grid-cols-[minmax(0,1fr)_minmax(0,28rem)] xl:grid-cols-[minmax(0,1fr)_minmax(0,32rem)]">
            <ul className="space-y-2">
              {filteredCertificates.map((cert) => {
                const meta = getCertMeta(cert);
                const current = inline && inlineRecord?.id === cert.id;
                return (
                  <li key={cert.id ?? cert.file_url}>
                    <button
                      type="button"
                      onClick={() => setSelectedId(cert.id)}
                      aria-current={current ? "true" : undefined}
                      className={cn("sheet-surface flex w-full overflow-hidden text-left transition-colors hover:border-primary", current && "border-primary ring-1 ring-primary")}
                    >
                      <RecordStub seed={cert.id} tone={meta.tone} className="w-16 self-stretch sm:w-20" />
                      <span className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-x-4 gap-y-1 px-4 py-3">
                        <span className="min-w-0">
                          <span className="block break-words font-bold">{cert.certificate_name}</span>
                          <span className="field-label block">{summary(cert)}</span>
                        </span>
                        <span className={cn("text-sm font-bold capitalize", TONE[meta.tone].text)}>{meta.word}</span>
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
            {wide && inlineRecord && (
              <aside aria-label="Selected certificate" className="sheet-surface scroll-slim sticky top-32 max-h-[calc(100vh-9rem)] overflow-y-auto">
                {renderRecord(inlineRecord)}
              </aside>
            )}
          </div>
        )}
      </PageContainer>

      <Sheet open={!inline && !!chosen} onOpenChange={(open) => !open && setSelectedId(null)}>
        <SheetContent side="right" className="w-full max-w-full overflow-y-auto p-0 sm:max-w-lg [&>button]:rounded-full [&>button]:bg-card [&>button]:p-2 [&>button]:opacity-100">
          <SheetTitle className="sr-only">{chosen?.certificate_name ?? "Certificate"}</SheetTitle>
          <SheetDescription className="sr-only">Certificate details and actions</SheetDescription>
          {chosen && renderRecord(chosen)}
        </SheetContent>
      </Sheet>

      <Dialog open={!!qrCert} onOpenChange={(open) => !open && setQrCert(null)}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <QrCode className="h-4 w-4" /> Certificate verification QR
            </DialogTitle>
            <DialogDescription>Anyone who scans this code can verify this certificate&apos;s authenticity without being able to download the file.</DialogDescription>
          </DialogHeader>
          {qrCert && (
            <div className="flex flex-col items-center gap-3 py-4">
              <div className="bg-card p-4 rounded-xl border border-border">
                <QRCodeSVG value={`${window.location.origin}/dashboard/verify?token=${qrCert.qr_token}`} size={180} />
              </div>
              <HashChip value={`${window.location.origin}/dashboard/verify?token=${qrCert.qr_token}`} short label="Verification link" />
            </div>
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={!!analysisCert} onOpenChange={(open) => !open && setAnalysisCert(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Sparkles className="h-4 w-4" /> Certificate analysis
            </DialogTitle>
            <DialogDescription>Automated OCR and advisory AI analysis help identify potential document issues. These results are advisory; certificate status, SHA-256 integrity verification and authorized verification remain authoritative.</DialogDescription>
          </DialogHeader>
          {analysisLoading && <CertificateAnalysisScanning />}
          {!analysisLoading && analysisError && (
            <div className="flex items-start gap-2 rounded-xl border border-destructive/20 bg-destructive/5 p-3 text-sm text-destructive">
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              <span>{analysisError}</span>
            </div>
          )}
          {!analysisLoading && !analysisError && analysisData && analysisCert && (
            <CertificateAnalysisPanel data={analysisData} context={{ status: analysisCert.status, blockchainStatus: analysisCert.blockchain_status, integrityResult: integrityResults[analysisCert.id] }} onRerun={() => handleShowAnalysis(analysisCert, true)} />
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={!!blockchainCert} onOpenChange={(open) => !open && setBlockchainCert(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Link2 className="h-4 w-4" /> Ledger anchor
            </DialogTitle>
            <DialogDescription>Create a tamper-evident ledger record of this certificate&apos;s fingerprint.</DialogDescription>
          </DialogHeader>
          <div className="space-y-5">
            {blockchainLoading && !blockchainResult && (
              <p className="flex items-center gap-2 text-sm text-muted-foreground"><Loader2 className="h-4 w-4 animate-spin" /> Checking the ledger...</p>
            )}
            {blockchainResult && (
              <div className="rounded-xl border border-border bg-card p-4 space-y-3 text-sm">
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Ledger record:</span>
                  <BlockchainBadge result={blockchainResult.result} />
                </div>
                {blockchainResult.fileIntegrity && (
                  <div className="flex items-center justify-between">
                    <span className="text-muted-foreground">File integrity:</span>
                    <IntegrityBadge result={blockchainResult.fileIntegrity} />
                  </div>
                )}
                {blockchainResult.anchor && (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between text-[0.8125rem]">
                      <span className="text-muted-foreground">Tx hash:</span>
                      <HashChip value={blockchainResult.anchor.txHash} short label="Tx hash" />
                    </div>
                    <div className="flex items-center justify-between text-[0.8125rem]">
                      <span className="text-muted-foreground">Anchored at:</span>
                      <span>{format(new Date(blockchainResult.anchor.anchoredAt), "PPp")}</span>
                    </div>
                  </div>
                )}
                {blockchainResult.reason && <p className="text-[0.8125rem] text-muted-foreground">{blockchainResult.reason}</p>}
              </div>
            )}
            {blockchainError && <p className="text-sm text-destructive">{blockchainError}</p>}
            <div className="flex gap-2">
              {userRole !== "interviewer" && (
                <Button variant={!!blockchainResult?.anchor ? "outline" : "default"} className="flex-1" disabled={!blockchainLoading && !!blockchainResult?.anchor} onClick={() => blockchainCert && handleAnchorBlockchain(blockchainCert)}>
                  {blockchainLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin mr-2" /> : <Link2 className="h-3.5 w-3.5 mr-2" />}
                  {!!blockchainResult?.anchor ? "Already anchored" : "Anchor on ledger"}
                </Button>
              )}
              <Button variant={!!blockchainResult?.anchor ? "default" : "outline"} className="flex-1" disabled={blockchainLoading} onClick={() => blockchainCert && handleVerifyBlockchain(blockchainCert)}>
                {blockchainLoading ? <Loader2 className="h-3.5 w-3.5 animate-spin mr-2" /> : <ShieldCheck className="h-3.5 w-3.5 mr-2" />}
                Verify ledger
              </Button>
            </div>
            <TechnicalDetails>
              <p>Anchoring records this certificate&apos;s SHA-256 fingerprint on a local, tamper-evident ledger — not a public blockchain. This creates a persistent record that can be checked later.</p>
              <p>A <span className="font-medium text-foreground">ledger record</span> is not the same as certificate authenticity: it preserves the fingerprint, SHA-256 comparison verifies file integrity, and certificate status remains authoritative for validity.</p>
            </TechnicalDetails>
          </div>
        </DialogContent>
      </Dialog>

      <Dialog open={!!ipfsCert} onOpenChange={(open) => !open && setIpfsCert(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Globe className="h-4 w-4" /> Publish public copy
            </DialogTitle>
            <DialogDescription>Create a public copy of this certificate that can be accessed using its public link. This copy will be publicly accessible and cannot be made private after publishing.</DialogDescription>
          </DialogHeader>
          {ipfsCert && <IpfsPublishPanel certificateId={ipfsCert.id} result={ipfsResults[ipfsCert.id]} onPublished={handleIpfsPublished} />}
        </DialogContent>
      </Dialog>

      <Dialog open={!!supersedeCert} onOpenChange={(open) => !open && setSupersedeCert(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Replace className="h-4 w-4" /> Supersede certificate
            </DialogTitle>
            <DialogDescription>Replace this certificate with a newer version while keeping the original in the verification history. This is not the same as revoking it — the original stays on record.</DialogDescription>
          </DialogHeader>
          {supersedeCert && <SupersedePanel certificate={supersedeCert} certificates={certificates} result={supersedeResults[supersedeCert.id]} onSuperseded={handleSuperseded} />}
        </DialogContent>
      </Dialog>

      <Dialog open={!!reconcileCert} onOpenChange={(open) => !open && setReconcileCert(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <RotateCw className="h-4 w-4" /> Check ledger status
            </DialogTitle>
            <DialogDescription>Check whether this certificate&apos;s ledger record is up to date.</DialogDescription>
          </DialogHeader>
          {reconcileCert && <ReconcilePanel certificateId={reconcileCert.id} certificateStatus={reconcileCert.status} onReconciled={handleReconciled} />}
        </DialogContent>
      </Dialog>

      <AlertDialog open={!!revokeShareTarget} onOpenChange={(open) => !open && setRevokeShareTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke this interviewer&apos;s access?</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-3">
                <p>{revokeShareTarget?.interviewerName || revokeShareTarget?.interviewerEmail || revokeShareTarget?.interviewerUserCode || "This interviewer"} will immediately lose access to {revokeShareTarget?.certificateName || "this certificate"}. The certificate itself is not affected, and you can share it with them again later.</p>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction className="bg-destructive text-destructive-foreground hover:bg-destructive/90" onClick={() => revokeShareTarget && handleRevoke(revokeShareTarget.id)}>
              Revoke access
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={!!revokeTarget} onOpenChange={(open) => !open && setRevokeTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke this certificate?</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-3 rounded-xl border border-border bg-muted/40 p-3 text-sm">
                  <span className="font-medium text-foreground truncate">{revokeTarget?.certificate_name}</span>
                  {revokeTarget && <CertificateStatusBadge status={revokeTarget.status} />}
                </div>
                <p>Mark this certificate as no longer valid. Anyone verifying it — including by scanning its QR code — will see it reported as <strong className="text-destructive">REVOKED</strong> instead of valid.</p>
                <p className="font-medium text-destructive">This action cannot be undone.</p>
                <TechnicalDetails>
                  <p>The certificate file, its SHA-256 fingerprint, its QR token and any ledger anchor are all kept unchanged — only the certificate status changes, and its fingerprint will still match.</p>
                </TechnicalDetails>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction className="bg-destructive text-destructive-foreground hover:bg-destructive/90" onClick={() => revokeTarget && handleRevokeCertificate(revokeTarget)}>
              Revoke certificate
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <Dialog open={!!editCert} onOpenChange={(open) => !open && setEditCert(null)}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Pencil className="h-4 w-4" /> Edit metadata
            </DialogTitle>
            <DialogDescription>Update this certificate&apos;s name or validity period. Edits are recorded in its audit trail and never change its fingerprint, QR reference or verification history.</DialogDescription>
          </DialogHeader>
          <div className="space-y-4 pt-2">
            <div className="space-y-2">
              <Label htmlFor="edit-name">Certificate name</Label>
              <Input id="edit-name" value={editName} onChange={(e) => setEditName(e.target.value)} maxLength={200} placeholder="Certificate name" />
            </div>
            <div className="space-y-2">
              <Label htmlFor="edit-valid-until">Valid until</Label>
              <Input id="edit-valid-until" type="date" value={editValidUntil} onChange={(e) => setEditValidUntil(e.target.value)} />
              <p className="text-[0.8125rem] text-muted-foreground">Leave empty for a certificate that does not expire. Once this date passes, every verification reports <strong>EXPIRED</strong>.</p>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" onClick={() => setEditCert(null)} disabled={editSaving}>Cancel</Button>
              <Button onClick={handleSaveEdit} disabled={editSaving}>{editSaving ? <Loader2 className="mr-2 h-3.5 w-3.5 animate-spin" /> : null} Save changes</Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      <Dialog open={!!activityCert} onOpenChange={(open) => !open && setActivityCert(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <History className="h-4 w-4" /> Certificate activity
            </DialogTitle>
            <DialogDescription>Every recorded action on this certificate, newest first.</DialogDescription>
          </DialogHeader>
          {activityLoading ? (
            <div className="flex items-center justify-center gap-2 py-8 text-muted-foreground text-sm"><Loader2 className="h-4 w-4 animate-spin" /> Loading activity...</div>
          ) : (
            <div className="space-y-2">
              {!activityEvents || activityEvents.length === 0 ? (
                <p className="text-sm text-muted-foreground py-4 text-center">No activity recorded for this certificate.</p>
              ) : (
                [...activityEvents].reverse().map((event, index) => (
                  <div key={index} className="flex items-start gap-2 rounded-xl border border-border bg-muted/40 p-3 text-sm">
                    <History className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                    <div className="min-w-0 flex-1">
                      <p className="text-foreground">{formatEventAction(event.action)}</p>
                      <p className="text-[0.8125rem] text-muted-foreground">{event.at ? format(new Date(event.at), "PPP 'at' p") : "unknown time"}{event.by ? ` — by ${event.by}` : ""}</p>
                    </div>
                  </div>
                ))
              )}
            </div>
          )}
        </DialogContent>
      </Dialog>
    </DashboardLayout>
  );
};

export default Certificates;
