import { ReactNode, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import { supabase } from "@/integrations/supabase/client";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ExternalLink, FileText, Calendar, Download, Users, X, QrCode, Sparkles, Loader2, Link2, ShieldCheck, Ban, MoreVertical, AlertTriangle, RotateCw, Fingerprint, Globe, Replace, ChevronDown, Search, Image as ImageIcon, Pencil, History } from "lucide-react";
import DashboardLayout from "@/components/DashboardLayout";
import { PageContainer, PageHeader, EmptyState, LoadingState } from "@/components/PageParts";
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
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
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
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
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

const IMAGE_FILE_TYPES = new Set(["png", "jpg", "jpeg", "gif", "webp", "svg"]);
const DOCUMENT_FILE_TYPES = new Set(["doc", "docx"]);

// Turns stored audit actions ("metadata_updated", "public_verified", ...) into
// a sentence-case label for the Activity dialog. Presentation only — the raw
// action string is what a future server may add, and an unknown one must still
// render as readable text instead of a raw code.
function formatEventAction(action: string): string {
  const words = (action || "").split("_").filter(Boolean);
  if (words.length === 0) return "Recorded action";
  return words.map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
}

// A small colored icon chip per certificate card, keyed off the stored file
// extension (see `file_type: fileExt || "pdf"` on the provider issue flow) — not
// a new field, just a glanceable visual grouping using the existing design
// tokens (no raw colors) so a grid of cards reads as more than a stack of
// identical white rectangles.
function getFileTypeChip(fileType: string): { icon: typeof FileText; className: string } {
  const ext = (fileType || "").toLowerCase();
  if (IMAGE_FILE_TYPES.has(ext)) {
    return { icon: ImageIcon, className: "bg-secondary/20 text-secondary-foreground" };
  }
  if (DOCUMENT_FILE_TYPES.has(ext)) {
    // Not `accent` — that token is now a neutral hover tint (indigo-family,
    // same as the default/pdf chip below), so doc/docx gets the muted
    // neutral instead to stay visually distinct from pdf.
    return { icon: FileText, className: "bg-muted text-muted-foreground" };
  }
  // Default covers "pdf" (the common case) and anything unrecognized.
  return { icon: FileText, className: "bg-primary/10 text-primary" };
}

// Collapsed-by-default technical explanation, used on the Blockchain Anchor
// and Revoke Certificate dialogs so the plain-language purpose/result/action
// above it stays the only thing a first-time user has to read. Nothing here
// is new information — it is the same technical wording these dialogs always
// carried, just no longer shown by default.
const TechnicalDetails = ({ children }: { children: ReactNode }) => (
  <Collapsible>
    <CollapsibleTrigger asChild>
      <Button
        variant="ghost"
        size="sm"
        className="h-auto w-full justify-between px-2 py-1.5 text-xs font-medium text-muted-foreground [&[data-state=open]>svg]:rotate-180"
      >
        Technical details
        <ChevronDown className="h-3.5 w-3.5 shrink-0" />
      </Button>
    </CollapsibleTrigger>
    <CollapsibleContent className="space-y-1.5 px-2 pb-1 pt-1.5 text-[11px] text-muted-foreground">
      {children}
    </CollapsibleContent>
  </Collapsible>
);

const Certificates = () => {
  const { user, userRole } = useAuth();
  const { toast } = useToast();
  const [searchParams, setSearchParams] = useSearchParams();
  const [certificates, setCertificates] = useState<Certificate[]>([]);
  // Client-side only — filters the already-fetched list, no new requests.
  const [searchQuery, setSearchQuery] = useState("");
  const [shares, setShares] = useState<CertificateShare[]>([]);
  const [loading, setLoading] = useState(true);
  const [qrCert, setQrCert] = useState<Certificate | null>(null);
  const [detailsCert, setDetailsCert] = useState<Certificate | null>(null);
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
  const [integrityResults, setIntegrityResults] = useState<
    Record<string, CertificateIntegrityResult["result"]>
  >({});
  const [ipfsCert, setIpfsCert] = useState<Certificate | null>(null);
  // Only ever written from a confirmed API response. The certificate rows this
  // page reads never carry a CID (backend/authorize.cjs pins the readable
  // column list), so a certificate published in an earlier session shows no
  // identifier here — which is the honest reading: this map records what this
  // client watched succeed, not the deployment's publication history.
  const [ipfsResults, setIpfsResults] = useState<Record<string, IpfsPublishResult>>({});
  const [supersedeCert, setSupersedeCert] = useState<Certificate | null>(null);
  // Keyed by the certificate that was superseded, and written only from a
  // confirmed API response — the same rule ipfsResults follows.
  const [supersedeResults, setSupersedeResults] = useState<
    Record<string, SupersedeCertificateResult>
  >({});
  const [reconcileCert, setReconcileCert] = useState<Certificate | null>(null);
  // Editable metadata (Certificate lifecycle 2.0) — PATCH /certificates/:id
  // is the only route that changes name/expiry, so only this dialog writes
  // them, and only owner/provider/admin actors see it.
  const [editCert, setEditCert] = useState<Certificate | null>(null);
  const [editName, setEditName] = useState("");
  const [editValidUntil, setEditValidUntil] = useState("");
  const [editSaving, setEditSaving] = useState(false);
  // Audit trail (Certificate lifecycle 2.0) — fetched on demand from the
  // events-only route, never from the generic rows this page reads.
  const [activityCert, setActivityCert] = useState<Certificate | null>(null);
  const [activityEvents, setActivityEvents] = useState<CertificateEvent[] | null>(null);
  const [activityLoading, setActivityLoading] = useState(false);
  // Which permissions this interviewer actually holds per certificate, so the
  // Download action is only offered where it will actually succeed. Display
  // only — backend/certificateAccess.cjs re-checks download authorization on
  // every request regardless of what this map says.
  const [accessMap, setAccessMap] = useState<Record<string, string[]>>({});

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
      // Fail closed: if the map cannot be loaded, an interviewer is offered no
      // Download action rather than one that would only ever 403.
      .catch(() => setAccessMap({}));
  }, [user, userRole]);

  // Lets the ?protect=<id> query parameter land here with the Blockchain
  // Anchor dialog already open. Purely navigational — anchoring still
  // requires an explicit click inside the dialog.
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [certificates, searchParams]);

  // Owner/provider/admin are authorized by ownership rather than grants, so
  // their Download action is unaffected by this check.
  const canDownload = (certId: string) =>
    userRole !== "interviewer" || (accessMap[certId] || []).includes("download");

  // Same rule the server applies in canVerifyCertificate() (backend/grants.cjs):
  // owner/provider/admin always, an interviewer only with an active grant
  // carrying 'verify'. Integrity checks, OCR/AI analysis and blockchain
  // verification all sit behind that one server-side check, so gating them
  // here keeps an interviewer from being shown an action that only ever 403s.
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

      // Filter based on user role
      if (userRole === "student") {
        query = query.eq("student_id", user?.id);
      } else if (userRole === "certificate_provider") {
        query = query.eq("provider_id", user?.id);
      } else if (userRole === "interviewer") {
        // Interviewers see certificates they have access to via approved requests
        const { data: approvedRequests } = await supabase
          .from("access_requests")
          .select("approved_certificate_ids")
          .eq("interviewer_id", user?.id)
          .eq("status", "approved");

        const certIds = approvedRequests?.flatMap(r => r.approved_certificate_ids || []) || [];
        if (certIds.length > 0) {
          query = query.in("id", certIds);
        } else {
          setCertificates([]);
          setLoading(false);
          return;
        }
      }
      // student_admin sees all certificates (no filter)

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
    // Show the certificate's real anchor state straight away — otherwise the
    // dialog opens blank and the user cannot tell whether it is already
    // anchored without running a check themselves.
    void handleVerifyBlockchain(cert);
  };

  const handleVerifyBlockchain = async (cert: Certificate) => {
    setBlockchainLoading(true);
    setBlockchainError(null);
    try {
      const result = await verifyCertificateOnBlockchain(cert.id);
      setBlockchainResult(result);
    } catch (error: any) {
      setBlockchainError(getErrorMessage(error, "Failed to verify certificate on the blockchain"));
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
          ? {
              title: "Already anchored",
              description:
                "This certificate was already anchored, so its existing record was kept. Anchoring again never creates a second or conflicting record.",
            }
          : {
              title: "Anchored on blockchain",
              description:
                "The certificate's SHA-256 fingerprint is now recorded on the tamper-evident ledger.",
            },
      );
      await handleVerifyBlockchain(cert);
    } catch (error: any) {
      setBlockchainError(getErrorMessage(error, "Failed to anchor certificate on the blockchain"));
    } finally {
      setBlockchainLoading(false);
    }
  };

  const handleRevokeCertificate = async (cert: Certificate) => {
    setRevokingId(cert.id);
    try {
      const result = await revokeCertificate(cert.id);
      // The revocation itself always succeeded by this point — it is written to
      // the database first and never rolled back. What can still fail is
      // mirroring it to the ledger, and that has to be said rather than folded
      // into a success message.
      //
      // Only attempted:true && synced:false is a failure. attempted:false means
      // there was nothing to mirror (the default local backend, or a
      // certificate that was never anchored), which is ordinary.
      const chain = result.blockchain;
      const chainFailed = chain?.attempted === true && chain.synced === false;
      // Mirrors what syncRevocationToChain() just wrote to the row, and only
      // that: 'revoke_pending' where the chain write was issued and did not
      // land, 'revoked' where it did. An attempt that never happened wrote
      // nothing, so nothing is changed here either — which is also what makes
      // the "Retry blockchain sync" entry appear exactly where the stored
      // state says a chain write is outstanding.
      const chainStatusAfterRevoke = chain?.attempted !== true
        ? undefined
        : chain.synced === true
          ? "revoked"
          : "revoke_pending";
      setCertificates((prev) =>
        prev.map((c) =>
          c.id === cert.id
            ? {
                ...c,
                status: "revoked",
                ...(chainStatusAfterRevoke ? { blockchain_status: chainStatusAfterRevoke } : {}),
              }
            : c,
        ),
      );

      toast(
        chainFailed
          ? {
              title: "Revoked — blockchain sync pending",
              description:
                "This certificate is revoked and will be reported as revoked in all verification "
                + "flows. The matching on-chain record could not be updated yet, so the ledger still "
                + "shows it as active. Use \"Retry blockchain sync\" on this certificate to send "
                + "that update again.",
            }
          : {
              title: result.alreadyRevoked ? "Certificate already revoked" : "Certificate revoked",
              description:
                "This certificate will now be reported as revoked in all verification flows.",
            },
      );
    } catch (error: any) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to revoke certificate"),
        variant: "destructive",
      });
    } finally {
      setRevokingId(null);
      setRevokeTarget(null);
    }
  };

  const handleCheckIntegrity = async (cert: Certificate) => {
    // Guard: a slow hash on a large file must not be queued up by rapid clicks.
    if (integrityCheckingId) return;
    setIntegrityCheckingId(cert.id);
    try {
      const { result } = await verifyCertificateIntegrity(cert.id);
      setIntegrityResults((prev) => ({ ...prev, [cert.id]: result }));

      const messages: Record<string, { title: string; description: string; destructive?: boolean }> = {
        MATCH: {
          title: "Integrity verified",
          description: "This file still matches the SHA-256 fingerprint recorded when it was issued.",
        },
        MISMATCH: {
          title: "Integrity mismatch",
          description:
            "This file no longer matches the SHA-256 fingerprint recorded when it was issued. It may have been altered or replaced.",
          destructive: true,
        },
        FILE_MISSING: {
          title: "File unavailable",
          description:
            "The certificate file could not be read, so its integrity could not be checked. This is not a result about the file's contents.",
          destructive: true,
        },
        NO_FINGERPRINT: {
          title: "No fingerprint on record",
          description:
            "This certificate was issued before fingerprinting, so there is nothing to compare against.",
        },
      };

      const message = messages[result] ?? {
        title: "Integrity check complete",
        description: "The check finished but returned an unrecognised result.",
      };

      toast({
        title: message.title,
        description: message.description,
        variant: message.destructive ? "destructive" : undefined,
      });
    } catch (error) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to check certificate integrity"),
        variant: "destructive",
      });
    } finally {
      setIntegrityCheckingId(null);
    }
  };

  // Opens the metadata editor pre-filled from the row already in hand. No
  // network read: name and expiry both come with the row the page fetched, and
  // the server re-validates every field on save.
  const handleOpenEdit = (cert: Certificate) => {
    setEditCert(cert);
    setEditName(cert.certificate_name || "");
    setEditValidUntil(cert.valid_until ? cert.valid_until.slice(0, 10) : "");
  };

  // Saves edited metadata. The server owns the allowlist (certificate_name,
  // valid_until) and enforces it on every request; nothing here duplicates
  // that decision — only the field-level form. Only fields that actually
  // changed are sent, so a re-save with no edits makes no request at all.
  const handleSaveEdit = async () => {
    if (!editCert) return;
    const changes: UpdateCertificateMetaInput = {};
    if (editName.trim() !== (editCert.certificate_name || "")) {
      changes.certificate_name = editName.trim();
    }
    const currentUntil = editCert.valid_until ? editCert.valid_until.slice(0, 10) : "";
    if (editValidUntil !== currentUntil) {
      // An end-of-day time is used so the chosen date reads as expired at the
      // start of the following day, matching how a date on a paper certificate
      // is understood. null clears the expiry.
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
          c.id === saved.id
            ? {
                ...c,
                certificate_name: saved.certificate_name,
                valid_until: saved.valid_until,
              }
            : c,
        ),
      );
      toast({ title: "Metadata updated", description: "Verification now uses the updated metadata." });
      setEditCert(null);
    } catch (error) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to update certificate metadata"),
        variant: "destructive",
      });
    } finally {
      setEditSaving(false);
    }
  };

  // Opens the audit-trail dialog and fetches the certificate's events from the
  // dedicated events route (the events array is never embedded in the generic
  // row, so it is fetched here, on demand, instead of carried around).
  const handleOpenActivity = async (cert: Certificate) => {
    setActivityCert(cert);
    setActivityEvents(null);
    setActivityLoading(true);
    try {
      setActivityEvents(await fetchCertificateEvents(cert.id));
    } catch (error) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to load certificate activity"),
        variant: "destructive",
      });
      setActivityCert(null);
    } finally {
      setActivityLoading(false);
    }
  };

  // Called by SupersedePanel only once the server has confirmed the
  // supersession. The ids come back from that response rather than from what
  // was typed into the request, so the rows updated here are the rows the
  // server says it wrote: the original moves to the chain's SUPERSEDED state
  // and the replacement to ANCHORED, which is exactly what supersedeOnChain()
  // in backend/certificateChainSync.cjs persisted.
  const handleSuperseded = (result: SupersedeCertificateResult) => {
    setSupersedeResults((prev) => ({ ...prev, [result.supersededCertificateId]: result }));
    setCertificates((prev) =>
      prev.map((c) =>
        c.id === result.supersededCertificateId
          ? { ...c, blockchain_status: "superseded" }
          : c.id === result.replacementCertificateId
            ? { ...c, blockchain_status: "anchored" }
            : c,
      ),
    );
    toast({
      title: "Certificate superseded",
      description:
        "This certificate is now recorded as superseded and its replacement has taken its "
        + "place. The original record is kept — superseding is not revoking.",
    });
  };

  // Called by ReconcilePanel with whatever the reconcile route returned.
  //
  // Only a retry the server confirmed as synced changes anything here. That is
  // also the only case where the row actually moved: retryRevocationSync() in
  // backend/certificateChainSync.cjs writes blockchain_status = 'revoked' when
  // the chain accepts the revocation, and the plain read-only comparison
  // writes nothing at all — so a CONSISTENT reading does not clear a stored
  // 'revoke_pending' here either, because it did not clear it in the database.
  const handleReconciled = (certificateId: string, result: BlockchainReconcileResult) => {
    if (!result.retrySynced) return;
    setCertificates((prev) =>
      prev.map((c) => (c.id === certificateId ? { ...c, blockchain_status: "revoked" } : c)),
    );
    toast({
      title: "Blockchain record updated",
      description:
        "The blockchain record now shows this certificate as revoked. The certificate was "
        + "already revoked here — this only brought the blockchain record into line.",
    });
  };

  // Called by IpfsPublishPanel only once the server has confirmed a CID.
  const handleIpfsPublished = (certificateId: string, result: IpfsPublishResult) => {
    setIpfsResults((prev) => ({ ...prev, [certificateId]: result }));
    toast({
      title: "Published to IPFS",
      description:
        "A copy of this certificate is now public. Anyone holding its content identifier can "
        + "fetch it from any gateway, and it cannot be recalled.",
    });
  };

  const handleOpenFile = async (certificateId: string) => {
    try {
      await openCertificateFile(certificateId);
    } catch (error: any) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Failed to open certificate file"),
        variant: "destructive",
      });
    }
  };

  const handleDownloadFile = async (cert: Certificate) => {
    if (downloadingId) return;
    setDownloadingId(cert.id);
    try {
      const safeName = (cert.certificate_name || "certificate").replace(/[^a-z0-9 _.-]/gi, "_");
      await downloadCertificateFile(cert.id, `${safeName}.${cert.file_type || "pdf"}`);
    } catch (error) {
      toast({
        title: "Error",
        description:
          getErrorMessage(error, "Failed to download certificate file"),
        variant: "destructive",
      });
    } finally {
      setDownloadingId(null);
    }
  };

  if (loading) {
    return (
      <DashboardLayout>
        <LoadingState label="Loading certificates..." />
      </DashboardLayout>
    );
  }

  const normalizedSearch = searchQuery.trim().toLowerCase();
  const filteredCertificates = normalizedSearch
    ? certificates.filter(
        (cert) =>
          cert.certificate_name.toLowerCase().includes(normalizedSearch) ||
          cert.status.toLowerCase().includes(normalizedSearch),
      )
    : certificates;

  return (
    <DashboardLayout>
      {/* Warm off-white backdrop now lives in PageContainer itself, applied
          platform-wide to every dashboard-area page — no longer scoped here. */}
      <PageContainer>
        <PageHeader
          title={
            userRole === "certificate_provider"
              ? "Issued Certificates"
              : userRole === "student"
                ? "My Certificates"
                : userRole === "interviewer"
                  ? "Accessible Certificates"
                  : "All Certificates"
          }
          description={
            userRole === "certificate_provider"
              ? "Certificates you have issued to students"
              : userRole === "student"
                ? "Your certificate collection"
                : userRole === "interviewer"
                  ? "Certificates you have access to view"
                  : "View and manage all certificates in the system"
          }
        />

        {/* Toolbar: search filters the grid below in place (no dropdown/
            overlay — it's plain local state driving a normal re-render) and
            the result count on the right makes this read as a toolbar
            rather than a lone floating input. */}
        {certificates.length > 0 && !loadError && (
          <div className="mb-6 flex flex-col gap-3 rounded-lg border bg-card p-3 shadow-sm sm:flex-row sm:items-center sm:justify-between">
            <div className="relative w-full sm:max-w-sm">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                type="text"
                placeholder="Search by title or status..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="pl-8"
                autoComplete="off"
                aria-label="Search certificates by title or status"
              />
            </div>
            <p className="text-xs text-muted-foreground sm:shrink-0">
              {normalizedSearch
                ? `${filteredCertificates.length} of ${certificates.length} certificate${certificates.length === 1 ? "" : "s"}`
                : `${certificates.length} certificate${certificates.length === 1 ? "" : "s"}`}
            </p>
          </div>
        )}

        <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {loadError ? (
            <EmptyState
              className="col-span-full"
              icon={AlertTriangle}
              title="Could not load certificates"
              description={loadError}
              action={
                <Button variant="outline" size="sm" onClick={fetchCertificates}>
                  <RotateCw className="h-4 w-4 mr-2" />
                  Try again
                </Button>
              }
            />
          ) : certificates.length === 0 ? (
            <EmptyState
              className="col-span-full"
              icon={FileText}
              title="No certificates found"
              description={
                userRole === "student"
                  ? "Certificates issued to you will appear here."
                  : "Certificates will appear here once they are issued."
              }
            />
          ) : filteredCertificates.length === 0 ? (
            <EmptyState
              className="col-span-full"
              icon={Search}
              title="No matching certificates"
              description="Try a different title or status."
              action={
                <Button variant="outline" size="sm" onClick={() => setSearchQuery("")}>
                  Clear search
                </Button>
              }
            />
          ) : (
            filteredCertificates.map((cert) => {
              const isRevoked = cert.status === "revoked";
              const canRevoke =
                userRole === "student" ||
                userRole === "certificate_provider" ||
                userRole === "student_admin";
              // Publication is gated on the same narrow write rule as
              // revocation in backend/certificateAccess.cjs: the owning
              // student, the issuing provider, or an admin.
              const canPublishToIpfs = canRevoke;
              // Same narrow write rule again: POST
              // /certificates/:id/blockchain/supersede allows the owning
              // student, the issuing provider or an admin, and no grant
              // permission an interviewer can hold reaches it.
              const canSupersede = canRevoke;
              // And once more for POST /certificates/:id/blockchain/reconcile,
              // which the server authorises with the identical rule: the
              // owning student, the issuing provider or an admin. It is a
              // read-and-repair route, so it carries the write actors' gate,
              // and no grant permission an interviewer can hold reaches it.
              const canReconcile = canRevoke;
              const isSuperseded = cert.blockchain_status === "superseded";
              // The stored state that says a chain write did not land:
              // syncRevocationToChain() records 'revoke_pending' when the
              // database revocation succeeded and the chain update did not.
              const chainSyncPending = cert.blockchain_status === "revoke_pending";
              // Compute-only, never a stored state: a certificate whose
              // valid_until has passed reads as VALID/issued in its row data
              // but EXPIRED in every verification verdict — this badge mirrors
              // what the server reports, not a status the row carries.
              const expired =
                typeof cert.valid_until === "string" &&
                new Date(cert.valid_until).getTime() < Date.now();
              const typeChip = getFileTypeChip(cert.file_type);
              const TypeChipIcon = typeChip.icon;

              return (
              // Two pre-Phase-4 rows have a NULL id (retired to draft in Phase
              // 18), so cert.id alone yields duplicate "null" keys. file_url is
              // unique per certificate row, so it is a stable fallback.
              <Card
                key={cert.id ?? cert.file_url}
                className={cn(
                  "flex flex-col",
                  // Revoked reads as inactive at a glance, not just via the
                  // red badge — the whole card recedes.
                  isRevoked && "opacity-60 grayscale",
                )}
              >
                <CardHeader>
                  <div className="flex items-start gap-3">
                    <div
                      className={cn(
                        "flex h-9 w-9 shrink-0 items-center justify-center rounded-lg",
                        typeChip.className,
                      )}
                      aria-hidden="true"
                    >
                      <TypeChipIcon className="h-4 w-4" />
                    </div>
                    <div className="flex min-w-0 flex-1 items-start justify-between gap-3">
                      <CardTitle className="flex items-start gap-1.5 text-lg leading-snug break-words">
                        {cert.blockchain_status === "anchored" && (
                          <Tooltip>
                            <TooltipTrigger asChild>
                              <ShieldCheck
                                className="mt-1 h-4 w-4 shrink-0 text-success"
                                aria-label="Anchored on blockchain"
                              />
                            </TooltipTrigger>
                            <TooltipContent>Anchored on blockchain</TooltipContent>
                          </Tooltip>
                        )}
                        <span>{cert.certificate_name}</span>
                      </CardTitle>
                      <div className="shrink-0">
                        <CertificateStatusBadge status={cert.status} />
                      </div>
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="flex flex-1 flex-col gap-4">
                  {/* Details */}
                  <div className="space-y-2 text-sm">
                    {/* Student UID is always the viewer's own certificate on
                        this page; it isn't shown here, only in the detail
                        view — except for non-student roles, who see multiple
                        students' certificates in this same grid and need it
                        to tell cards apart. */}
                    {userRole !== "student" && (
                      <div className="flex items-center gap-2 text-muted-foreground">
                        <FileText className="h-4 w-4 shrink-0" />
                        <span className="truncate">Student UID: {cert.student_uid}</span>
                      </div>
                    )}
                    <div className="flex items-center gap-2 text-muted-foreground">
                      <Calendar className="h-4 w-4 shrink-0" />
                      {/* A legacy row can have a NULL issued_at, which
                          new Date(null) would render as 1 January 1970. */}
                      <span className="text-xs">
                        Issued{" "}
                        <span className="text-foreground/80">
                          {cert.issued_at ? format(new Date(cert.issued_at), "PPP") : "— not recorded"}
                        </span>
                      </span>
                    </div>
                  </div>

                  {/* Security signals. Anchored status now shows as the icon
                      beside the title above, not a second pill here. */}
                  {(isRevoked ||
                    isSuperseded ||
                    chainSyncPending ||
                    expired ||
                    ipfsResults[cert.id] ||
                    integrityResults[cert.id]) && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      {integrityResults[cert.id] && (
                        <IntegrityBadge result={integrityResults[cert.id]} />
                      )}
                      {/* EXPIRED is a verdict the server computes, carried here
                          as a badge via the shared ValidityBadge so the list,
                          the detail view and the public verifier all speak the
                          same vocabulary. */}
                      {expired && <ValidityBadge result="EXPIRED" />}
                      {isRevoked && (
                        <Badge variant="destructive" className="gap-1">
                          <Ban className="h-3 w-3" />
                          Revoked
                        </Badge>
                      )}
                      {/* Sits beside the status badge above, never instead of
                          it: the withdrawal itself succeeded in the database
                          and every verification already reports it. What is
                          outstanding is only the blockchain record. */}
                      {chainSyncPending && <ChainSyncBadge state="REVOKE_PENDING" />}
                      {/* The existing chain-state vocabulary, not a new one:
                          BlockchainBadge already renders SUPERSEDED, and it is
                          deliberately not the destructive Revoked badge —
                          a superseded certificate was replaced, not withdrawn. */}
                      {isSuperseded && <BlockchainBadge result="SUPERSEDED" />}
                      {ipfsResults[cert.id] && (
                        <Badge variant="outline" className="gap-1">
                          <Globe className="h-3 w-3" />
                          Published to IPFS
                        </Badge>
                      )}
                    </div>
                  )}

                  {/* Actions: one primary, one contextual secondary, rest in
                      overflow. "View" is always available — it only opens a
                      local dialog over data already in hand, no certificate
                      ID required — so every card gets a real CTA and the row
                      itself always reserves the same space (equal card
                      heights within a grid row). Retired pre-Phase-4 rows
                      have a NULL id, so every ID-keyed route (download,
                      analysis, blockchain, revoke — the overflow menu) would
                      answer "Certificate not found" for one; that menu alone
                      stays withheld for those. */}
                  <div className="mt-auto flex gap-2 pt-1">
                    <Button
                      variant="outline"
                      className="min-w-0 flex-1"
                      onClick={() => setDetailsCert(cert)}
                    >
                      <ExternalLink className="mr-2 h-4 w-4 shrink-0" />
                      <span className="truncate">View</span>
                    </Button>

                    {userRole === "student" && cert.qr_token && (
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <Button
                            variant="outline"
                            size="icon"
                            className="shrink-0"
                            aria-label={`Show verification QR code for ${cert.certificate_name}`}
                            onClick={() => setQrCert(cert)}
                          >
                            <QrCode className="h-4 w-4" />
                          </Button>
                        </TooltipTrigger>
                        <TooltipContent>Verification QR code</TooltipContent>
                      </Tooltip>
                    )}

                    {cert.id && (
                    <DropdownMenu>
                      <Tooltip>
                        <TooltipTrigger asChild>
                          <DropdownMenuTrigger asChild>
                            <Button
                              variant="outline"
                              size="icon"
                              className="shrink-0"
                              disabled={revokingId === cert.id}
                              aria-label={`More actions for ${cert.certificate_name}`}
                            >
                              {revokingId === cert.id ? (
                                <Loader2 className="h-4 w-4 animate-spin" />
                              ) : (
                                <MoreVertical className="h-4 w-4" />
                              )}
                            </Button>
                          </DropdownMenuTrigger>
                        </TooltipTrigger>
                        <TooltipContent>More actions</TooltipContent>
                      </Tooltip>

                      <DropdownMenuContent align="end" className="w-60">
                        {/* CERTIFICATE — inspect the file and its integrity. */}
                        {(canDownload(cert.id) || canVerify(cert.id)) && (
                          <DropdownMenuLabel className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
                            Certificate
                          </DropdownMenuLabel>
                        )}
                        {canDownload(cert.id) && (
                          <DropdownMenuItem
                            disabled={downloadingId === cert.id}
                            onClick={() => handleDownloadFile(cert)}
                          >
                            {downloadingId === cert.id ? (
                              <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                            ) : (
                              <Download className="mr-2 h-4 w-4" />
                            )}
                            {downloadingId === cert.id ? "Downloading..." : "Download file"}
                          </DropdownMenuItem>
                        )}
                        {canVerify(cert.id) && (
                          <DropdownMenuItem onClick={() => handleShowAnalysis(cert)}>
                            <Sparkles className="mr-2 h-4 w-4" />
                            Certificate Analysis
                          </DropdownMenuItem>
                        )}
                        {canVerify(cert.id) && (
                          <DropdownMenuItem
                            disabled={integrityCheckingId === cert.id}
                            onClick={() => handleCheckIntegrity(cert)}
                          >
                            {integrityCheckingId === cert.id ? (
                              <Loader2 className="mr-2 h-4 w-4 animate-spin" />
                            ) : (
                              <Fingerprint className="mr-2 h-4 w-4" />
                            )}
                            {integrityCheckingId === cert.id
                              ? "Checking..."
                              : "Certificate Integrity"}
                          </DropdownMenuItem>
                        )}

                        {/* BLOCKCHAIN — anchor and reconcile the ledger record. */}
                        {canVerify(cert.id) && (
                          <>
                            <DropdownMenuSeparator />
                            <DropdownMenuLabel className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
                              Blockchain
                            </DropdownMenuLabel>
                          </>
                        )}
                        {canVerify(cert.id) && (
                          <DropdownMenuItem onClick={() => handleOpenBlockchain(cert)}>
                            <Link2 className="mr-2 h-4 w-4" />
                            Blockchain Anchor
                          </DropdownMenuItem>
                        )}
                        {/* Owner, issuing provider and admin only, exactly as
                            for the actions below — never an interviewer. It is
                            offered only for a certificate that HAS a chain
                            state to reconcile, and named for the state the row
                            already carries: a stalled chain write is a retry,
                            anything else is a comparison. The stored status is
                            the existing signal that synchronisation needs
                            attention; no new backend status is introduced. */}
                        {canReconcile && cert.blockchain_status && (
                          <DropdownMenuItem onClick={() => setReconcileCert(cert)}>
                            <RotateCw className="mr-2 h-4 w-4" />
                            {chainSyncPending ? "Check Blockchain Status (retry pending)" : "Check Blockchain Status"}
                          </DropdownMenuItem>
                        )}

                        {/* SHARING / PUBLICATION — leaving the app's access control. */}
                        {canPublishToIpfs && (
                          <>
                            <DropdownMenuSeparator />
                            <DropdownMenuLabel className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
                              Sharing / Publication
                            </DropdownMenuLabel>
                          </>
                        )}
                        {/* Owner, issuing provider and admin only — the same
                            actors the server allows to publish, and never an
                            interviewer holding a grant. The route re-checks
                            this; hiding the entry only avoids offering an
                            action that would be refused. */}
                        {canPublishToIpfs && (
                          <DropdownMenuItem onClick={() => setIpfsCert(cert)}>
                            <Globe className="mr-2 h-4 w-4" />
                            Publish Public Copy
                          </DropdownMenuItem>
                        )}

                        {/* LIFECYCLE — changes that affect verification outcomes. */}
                        {(canSupersede && !isSuperseded) || (canRevoke && !isRevoked) ? (
                          <>
                            <DropdownMenuSeparator />
                            <DropdownMenuLabel className="text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
                              Lifecycle
                            </DropdownMenuLabel>
                          </>
                        ) : null}
                        {/* Edit Metadata and Certificate Activity — the same
                            narrow write-actors' gate as everything else in
                            this group: the owning student, the issuing
                            provider, or an admin. The server re-checks both on
                            every request; hiding the entries only avoids
                            offering actions that would be refused. */}
                        {canRevoke && (
                          <DropdownMenuItem onClick={() => handleOpenEdit(cert)}>
                            <Pencil className="mr-2 h-4 w-4" />
                            Edit Metadata
                          </DropdownMenuItem>
                        )}
                        {canRevoke && (
                          <DropdownMenuItem onClick={() => handleOpenActivity(cert)}>
                            <History className="mr-2 h-4 w-4" />
                            Certificate Activity
                          </DropdownMenuItem>
                        )}
                        {/* Owner, issuing provider and admin only, exactly as
                            above. Left available for a certificate the chain
                            may refuse (revoked, not anchored, already
                            superseded): the server owns that decision and
                            says so in its own words, and a second copy of the
                            rule here could disagree with it. */}
                        {canSupersede && !isSuperseded && (
                          <DropdownMenuItem onClick={() => setSupersedeCert(cert)}>
                            <Replace className="mr-2 h-4 w-4" />
                            Supersede Certificate
                          </DropdownMenuItem>
                        )}
                        {canRevoke && !isRevoked && (
                          <DropdownMenuItem
                            className="text-destructive focus:text-destructive"
                            onClick={() => setRevokeTarget(cert)}
                          >
                            <Ban className="mr-2 h-4 w-4" />
                            Revoke Certificate
                          </DropdownMenuItem>
                        )}
                      </DropdownMenuContent>
                    </DropdownMenu>
                    )}
                  </div>

                  {/* Hidden entirely (rather than shown as "Not shared with
                      anyone") until this certificate actually has an active
                      share — most cards never will, and the line was mostly
                      noise. */}
                  {userRole === "student" &&
                    shares.some((s) => s.certificateId === cert.id && s.active) && (
                    <div className="border-t pt-3 space-y-2">
                      <p className="text-xs font-medium text-muted-foreground flex items-center gap-1">
                        <Users className="h-3 w-3" />
                        Shared with
                      </p>
                      {shares
                          .filter((s) => s.certificateId === cert.id && s.active)
                          .map((share) => (
                            <div key={share.id} className="flex items-center justify-between text-xs bg-muted/50 rounded px-2 py-1">
                              <span className="min-w-0">
                                {share.interviewerName || share.interviewerEmail || share.interviewerUserCode}
                                {share.expiresAt && ` (expires ${format(new Date(share.expiresAt), "PP")})`}
                                <span className="block text-muted-foreground">
                                  {/* Permissions actually stored on the grant, as
                                      returned by fetchMyShares - not assumed. */}
                                  {share.permissions.length > 0
                                    ? `Can ${share.permissions.join(", ")}`
                                    : "No permissions granted"}
                                </span>
                              </span>
                              <Button
                                variant="ghost"
                                size="icon"
                                className="h-7 w-7 shrink-0 text-destructive hover:text-destructive"
                                onClick={() => setRevokeShareTarget(share)}
                                aria-label={`Revoke access for ${
                                  share.interviewerName ||
                                  share.interviewerEmail ||
                                  share.interviewerUserCode ||
                                  "this interviewer"
                                }`}
                                title="Revoke access"
                              >
                                <X className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          ))}
                    </div>
                  )}
                </CardContent>
              </Card>
              );
            })
          )}
        </div>
      </PageContainer>

      <Dialog open={!!qrCert} onOpenChange={(open) => !open && setQrCert(null)}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle>Certificate Verification QR</DialogTitle>
            <DialogDescription>
              Anyone who scans this code can verify this certificate&apos;s authenticity without
              being able to download the file.
            </DialogDescription>
          </DialogHeader>
          {qrCert && (
            <div className="flex flex-col items-center gap-3 py-2">
              <div className="bg-white p-4 rounded-lg">
                <QRCodeSVG
                  value={`${window.location.origin}/dashboard/verify?token=${qrCert.qr_token}`}
                  size={200}
                />
              </div>
              <p className="text-xs text-muted-foreground text-center break-all">
                {`${window.location.origin}/dashboard/verify?token=${qrCert.qr_token}`}
              </p>
            </div>
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={!!detailsCert} onOpenChange={(open) => !open && setDetailsCert(null)}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle className="break-words">{detailsCert?.certificate_name}</DialogTitle>
            <DialogDescription>Certificate details</DialogDescription>
          </DialogHeader>

          {detailsCert && (() => {
            const isSuperseded = detailsCert.blockchain_status === "superseded";
            const chainSyncPending = detailsCert.blockchain_status === "revoke_pending";
            const integrityResult = integrityResults[detailsCert.id];
            const showVerifyActions = canVerify(detailsCert.id);

            return (
              <div className="space-y-4">
                <div className="space-y-2 text-sm">
                  <div className="flex items-center justify-between">
                    <span className="text-muted-foreground">Status</span>
                    <CertificateStatusBadge status={detailsCert.status} />
                  </div>
                  <div className="flex items-center gap-2 text-muted-foreground">
                    <FileText className="h-4 w-4 shrink-0" />
                    <span className="truncate">Student UID: {detailsCert.student_uid}</span>
                  </div>
                  <div className="flex items-center gap-2 text-muted-foreground">
                    <Calendar className="h-4 w-4 shrink-0" />
                    <span>
                      {detailsCert.issued_at
                        ? format(new Date(detailsCert.issued_at), "PPP")
                        : "Not recorded"}
                    </span>
                  </div>
                </div>

                {(integrityResult || detailsCert.blockchain_status) && (
                  <div className="flex flex-wrap items-center gap-1.5 border-t pt-3">
                    {integrityResult && <IntegrityBadge result={integrityResult} />}
                    {chainSyncPending && <ChainSyncBadge state="REVOKE_PENDING" />}
                    {detailsCert.blockchain_status === "anchored" && (
                      <Badge variant="outline" className="gap-1">
                        <ShieldCheck className="h-3 w-3" />
                        Anchored
                      </Badge>
                    )}
                    {isSuperseded && <BlockchainBadge result="SUPERSEDED" />}
                  </div>
                )}

                <div className="flex flex-col gap-2 pt-1">
                  {detailsCert.id ? (
                    <>
                      <Button
                        className="w-full"
                        onClick={() => {
                          const id = detailsCert.id;
                          setDetailsCert(null);
                          handleOpenFile(id);
                        }}
                      >
                        <ExternalLink className="mr-2 h-4 w-4" />
                        View Certificate
                      </Button>

                      {showVerifyActions && (
                        <div className="flex gap-2">
                          <Button
                            variant="outline"
                            className="min-w-0 flex-1"
                            disabled={integrityCheckingId === detailsCert.id}
                            onClick={() => handleCheckIntegrity(detailsCert)}
                          >
                            {integrityCheckingId === detailsCert.id ? (
                              <Loader2 className="mr-2 h-4 w-4 shrink-0 animate-spin" />
                            ) : (
                              <Fingerprint className="mr-2 h-4 w-4 shrink-0" />
                            )}
                            <span className="truncate">Verify Integrity</span>
                          </Button>
                          <Button
                            variant="outline"
                            className="min-w-0 flex-1"
                            onClick={() => {
                              setDetailsCert(null);
                              handleShowAnalysis(detailsCert);
                            }}
                          >
                            <Sparkles className="mr-2 h-4 w-4 shrink-0" />
                            <span className="truncate">View Analysis</span>
                          </Button>
                        </div>
                      )}
                    </>
                  ) : (
                    <p className="text-xs text-muted-foreground">
                      This is a retired certificate record without a stored file.
                    </p>
                  )}
                </div>
              </div>
            );
          })()}
        </DialogContent>
      </Dialog>

      <Dialog open={!!analysisCert} onOpenChange={(open) => !open && setAnalysisCert(null)}>
        <DialogContent className="sm:max-w-lg max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Sparkles className="h-5 w-5" />
              Certificate Analysis
            </DialogTitle>
            <DialogDescription>
              Automated OCR and advisory AI analysis help identify potential document issues.
              These results are advisory; certificate status, SHA-256 integrity verification and
              authorized verification remain authoritative.
            </DialogDescription>
          </DialogHeader>

          {analysisLoading && <CertificateAnalysisScanning />}

          {!analysisLoading && analysisError && (
            <div className="flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/5 p-3 text-sm text-destructive">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{analysisError}</span>
            </div>
          )}

          {!analysisLoading && !analysisError && analysisData && analysisCert && (
            <CertificateAnalysisPanel
              data={analysisData}
              context={{
                status: analysisCert.status,
                blockchainStatus: analysisCert.blockchain_status,
                integrityResult: integrityResults[analysisCert.id],
              }}
              onRerun={() => handleShowAnalysis(analysisCert, true)}
            />
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={!!blockchainCert} onOpenChange={(open) => !open && setBlockchainCert(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Link2 className="h-5 w-5" />
              Blockchain Anchor
            </DialogTitle>
            <DialogDescription>
              Create a tamper-evident blockchain record of this certificate&apos;s fingerprint.
            </DialogDescription>
          </DialogHeader>

          {(() => {
            const isAnchored = !!blockchainResult?.anchor;
            const integrity = blockchainResult?.fileIntegrity;
            // Anchoring records the stored fingerprint, so it is only
            // meaningful when there is a fingerprint and the file still
            // matches it. The server enforces this too; this just avoids
            // offering an action that is guaranteed to be refused.
            const blockedReason =
              integrity === "NO_FINGERPRINT"
                ? "This certificate has no SHA-256 fingerprint on record, so there is nothing to anchor."
                : integrity === "FILE_MISSING"
                  ? "The certificate file could not be read, so its fingerprint cannot be confirmed before anchoring."
                  : integrity === "MISMATCH"
                    ? "This file no longer matches its recorded fingerprint, so it cannot be anchored."
                    : blockchainResult?.result === "ERROR"
                      ? "The ledger could not be read, so anchoring is unavailable right now."
                      : null;
            const canAnchor = !blockchainLoading && !isAnchored && !blockedReason;
            // Anchoring is a write action the server restricts to the owning
            // student, the issuing provider, or an admin (never an
            // interviewer, even one holding a 'verify' grant) — see the
            // narrower authorization check on POST
            // /certificates/:id/blockchain/anchor. An interviewer reaching
            // this dialog only ever holds the verify action below.
            const canSeeAnchorAction = userRole !== "interviewer";

            return (
          <div className="space-y-4">
            {/* RESULT first — this dialog auto-checks the ledger on open, so
                the current state is usually known before the action buttons
                are even considered. */}
            {blockchainLoading && !blockchainResult && (
              <p className="flex items-center gap-2 text-sm text-muted-foreground">
                <Loader2 className="h-4 w-4 animate-spin" />
                Checking the ledger...
              </p>
            )}

            {blockchainResult && (
              <div className="border rounded-lg p-3 space-y-2 text-sm">
                <div className="flex items-center justify-between">
                  <span className="text-muted-foreground">Blockchain Record:</span>
                  <BlockchainBadge result={blockchainResult.result} />
                </div>
                {blockchainResult.fileIntegrity && (
                  <div className="flex items-center justify-between">
                    <span className="text-muted-foreground">File integrity:</span>
                    <IntegrityBadge result={blockchainResult.fileIntegrity} />
                  </div>
                )}
                {blockchainResult.certificateRevoked && (
                  <div className="flex items-start gap-2 rounded-md bg-destructive/10 p-2 text-xs text-destructive">
                    <Ban className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>
                      This certificate has been revoked. A matching anchor only confirms the file
                      is unchanged &mdash; it does not make a revoked certificate valid.
                    </span>
                  </div>
                )}
                {blockchainResult.anchor && (
                  <>
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-muted-foreground">Tx Hash:</span>
                      <span className="break-all text-right max-w-[70%]">{blockchainResult.anchor.txHash}</span>
                    </div>
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-muted-foreground">Anchored At:</span>
                      <span>{format(new Date(blockchainResult.anchor.anchoredAt), "PPp")}</span>
                    </div>
                  </>
                )}
                {blockchainResult.reason && (
                  <p className="text-xs text-muted-foreground">{blockchainResult.reason}</p>
                )}
              </div>
            )}

            {blockchainError && <p className="text-sm text-destructive">{blockchainError}</p>}

            {!blockchainError && blockedReason && (
              <p className="text-xs text-muted-foreground">{blockedReason}</p>
            )}

            {/* ACTION — whichever button is the meaningful next step is the
                filled one; the other stays outline. Not anchored yet: anchor
                is primary. Already anchored: re-checking the record is. */}
            <div className="flex gap-2">
              {canSeeAnchorAction && (
              <Button
                variant={isAnchored ? "outline" : "default"}
                className="flex-1"
                disabled={!canAnchor}
                onClick={() => blockchainCert && handleAnchorBlockchain(blockchainCert)}
              >
                {blockchainLoading ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <Link2 className="h-4 w-4 mr-2" />}
                {isAnchored ? "Already anchored" : "Anchor on Blockchain"}
              </Button>
              )}
              <Button
                variant={isAnchored ? "default" : "outline"}
                className="flex-1"
                disabled={blockchainLoading}
                onClick={() => blockchainCert && handleVerifyBlockchain(blockchainCert)}
              >
                {blockchainLoading ? <Loader2 className="h-4 w-4 animate-spin mr-2" /> : <ShieldCheck className="h-4 w-4 mr-2" />}
                Verify Blockchain
              </Button>
            </div>

            <TechnicalDetails>
              <p>
                Anchoring records this certificate&apos;s SHA-256 fingerprint on a local,
                tamper-evident ledger &mdash; not a public Ethereum deployment. This creates a
                persistent record that can be checked later.
              </p>
              <p>
                A <span className="font-medium text-foreground">Blockchain Record</span> is not
                the same as certificate authenticity: it preserves the fingerprint, SHA-256
                comparison verifies file integrity, and certificate status remains authoritative
                for validity.
              </p>
            </TechnicalDetails>
          </div>
            );
          })()}
        </DialogContent>
      </Dialog>

      <Dialog open={!!ipfsCert} onOpenChange={(open) => !open && setIpfsCert(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Globe className="h-5 w-5" />
              Publish Public Copy
            </DialogTitle>
            <DialogDescription>
              Create a public copy of this certificate that can be accessed using its public link.
              This copy will be publicly accessible and{" "}
              <span className="font-medium text-foreground">cannot be made private</span> after
              publishing.
            </DialogDescription>
          </DialogHeader>

          {/* Consent, the publish call and the resulting CID all live in the
              panel. It is mounted only while the dialog is open, so consent
              starts unchecked on every opening and cannot be carried over. */}
          {ipfsCert && (
            <IpfsPublishPanel
              certificateId={ipfsCert.id}
              result={ipfsResults[ipfsCert.id]}
              onPublished={handleIpfsPublished}
            />
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={!!supersedeCert} onOpenChange={(open) => !open && setSupersedeCert(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Replace className="h-5 w-5" />
              Supersede Certificate
            </DialogTitle>
            <DialogDescription>
              Replace this certificate with a newer version while keeping the original in the
              verification history. This is not the same as revoking it &mdash; the original
              stays on record.
            </DialogDescription>
          </DialogHeader>

          {/* Selection, the explicit confirmation and the request all live in
              the panel. It is mounted only while the dialog is open, so every
              opening starts with nothing selected and nothing confirmed. */}
          {supersedeCert && (
            <SupersedePanel
              certificate={supersedeCert}
              certificates={certificates}
              result={supersedeResults[supersedeCert.id]}
              onSuperseded={handleSuperseded}
            />
          )}
        </DialogContent>
      </Dialog>

      <Dialog open={!!reconcileCert} onOpenChange={(open) => !open && setReconcileCert(null)}>
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <RotateCw className="h-5 w-5" />
              Check Blockchain Status
            </DialogTitle>
            <DialogDescription>
              Check whether this certificate&apos;s blockchain record is up to date.
            </DialogDescription>
          </DialogHeader>

          {/* The comparison, the retry and every outcome live in the panel. It
              is mounted only while the dialog is open, so each opening asks the
              server again rather than showing a stale answer. */}
          {reconcileCert && (
            <ReconcilePanel
              certificateId={reconcileCert.id}
              certificateStatus={reconcileCert.status}
              onReconciled={handleReconciled}
            />
          )}
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={!!revokeShareTarget}
        onOpenChange={(open) => !open && setRevokeShareTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke this interviewer&apos;s access?</AlertDialogTitle>
            <AlertDialogDescription>
              {revokeShareTarget?.interviewerName ||
                revokeShareTarget?.interviewerEmail ||
                revokeShareTarget?.interviewerUserCode ||
                "This interviewer"}{" "}
              will immediately lose access to{" "}
              {revokeShareTarget?.certificateName || "this certificate"}. The certificate itself is
              not affected, and you can share it with them again later.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => revokeShareTarget && handleRevoke(revokeShareTarget.id)}
            >
              Revoke access
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog
        open={!!revokeTarget}
        onOpenChange={(open) => !open && setRevokeTarget(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Revoke this certificate?</AlertDialogTitle>
            <AlertDialogDescription asChild>
              <div className="space-y-3">
                <div className="flex items-center justify-between gap-3 rounded-md border bg-muted/30 px-3 py-2 text-sm">
                  <span className="font-medium text-foreground truncate">
                    {revokeTarget?.certificate_name}
                  </span>
                  {revokeTarget && <CertificateStatusBadge status={revokeTarget.status} />}
                </div>
                <p>
                  Mark this certificate as no longer valid. Anyone verifying it &mdash; including
                  by scanning its QR code &mdash; will see it reported as{" "}
                  <strong>REVOKED</strong> instead of valid.
                </p>
                <p className="font-medium text-destructive">This action cannot be undone.</p>

                <TechnicalDetails>
                  <p>
                    The certificate file, its SHA-256 fingerprint, its QR token and any blockchain
                    anchor are all kept unchanged &mdash; only the certificate status changes, and
                    its fingerprint will still match.
                  </p>
                </TechnicalDetails>
              </div>
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
              onClick={() => revokeTarget && handleRevokeCertificate(revokeTarget)}
            >
              Revoke Certificate
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      {/* Edit Metadata (Certificate lifecycle 2.0). Provider-set expiry is
          trusted metadata: the server stores what the owner chooses and the
          verdict surfaces (including the public QR page) read EXPIRED once
          valid_until passes. No second confirmation here — the changes are
          reversible and every save is recorded in the certificate's audit
          trail. */}
      <Dialog open={!!editCert} onOpenChange={(open) => !open && setEditCert(null)}>
        <DialogContent className="sm:max-w-sm">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <Pencil className="h-5 w-5" />
              Edit Metadata
            </DialogTitle>
            <DialogDescription>
              Update this certificate&apos;s name or validity period. Edits are recorded in its
              audit trail and never change its fingerprint, QR reference or verification history.
            </DialogDescription>
          </DialogHeader>

          <div className="space-y-4 pt-2">
            <div className="space-y-2">
              <Label htmlFor="edit-name">Certificate name</Label>
              <Input
                id="edit-name"
                value={editName}
                onChange={(e) => setEditName(e.target.value)}
                maxLength={200}
                placeholder="Certificate name"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="edit-valid-until">Valid until</Label>
              <Input
                id="edit-valid-until"
                type="date"
                value={editValidUntil}
                onChange={(e) => setEditValidUntil(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                Leave empty for a certificate that does not expire. Once this date passes, every
                verification reports <strong>EXPIRED</strong>.
              </p>
            </div>
            <div className="flex justify-end gap-2 pt-2">
              <Button variant="outline" onClick={() => setEditCert(null)} disabled={editSaving}>
                Cancel
              </Button>
              <Button onClick={handleSaveEdit} disabled={editSaving}>
                {editSaving ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : null}
                Save changes
              </Button>
            </div>
          </div>
        </DialogContent>
      </Dialog>

      {/* Certificate Activity (Certificate lifecycle 2.0). The append-only
          audit trail, read from the dedicated events route and rendered
          newest-first. */}
      <Dialog open={!!activityCert} onOpenChange={(open) => !open && setActivityCert(null)}>
        <DialogContent className="sm:max-w-sm max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <History className="h-5 w-5" />
              Certificate Activity
            </DialogTitle>
            <DialogDescription>
              Every recorded action on this certificate, newest first.
            </DialogDescription>
          </DialogHeader>

          {activityLoading ? (
            <div className="flex items-center justify-center gap-2 py-8 text-muted-foreground text-sm">
              <Loader2 className="h-4 w-4 animate-spin" />
              Loading activity...
            </div>
          ) : (
            <div className="space-y-2">
              {!activityEvents || activityEvents.length === 0 ? (
                <p className="text-sm text-muted-foreground py-4 text-center">
                  No activity recorded for this certificate.
                </p>
              ) : (
                [...activityEvents].reverse().map((event, index) => (
                  <div
                    key={index}
                    className="flex items-start gap-2 rounded-md border bg-muted/30 px-3 py-2 text-sm"
                  >
                    <History className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                    <div className="min-w-0 flex-1">
                      <p className="text-foreground">{formatEventAction(event.action)}</p>
                      <p className="text-xs text-muted-foreground">
                        {event.at ? format(new Date(event.at), "PPP 'at' p") : "unknown time"}
                        {event.by ? ` \u2014 by ${event.by}` : ""}
                      </p>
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
