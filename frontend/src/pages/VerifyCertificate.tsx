import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import { supabase } from "@/integrations/supabase/client";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { ExternalLink, Loader2, RotateCw, Fingerprint, Download, ScanLine } from "lucide-react";
import PublicLayout from "@/components/shell/PublicLayout";
import DashboardLayout from "@/components/shell/DashboardLayout";
import { EmptyState, KV, KVList, PageContainer, PageHeader, RecordStub, VerdictPlate, type VerdictState } from "@/components/PageParts";
import QrScanner from "@/components/QrScanner";
import { SecuritySummary } from "@/components/SecuritySummary";
import {
  openCertificateFile,
  downloadCertificateFile,
  verifyCertificateIntegrity,
  fetchMyAccess,
  verifyByQrToken,
  QrVerificationResult,
} from "@/lib/certificateAccess";
import { CertificateStatusBadge, IntegrityBadge, BlockchainBadge } from "@/components/CertificateBadges";
import { format } from "date-fns";
import { Search } from "lucide-react";

interface Certificate {
  id: string;
  certificate_name: string;
  student_uid: string;
  file_url: string;
  file_type: string;
  status: string;
  issued_at: string;
  provider_id: string;
}

/** What a UID lookup returns for each role. The server enforces this (authorizeCertificates). */
const LOOKUP_SCOPE: Record<string, { lists: string; empty: string }> = {
  interviewer: {
    lists: "Lists a student’s issued and revoked certificates that have been shared with you.",
    empty: "Only certificates shared with you are listed. To check another one, use its QR code or link.",
  },
  student: {
    lists: "Lists your own issued and revoked certificates. Another student’s UID returns nothing.",
    empty: "Only your own certificates are listed. Check that this is your UID.",
  },
  certificate_provider: {
    lists: "Lists a student’s issued and revoked certificates that you issued.",
    empty: "Only certificates you issued are listed. Check the student UID and try again.",
  },
  student_admin: {
    lists: "Lists all of a student’s issued and revoked certificates.",
    empty: "Check the student UID and try again.",
  },
};

const VerifyCertificate = () => {
  const { toast } = useToast();
  const { user, userRole, loading: authLoading } = useAuth();
  const [loading, setLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [certificates, setCertificates] = useState<Certificate[]>([]);
  const [searched, setSearched] = useState(false);

  const [accessMap, setAccessMap] = useState<Record<string, string[]>>({});
  const [integrityResults, setIntegrityResults] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    if (!user || userRole !== "interviewer") return;
    fetchMyAccess()
      .then((entries) => {
        setAccessMap(Object.fromEntries(entries.map((e) => [e.certificateId, e.permissions])));
      })
      .catch(() => setAccessMap({}));
  }, [user, userRole]);

  const lookupScope = LOOKUP_SCOPE[userRole ?? ""] ?? {
    lists: "Lists only the certificates your account can access.",
    empty: "Check the student UID and try again.",
  };

  const can = (certId: string, permission: string) =>
    userRole !== "interviewer" || (accessMap[certId] || []).includes(permission);

  const [searchParams, setSearchParams] = useSearchParams();
  const qrToken = searchParams.get("token");
  const [qrResult, setQrResult] = useState<QrVerificationResult | null>(null);
  const [qrLoading, setQrLoading] = useState(false);
  const [tokenInput, setTokenInput] = useState("");
  const [scannerOpen, setScannerOpen] = useState(false);

  const tokenFromRaw = (raw: string) => {
    const v = raw.trim();
    try {
      return new URL(v).searchParams.get("token") || v;
    } catch {
      return v;
    }
  };

  const handleScanResult = (raw: string) => {
    const token = tokenFromRaw(raw);
    if (!token) return;
    setTokenInput(token);
    setSearchParams({ token });
  };

  const runVerification = useCallback((token: string) => {
    setQrLoading(true);
    verifyByQrToken(token)
      .then(setQrResult)
      .catch(() => setQrResult({ result: "ERROR" }))
      .finally(() => setQrLoading(false));
  }, []);

  useEffect(() => {
    if (!qrToken) return;
    runVerification(qrToken);
  }, [qrToken, runVerification]);

  const handleTokenSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const raw = tokenInput.trim();
    if (!raw) return;
    setSearchParams({ token: tokenFromRaw(raw) });
  };

  const handleSearch = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!searchQuery.trim()) return;
    setLoading(true);
    setSearched(true);
    try {
      const [issuedRes, revokedRes] = await Promise.all([
        supabase.from("certificates").select("*").eq("student_uid", searchQuery.trim()).eq("status", "issued"),
        supabase.from("certificates").select("*").eq("student_uid", searchQuery.trim()).eq("status", "revoked"),
      ]);
      if (issuedRes.error) throw issuedRes.error;
      if (revokedRes.error) throw revokedRes.error;
      const combined = [...(issuedRes.data || []), ...(revokedRes.data || [])] as Certificate[];
      setCertificates(combined);
      if (combined.length === 0) {
        toast({ title: "No certificates found", description: "No certificates you can access match this student UID" });
      }
    } catch (error: any) {
      toast({ title: "Error", description: getErrorMessage(error, "Certificate search failed"), variant: "destructive" });
    } finally {
      setLoading(false);
    }
  };

  const handleOpen = async (cert: Certificate) => {
    try {
      await openCertificateFile(cert.id);
    } catch (error) {
      toast({ title: "Access denied", description: getErrorMessage(error, "You do not have permission to view this file"), variant: "destructive" });
    }
  };

  const handleDownload = async (cert: Certificate) => {
    const safeName = (cert.certificate_name || "certificate").replace(/[^a-z0-9 _.-]/gi, "_");
    try {
      await downloadCertificateFile(cert.id, `${safeName}.${cert.file_type || "pdf"}`);
    } catch (error) {
      toast({ title: "Access denied", description: getErrorMessage(error, "You do not have permission to download this file"), variant: "destructive" });
    }
  };

  const handleIntegrity = async (cert: Certificate) => {
    setBusyId(cert.id);
    try {
      const { result } = await verifyCertificateIntegrity(cert.id);
      setIntegrityResults((prev) => ({ ...prev, [cert.id]: result }));
      const messages: Record<string, { title: string; description: string; destructive?: boolean }> = {
        MATCH: { title: "Integrity verified", description: "This file still matches the SHA-256 fingerprint recorded when it was issued." },
        MISMATCH: { title: "Integrity mismatch", description: "This file no longer matches the SHA-256 fingerprint recorded when it was issued.", destructive: true },
        FILE_MISSING: { title: "File unavailable", description: "The certificate file could not be read.", destructive: true },
        NO_FINGERPRINT: { title: "No fingerprint on record", description: "This certificate was issued before fingerprinting." },
      };
      const message = messages[result] ?? { title: "Integrity check complete", description: "The check finished but returned an unrecognised result." };
      toast({ title: message.title, description: message.description, variant: message.destructive ? "destructive" : undefined });
    } catch (error) {
      toast({ title: "Access denied", description: getErrorMessage(error, "You do not have permission to verify this certificate"), variant: "destructive" });
    } finally {
      setBusyId(null);
    }
  };

  /** The server's verdict on the scanned or pasted token, with its evidence. */
  const renderVerdict = () => {
    if (!qrToken) return null;
    if (qrLoading) {
      return (
        <div role="status" className="sheet-surface flex items-center justify-center gap-3 p-10 text-muted-foreground">
          <Loader2 className="h-6 w-6 animate-spin text-primary" />
          Checking certificate…
        </div>
      );
    }
    if (!qrResult || qrResult.result === "ERROR") {
      return (
        <VerdictPlate
          state="unknown"
          seed={qrToken}
          code="Not checked"
          title="Verification unavailable"
          description="This certificate could not be checked right now because the verification service could not be reached. This is not a result about the certificate itself."
        >
          <Button variant="outline" disabled={qrLoading} onClick={() => qrToken && runVerification(qrToken)}>
            <RotateCw className="h-4 w-4" /> Try again
          </Button>
        </VerdictPlate>
      );
    }
    if (qrResult.result === "NOT_FOUND" || qrResult.result === "INVALID") {
      return (
        <VerdictPlate
          state="revoked"
          seed={qrToken}
          code="Not verified"
          title="No certificate matches this code"
          description="This code does not match any certificate on SecureCertify. Check that the whole link or token was copied correctly."
        />
      );
    }

    // Only an explicit VALID reads as valid; anything unrecognised is unconfirmed.
    const state: VerdictState =
      qrResult.result === "VALID" ? "valid"
      : qrResult.result === "REVOKED" ? "revoked"
      : qrResult.result === "SUPERSEDED" ? "superseded"
      : qrResult.result === "EXPIRED" ? "expired"
      : qrResult.result === "DRAFT" ? "pending"
      : qrResult.result === "FILE_INTEGRITY_MISMATCH" ? "altered"
      : "unknown";
    const explanation: Record<string, string> = {
      revoked: "This certificate has been revoked by its owner, issuing provider, or an administrator. It is no longer considered valid.",
      superseded: "This certificate has been replaced by a newer version. The original stays on record but is no longer the authoritative document.",
      expired: "This certificate’s validity period has expired. The file and its fingerprint are unchanged: it is a real, intact record whose validity period has ended.",
      valid: "The issuer’s record confirms this certificate is currently valid.",
      pending: "This certificate is still a draft. It has not been issued and should not be relied upon.",
      altered: "The stored certificate file no longer matches the fingerprint recorded at issuance. Do not rely on it until the issuer has investigated.",
      unknown: qrResult.result === "FILE_MISSING"
        ? "The stored certificate file is missing, so it could not be checked. Do not treat it as valid."
        : "The current status of this certificate could not be confirmed. Do not treat it as valid.",
    };
    const replacement = qrResult.validity?.supersededBy;

    return (
      <VerdictPlate
        state={state}
        seed={qrToken}
        code={state === "valid" ? "Verified" : state === "pending" ? "Not issued" : undefined}
        title={qrResult.certificateName ?? "Certificate"}
        description={explanation[state]}
      >
        <KVList>
          <KV label="Student UID" mono>{qrResult.studentUid}</KV>
          {state === "valid" && (
            <KV label="Certificate status">
              <CertificateStatusBadge status={qrResult.certificateStatus || "unknown"} />
            </KV>
          )}
          {state === "valid" && qrResult.issuedAt && <KV label="Issued">{format(new Date(qrResult.issuedAt), "PPP")}</KV>}
          {(state === "valid" || state === "expired") && qrResult.validUntil && (
            <KV label="Valid until">{format(new Date(qrResult.validUntil), "PPP")}</KV>
          )}
          {state === "superseded" && replacement && (
            <KV label="Replaced by">
              <span className="font-semibold">{replacement.certificateName || "Replacement certificate"}</span>
              {replacement.issuedAt && <span className="field-label block">Issued {format(new Date(replacement.issuedAt), "PPP")}</span>}
            </KV>
          )}
          <KV label="SHA-256 integrity">
            <IntegrityBadge result={qrResult.integrity?.result} />
          </KV>
          <KV label="Ledger">
            <BlockchainBadge result={qrResult.blockchain?.result} />
          </KV>
        </KVList>
        {state === "valid" && (
          <p className="field-label mt-3">
            Certificate status is the authoritative result for whether this certificate is currently valid. SHA-256 integrity and the ledger are
            separate supporting checks that confirm the file and its fingerprint have not changed.
          </p>
        )}
      </VerdictPlate>
    );
  };

  if (authLoading) {
    return (
      <div role="status" aria-label="Loading" className="flex min-h-screen items-center justify-center">
        <Loader2 className="h-8 w-8 animate-spin text-primary" />
      </div>
    );
  }

  const tokenStation = (
    <section aria-labelledby="scan-title" className="sheet-surface p-5 sm:p-7">
      <h2 id="scan-title" className="text-lg font-bold">
        {qrToken ? "Check another certificate" : "Scan or paste"}
      </h2>
      <p className="field-label mt-1">Scan the QR code on a certificate, or paste its verification link or token.</p>
      <Button type="button" size="lg" className="mt-4 w-full" onClick={() => setScannerOpen(true)}>
        <ScanLine className="h-5 w-5" /> Scan QR code
      </Button>
      <form onSubmit={handleTokenSubmit} className="mt-4 space-y-2">
        <Label htmlFor="tokenInput">Verification link or token</Label>
        <div className="flex flex-col gap-2 sm:flex-row">
          <Input id="tokenInput" value={tokenInput} onChange={(e) => setTokenInput(e.target.value)} placeholder="Paste the scanned link or token" autoComplete="off" spellCheck={false} />
          <Button type="submit" variant="outline" size="lg" disabled={qrLoading}>
            Verify
          </Button>
        </div>
      </form>
    </section>
  );

  const securityNote = qrResult?.security?.signed && qrToken ? <SecuritySummary security={qrResult.security} /> : null;

  if (!user) {
    return (
      <PublicLayout>
        <PageContainer className="max-w-3xl space-y-5">
          <PageHeader title="Verify a certificate" description="No account needed." />
          {renderVerdict()}
          {securityNote}
          {tokenStation}
          <p className="field-label">
            Verification confirms the certificate record, its SHA-256 integrity (a digital fingerprint of the file, so any edit to it can be
            detected) and its ledger anchor (that same fingerprint recorded on a tamper-evident ledger). Viewing the certificate file itself
            requires an authorized account.
          </p>
          <QrScanner open={scannerOpen} onOpenChange={setScannerOpen} onResult={handleScanResult} description="Point your camera at the QR code on the certificate. No account required." />
        </PageContainer>
      </PublicLayout>
    );
  }

  return (
    <DashboardLayout>
      <PageContainer>
        <PageHeader title="Verify a certificate" description="Check one by its QR code or link, or look up a student’s certificates by UID." />
        {qrToken && (
          <div className="mb-5 space-y-3">
            {renderVerdict()}
            {securityNote}
          </div>
        )}
        <div className="grid items-start gap-5 lg:grid-cols-2">
          {tokenStation}
          <section aria-labelledby="uid-title" className="sheet-surface p-5 sm:p-7">
            <h2 id="uid-title" className="text-lg font-bold">
              Look up a student
            </h2>
            <p className="field-label mt-1">{lookupScope.lists}</p>
            <form onSubmit={handleSearch} className="mt-4 space-y-2">
              <Label htmlFor="searchQuery">Student UID</Label>
              <div className="flex flex-col gap-2 sm:flex-row">
                <Input id="searchQuery" value={searchQuery} onChange={(e) => setSearchQuery(e.target.value)} placeholder="Enter student unique identifier" required autoComplete="off" className="font-mono" />
                <Button type="submit" size="lg" disabled={loading}>
                  {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
                  {loading ? "Searching…" : "Search"}
                </Button>
              </div>
            </form>
          </section>
        </div>

        {searched && !loading && (
          <section aria-labelledby="results-title" className="mt-8">
            <h2 id="results-title" className="mb-3 text-xl font-bold">
              {certificates.length} certificate{certificates.length !== 1 ? "s" : ""} found
            </h2>
            {certificates.length === 0 ? (
              <EmptyState icon={Search} title="No certificates found for this student" description={lookupScope.empty} />
            ) : (
              <ul className="space-y-2">
                {certificates.map((cert) => {
                  const isRevoked = cert.status === "revoked";
                  return (
                    <li key={cert.id} className="sheet-surface flex overflow-hidden">
                      <RecordStub seed={cert.id} tone={isRevoked ? "revoked" : "valid"} className="w-16 sm:w-20" />
                      <div className="flex min-w-0 flex-1 flex-col gap-3 p-4 md:flex-row md:items-center md:justify-between">
                        <div className="min-w-0 space-y-1">
                          <p className="break-words font-bold">{cert.certificate_name}</p>
                          <p className="field-label">
                            Student {cert.student_uid}, issued {cert.issued_at ? new Date(cert.issued_at).toLocaleDateString() : "date not recorded"},{" "}
                            {(cert.file_type || "").toUpperCase()} file
                          </p>
                          <div className="flex flex-wrap gap-2">
                            <CertificateStatusBadge status={cert.status} />
                            {integrityResults[cert.id] && <IntegrityBadge result={integrityResults[cert.id]} />}
                          </div>
                        </div>
                        <div className="flex flex-wrap gap-2">
                          {can(cert.id, "view") && (
                            <Button variant="outline" size="sm" onClick={() => handleOpen(cert)}>
                              <ExternalLink className="h-4 w-4" /> View
                            </Button>
                          )}
                          {can(cert.id, "verify") && (
                            <Button variant="outline" size="sm" disabled={busyId === cert.id} onClick={() => handleIntegrity(cert)}>
                              {busyId === cert.id ? <Loader2 className="h-4 w-4 animate-spin" /> : <Fingerprint className="h-4 w-4" />}
                              {busyId === cert.id ? "Checking…" : "Verify integrity"}
                            </Button>
                          )}
                          {can(cert.id, "download") && !(userRole === "interviewer" && cert.status === "revoked") && (
                            <Button variant="outline" size="sm" onClick={() => handleDownload(cert)}>
                              <Download className="h-4 w-4" /> Download
                            </Button>
                          )}
                        </div>
                      </div>
                    </li>
                  );
                })}
              </ul>
            )}
          </section>
        )}
        <QrScanner open={scannerOpen} onOpenChange={setScannerOpen} onResult={handleScanResult} />
      </PageContainer>
    </DashboardLayout>
  );
};

export default VerifyCertificate;
