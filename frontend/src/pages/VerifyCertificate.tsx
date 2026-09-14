import { useCallback, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { supabase } from "@/integrations/supabase/client";
import { useAuth } from "@/contexts/AuthContext";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { Search, Shield, CheckCircle2, ExternalLink, XCircle, HelpCircle, Ban, Loader2, QrCode, AlertTriangle, RotateCw, Fingerprint, Download, Replace, ScanLine } from "lucide-react";
import DashboardLayout from "@/components/DashboardLayout";
import { PageContainer, EmptyState, TermHint } from "@/components/PageParts";
import PublicLayout from "@/components/PublicLayout";
import QrScanner from "@/components/QrScanner";
import { Badge } from "@/components/ui/badge";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import {
  openCertificateFile,
  downloadCertificateFile,
  verifyCertificateIntegrity,
  fetchMyAccess,
  verifyByQrToken,
  QrVerificationResult,
} from "@/lib/certificateAccess";
import {
  CertificateStatusBadge,
  IntegrityBadge,
  BlockchainBadge,
  ValidityBadge,
} from "@/components/CertificateBadges";
import { format } from "date-fns";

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

const VerifyCertificate = () => {
  const { toast } = useToast();
  const { user, userRole, loading: authLoading } = useAuth();
  const [loading, setLoading] = useState(false);
  const [searchQuery, setSearchQuery] = useState("");
  const [certificates, setCertificates] = useState<Certificate[]>([]);
  const [searched, setSearched] = useState(false);

  // Which actions this interviewer actually holds on each certificate, so the
  // card offers exactly those. Presentation only - the server re-checks every
  // action, so an empty or tampered map can never grant access.
  const [accessMap, setAccessMap] = useState<Record<string, string[]>>({});
  const [integrityResults, setIntegrityResults] = useState<Record<string, string>>({});
  const [busyId, setBusyId] = useState<string | null>(null);

  useEffect(() => {
    if (!user || userRole !== "interviewer") return;
    fetchMyAccess()
      .then((entries) => {
        setAccessMap(Object.fromEntries(entries.map((e) => [e.certificateId, e.permissions])));
      })
      // Fail closed: if the map cannot be loaded the page still renders, but
      // an interviewer is offered no per-certificate actions rather than
      // buttons that would only 403. Owners/providers/admins are unaffected.
      .catch(() => setAccessMap({}));
  }, [user, userRole]);

  // Non-interviewers (owner, issuing provider, admin) are authorized by
  // ownership rather than grants, so their controls are left as they were.
  const can = (certId: string, permission: string) =>
    userRole !== "interviewer" || (accessMap[certId] || []).includes(permission);

  const [searchParams, setSearchParams] = useSearchParams();
  const qrToken = searchParams.get("token");
  const [qrResult, setQrResult] = useState<QrVerificationResult | null>(null);
  const [qrLoading, setQrLoading] = useState(false);
  const [tokenInput, setTokenInput] = useState("");
  const [scannerOpen, setScannerOpen] = useState(false);

  // A scanned QR (or a pasted link) may be a full verification URL or a bare
  // token; pull the token out of either form.
  const tokenFromRaw = (raw: string) => {
    const v = raw.trim();
    try {
      return new URL(v).searchParams.get("token") || v;
    } catch {
      return v;
    }
  };

  // A successful scan drives the same verification path as pasting a token.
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
      // A thrown fetch here means the lookup never completed (server down,
      // offline). That is NOT the same as "this certificate does not exist",
      // and must not be reported as such.
      .catch(() => setQrResult({ result: "ERROR" }))
      .finally(() => setQrLoading(false));
  }, []);

  useEffect(() => {
    if (!qrToken) return;
    runVerification(qrToken);
  }, [qrToken, runVerification]);

  // Accepts either a bare verification token or a full scanned QR URL, so an
  // anonymous verifier can paste whatever their scanner produced.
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
      // Two queries (issued + revoked) rather than a single broadened
      // filter: the server's public-verify-lookup allowlist recognizes an
      // exact student_uid + status('issued'|'revoked') eq-filter shape —
      // see backend/authorize.cjs — so this stays within that existing,
      // already-safe pattern instead of changing the filter shape itself.
      // A revoked certificate must still be found here (and shown as
      // revoked), not silently disappear from search results.
      const [issuedRes, revokedRes] = await Promise.all([
        supabase.from("certificates").select("*").eq("student_uid", searchQuery.trim()).eq("status", "issued"),
        supabase.from("certificates").select("*").eq("student_uid", searchQuery.trim()).eq("status", "revoked"),
      ]);

      if (issuedRes.error) throw issuedRes.error;
      if (revokedRes.error) throw revokedRes.error;

      const combined = [...(issuedRes.data || []), ...(revokedRes.data || [])];
      setCertificates(combined);

      if (combined.length === 0) {
        toast({
          title: "No certificates found",
          description: "No certificates found for this student UID",
        });
      }
    } catch (error: any) {
      toast({
        title: "Error",
        description: getErrorMessage(error, "Certificate search failed"),
        variant: "destructive",
      });
    } finally {
      setLoading(false);
    }
  };

  const renderQrResultCard = () => {
    if (!qrToken) return null;

    if (qrLoading) {
      return (
        <Card className="max-w-4xl mx-auto mb-6">
          <CardContent className="pt-6 text-center text-muted-foreground">
            Checking certificate...
          </CardContent>
        </Card>
      );
    }

    // The lookup itself failed. Deliberately worded so it is never mistaken
    // for a verdict about the certificate.
    if (!qrResult || qrResult.result === "ERROR") {
      return (
        <Card className="max-w-4xl mx-auto mb-6">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <AlertTriangle className="h-5 w-5 text-muted-foreground" />
              Verification unavailable
            </CardTitle>
            <CardDescription>
              This certificate could not be checked right now &mdash; the verification service
              could not be reached. This is <span className="font-medium">not</span> a result
              about the certificate itself.
            </CardDescription>
          </CardHeader>
          <CardContent>
            <Button
              variant="outline"
              size="sm"
              disabled={qrLoading}
              onClick={() => qrToken && runVerification(qrToken)}
            >
              <RotateCw className="h-4 w-4 mr-2" />
              Try again
            </Button>
          </CardContent>
        </Card>
      );
    }

    if (qrResult.result === "NOT_FOUND" || qrResult.result === "INVALID") {
      return (
        <Card className="max-w-4xl mx-auto mb-6 border-destructive/50">
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-destructive">
              <XCircle className="h-5 w-5" />
              Not Verified
            </CardTitle>
            <CardDescription>
              This code does not match any certificate on SecureCertify. Check that the whole
              link or token was copied correctly.
            </CardDescription>
          </CardHeader>
        </Card>
      );
    }

    const integrity = qrResult.integrity;
    const blockchain = qrResult.blockchain;

    if (qrResult.result === "REVOKED") {
      return (
        <Card className="max-w-4xl mx-auto mb-6 border-destructive/50">
          <CardHeader>
            <div className="flex items-start justify-between">
              <div className="flex-1">
                <CardTitle className="flex items-center gap-2 text-lg text-destructive">
                  <Ban className="h-5 w-5 shrink-0" />
                  <span className="break-words">{qrResult.certificateName}</span>
                </CardTitle>
                <CardDescription className="mt-2">
                  Student UID: {qrResult.studentUid}
                </CardDescription>
              </div>
              <Badge variant="destructive">Revoked</Badge>
            </div>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              <p className="text-sm text-muted-foreground">
                This certificate has been revoked by its owner, issuing provider, or an
                administrator. It is no longer considered valid, even though the checks below
                are unchanged.
              </p>
              <div className="flex items-center justify-between text-sm pt-2">
                <span className="text-muted-foreground">SHA-256 Integrity:</span>
                <IntegrityBadge result={integrity?.result} />
              </div>
              <div className="flex items-center justify-between text-sm">
                <span className="text-muted-foreground">Blockchain Anchor:</span>
                <BlockchainBadge result={blockchain?.result} />
              </div>
              <p className="text-xs text-muted-foreground border-t mt-1 pt-2">
                SHA-256 integrity and the blockchain anchor are supporting checks that confirm the
                file and its recorded fingerprint have not changed — they are unaffected by
                revocation, which is why they can still show a clean result above even though this
                certificate is no longer valid.
              </p>
            </div>
          </CardContent>
        </Card>
      );
    }

    if (qrResult.result === "SUPERSEDED") {
      return (
        <Card className="max-w-4xl mx-auto mb-6 border-secondary/50">
          <CardHeader>
            <div className="flex items-start justify-between">
              <div className="flex-1">
                <CardTitle className="flex items-center gap-2 text-lg">
                  <Replace className="h-5 w-5 shrink-0 text-secondary-foreground" />
                  <span className="break-words">{qrResult.certificateName}</span>
                </CardTitle>
                <CardDescription className="mt-2">
                  Student UID: {qrResult.studentUid}
                </CardDescription>
              </div>
              <ValidityBadge result="SUPERSEDED" />
            </div>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              <p className="text-sm text-muted-foreground">
                This certificate has been replaced by a newer version. The original stays on record
                but is no longer the authoritative document &mdash; the replacement is.
              </p>

              {qrResult.validity?.supersededBy && (
                <div className="rounded-md border bg-muted/30 px-3 py-2 text-sm space-y-1">
                  <p className="font-medium text-foreground break-words">
                    {qrResult.validity.supersededBy.certificateName || "Replacement certificate"}
                  </p>
                  {qrResult.validity.supersededBy.issuedAt && (
                    <p className="text-xs text-muted-foreground">
                      Issued {format(new Date(qrResult.validity.supersededBy.issuedAt), "PPP")}
                    </p>
                  )}
                </div>
              )}

              <div className="flex items-center justify-between text-sm pt-2">
                <span className="text-muted-foreground">SHA-256 Integrity:</span>
                <IntegrityBadge result={integrity?.result} />
              </div>
              <div className="flex items-center justify-between text-sm">
                <span className="text-muted-foreground">Blockchain Anchor:</span>
                <BlockchainBadge result={blockchain?.result} />
              </div>
              <p className="text-xs text-muted-foreground border-t mt-1 pt-2">
                SHA-256 integrity and the blockchain anchor are supporting checks that confirm the
                file and its recorded fingerprint have not changed &mdash; they can still show a
                clean result even though this certificate is no longer the current one.
              </p>
            </div>
          </CardContent>
        </Card>
      );
    }

    if (qrResult.result === "EXPIRED") {
      return (
        <Card className="max-w-4xl mx-auto mb-6 border-warning/50">
          <CardHeader>
            <div className="flex items-start justify-between">
              <div className="flex-1">
                <CardTitle className="flex items-center gap-2 text-lg">
                  <AlertTriangle className="h-5 w-5 shrink-0 text-warning" />
                  <span className="break-words">{qrResult.certificateName}</span>
                </CardTitle>
                <CardDescription className="mt-2">
                  Student UID: {qrResult.studentUid}
                </CardDescription>
              </div>
              <ValidityBadge result="EXPIRED" />
            </div>
          </CardHeader>
          <CardContent>
            <div className="space-y-2">
              <p className="text-sm text-muted-foreground">
                This certificate&apos;s validity period has expired. The file and its fingerprint
                are unchanged &mdash; it is a real, intact record whose validity period has ended,
                not a withdrawn or failed one.
              </p>

              {qrResult.validUntil && (
                <div className="flex items-center justify-between text-sm pt-2">
                  <span className="text-muted-foreground">Valid until:</span>
                  <span className="font-medium text-warning">
                    {format(new Date(qrResult.validUntil), "PPP")}
                  </span>
                </div>
              )}

              <div className="flex items-center justify-between text-sm pt-2">
                <span className="text-muted-foreground">SHA-256 Integrity:</span>
                <IntegrityBadge result={integrity?.result} />
              </div>
              <div className="flex items-center justify-between text-sm">
                <span className="text-muted-foreground">Blockchain Anchor:</span>
                <BlockchainBadge result={blockchain?.result} />
              </div>
            </div>
          </CardContent>
        </Card>
      );
    }

    return (
      <Card className="max-w-4xl mx-auto mb-6 border-success/40">
        <CardHeader>
          <div className="flex items-start justify-between">
            <div className="flex-1">
              <CardTitle className="flex items-center gap-2 text-lg">
                <CheckCircle2 className="h-5 w-5 shrink-0 text-success" />
                <span className="break-words">{qrResult.certificateName}</span>
              </CardTitle>
              <CardDescription className="mt-2">
                Student UID: {qrResult.studentUid}
              </CardDescription>
            </div>
            <Badge variant="success">Verified</Badge>
          </div>
        </CardHeader>
        <CardContent>
          <div className="space-y-2">
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">Certificate Status:</span>
              <CertificateStatusBadge status={qrResult.certificateStatus || "unknown"} />
            </div>
            {qrResult.issuedAt && (
              <div className="flex items-center justify-between text-sm">
                <span className="text-muted-foreground">Issued:</span>
                <span>{format(new Date(qrResult.issuedAt), "PPP")}</span>
              </div>
            )}
            {qrResult.validUntil && (
              <div className="flex items-center justify-between text-sm">
                <span className="text-muted-foreground">Valid until:</span>
                <span>{format(new Date(qrResult.validUntil), "PPP")}</span>
              </div>
            )}
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">SHA-256 Integrity:</span>
              <IntegrityBadge result={integrity?.result} />
            </div>
            <div className="flex items-center justify-between text-sm">
              <span className="text-muted-foreground">Blockchain Anchor:</span>
              <BlockchainBadge result={blockchain?.result} />
            </div>
            <p className="text-xs text-muted-foreground border-t mt-1 pt-2">
              <span className="font-medium text-foreground">Certificate Status</span> is the
              authoritative result for whether this certificate is currently valid. SHA-256
              integrity and the blockchain anchor are separate supporting checks that confirm the
              file and its fingerprint have not changed.
            </p>
            <p className="text-xs text-muted-foreground flex items-center gap-1">
              <HelpCircle className="h-3 w-3" />
              Viewing or downloading the actual file requires an authorized account.
            </p>
          </div>
        </CardContent>
      </Card>
    );
  };

  // Wait for auth to settle before choosing a shell, otherwise a signed-in user
  // briefly flashes the anonymous public layout on load.
  if (authLoading) {
    return (
      <div className="min-h-screen flex items-center justify-center">
        <Loader2 className="h-8 w-8 animate-spin text-primary" />
      </div>
    );
  }

  // Public mode — no session. Token-based verification only: the manual UID
  // search below calls an authenticated endpoint, so offering it here would
  // present a search box that always fails.
  if (!user) {
    return (
      <PublicLayout>
        <div className="container max-w-4xl mx-auto p-4 md:p-8 space-y-6">
          {renderQrResultCard()}

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2">
                <QrCode className="h-5 w-5" />
                Verify a Certificate
              </CardTitle>
              <CardDescription>
                Scan the QR code on a certificate, or paste its verification link or token
                below. No account required.
              </CardDescription>
            </CardHeader>
            <CardContent>
              <Button
                type="button"
                className="w-full mb-4"
                onClick={() => setScannerOpen(true)}
              >
                <ScanLine className="h-4 w-4 mr-2" />
                Scan QR code
              </Button>

              <div className="relative mb-4">
                <div className="absolute inset-0 flex items-center">
                  <span className="w-full border-t" />
                </div>
                <div className="relative flex justify-center text-xs uppercase">
                  <span className="bg-card px-2 text-muted-foreground">or paste a link</span>
                </div>
              </div>

              <form onSubmit={handleTokenSubmit} className="space-y-2">
                <Label htmlFor="tokenInput">Verification link or token</Label>
                <div className="flex flex-col sm:flex-row gap-2">
                  <Input
                    id="tokenInput"
                    value={tokenInput}
                    onChange={(e) => setTokenInput(e.target.value)}
                    placeholder="Paste the scanned link or token"
                  />
                  <Button type="submit" variant="outline" disabled={qrLoading}>
                    <Search className="h-4 w-4 mr-2" />
                    Verify
                  </Button>
                </div>
              </form>
              <p className="text-xs text-muted-foreground mt-4 flex items-start gap-1">
                <HelpCircle className="h-3 w-3 mt-0.5 shrink-0" />
                <span>
                  Verification confirms the certificate record, its SHA-256 integrity (a digital
                  fingerprint of the file, so any edit to it can be detected) and its blockchain
                  anchor (that same fingerprint recorded on a tamper-evident public ledger).
                  Viewing the certificate file itself requires an authorized account.
                </span>
              </p>
            </CardContent>
          </Card>
        </div>

        <QrScanner
          open={scannerOpen}
          onOpenChange={setScannerOpen}
          onResult={handleScanResult}
          description="Point your camera at the QR code on the certificate. No account required."
        />
      </PublicLayout>
    );
  }

  return (
    <DashboardLayout>
      <PageContainer>
        {renderQrResultCard()}
        <Card className="max-w-4xl mx-auto">
          <CardHeader>
            <CardTitle className="flex items-center gap-2">
              <Shield className="h-5 w-5" />
              Verify Certificate
            </CardTitle>
            <CardDescription>
              Search for and verify a student's certificates by their UID
            </CardDescription>
          </CardHeader>
          <CardContent>
            <div className="mb-6">
              <Button type="button" variant="secondary" onClick={() => setScannerOpen(true)}>
                <ScanLine className="h-4 w-4 mr-2" />
                Scan QR code
              </Button>
              <p className="text-xs text-muted-foreground mt-2">
                Scan a certificate's QR code to verify it instantly, or search by Student UID below.
              </p>
            </div>

            <form onSubmit={handleSearch} className="space-y-6">
              <div className="space-y-2">
                <Label htmlFor="searchQuery">Student UID</Label>
                <div className="flex gap-2">
                  <Input
                    id="searchQuery"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Enter student unique identifier"
                    required
                  />
                  <Button type="submit" disabled={loading}>
                    <Search className="h-4 w-4 mr-2" />
                    {loading ? "Searching..." : "Search"}
                  </Button>
                </div>
              </div>
            </form>

            {searched && (
              <div className="mt-8 space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="text-lg font-semibold">Search Results</h3>
                  <Badge variant="outline">
                    {certificates.length} certificate{certificates.length !== 1 ? 's' : ''} found
                  </Badge>
                </div>

                {certificates.length === 0 ? (
                  <EmptyState
                    icon={Shield}
                    title="No certificates found for this student"
                    description="Check the student UID and try again."
                  />
                ) : (
                  certificates.map((cert) => {
                    const isRevoked = cert.status === "revoked";
                    return (
                    <Card key={cert.id} className={isRevoked ? "border-destructive/50" : "border-success/40"}>
                      <CardHeader>
                        <div className="flex items-start justify-between">
                          <div className="flex-1">
                            <CardTitle className="flex items-center gap-2 text-lg">
                              {isRevoked ? (
                                <Ban className="h-5 w-5 text-destructive" />
                              ) : (
                                <CheckCircle2 className="h-5 w-5 text-success" />
                              )}
                              {cert.certificate_name}
                            </CardTitle>
                            <CardDescription className="mt-2">
                              Student UID: {cert.student_uid}
                            </CardDescription>
                          </div>
                          <CertificateStatusBadge status={cert.status} />
                        </div>
                      </CardHeader>
                      <CardContent>
                        <div className="space-y-2">
                          <div className="flex items-center justify-between text-sm">
                            <span className="text-muted-foreground">Issued:</span>
                            <span>
                              {cert.issued_at
                                ? new Date(cert.issued_at).toLocaleDateString()
                                : "Not recorded"}
                            </span>
                          </div>
                          <div className="flex items-center justify-between text-sm">
                            <span className="text-muted-foreground">File Type:</span>
                            <span>{cert.file_type.toUpperCase()}</span>
                          </div>
                          {integrityResults[cert.id] && (
                            <div className="flex items-center justify-between text-sm">
                              <span className="text-muted-foreground">File integrity:</span>
                              <IntegrityBadge result={integrityResults[cert.id]} />
                            </div>
                          )}

                          {/* Compact icon row — the same View/Verify/Download
                              pattern used on My Certificates, not three
                              stacked full-width buttons. */}
                          <div className="flex gap-2 mt-4">
                            {can(cert.id, "view") && (
                              <Button
                                variant="outline"
                                className="min-w-0 flex-1"
                                onClick={async () => {
                                  try {
                                    await openCertificateFile(cert.id);
                                  } catch (error: any) {
                                    toast({
                                      title: "Access denied",
                                      description: getErrorMessage(error, "You do not have permission to view this file"),
                                      variant: "destructive",
                                    });
                                  }
                                }}
                              >
                                <ExternalLink className="mr-2 h-4 w-4 shrink-0" />
                                <span className="truncate">View</span>
                              </Button>
                            )}

                            {can(cert.id, "verify") && (
                              <Tooltip>
                                <TooltipTrigger asChild>
                              <Button
                                variant="outline"
                                size="icon"
                                className="shrink-0"
                                aria-label="Verify integrity"
                                disabled={busyId === cert.id}
                                onClick={async () => {
                                  setBusyId(cert.id);
                                  try {
                                    const { result } = await verifyCertificateIntegrity(cert.id);
                                    setIntegrityResults((prev) => ({ ...prev, [cert.id]: result }));

                                    // Same wording as the identical action on the Certificates
                                    // page (handleCheckIntegrity) — the authoritative SHA-256
                                    // comparison result, never a fabricated success. Without
                                    // this, a fully working check only changed a small badge
                                    // in the card and gave no confirmation that anything
                                    // happened.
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
                                      title: "Access denied",
                                      description: getErrorMessage(error, "You do not have permission to verify this certificate"),
                                      variant: "destructive",
                                    });
                                  } finally {
                                    setBusyId(null);
                                  }
                                }}
                              >
                                {busyId === cert.id ? (
                                  <Loader2 className="h-4 w-4 animate-spin" />
                                ) : (
                                  <Fingerprint className="h-4 w-4" />
                                )}
                              </Button>
                                </TooltipTrigger>
                                <TooltipContent>
                                  {busyId === cert.id ? "Checking..." : "Verify integrity"}
                                </TooltipContent>
                              </Tooltip>
                            )}

                            {can(cert.id, "download") && (
                              <Tooltip>
                                <TooltipTrigger asChild>
                              <Button
                                variant="outline"
                                size="icon"
                                className="shrink-0"
                                aria-label="Download"
                                onClick={async () => {
                                  const safeName = (cert.certificate_name || "certificate").replace(/[^a-z0-9 _.-]/gi, "_");
                                  try {
                                    await downloadCertificateFile(cert.id, `${safeName}.${cert.file_type || "pdf"}`);
                                  } catch (error) {
                                    toast({
                                      title: "Access denied",
                                      description: getErrorMessage(error, "You do not have permission to download this file"),
                                      variant: "destructive",
                                    });
                                  }
                                }}
                              >
                                <Download className="h-4 w-4" />
                              </Button>
                                </TooltipTrigger>
                                <TooltipContent>Download</TooltipContent>
                              </Tooltip>
                            )}
                          </div>
                        </div>
                      </CardContent>
                    </Card>
                    );
                  })
                )}
              </div>
            )}
          </CardContent>
        </Card>

        <QrScanner
          open={scannerOpen}
          onOpenChange={setScannerOpen}
          onResult={handleScanResult}
        />
      </PageContainer>
    </DashboardLayout>
  );
};

export default VerifyCertificate;
