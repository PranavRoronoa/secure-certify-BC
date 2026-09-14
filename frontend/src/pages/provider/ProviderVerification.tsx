import { useState } from "react";
import ProviderLayout from "@/components/provider/ProviderLayout";
import { PageContainer, PageHeader, LoadingState, SoftSection, TermHint } from "@/components/PageParts";
import { useProviderCertificates } from "@/hooks/useProviderCertificates";
import { verifyByQrToken, verifyCertificateIntegrity, verifyCertificateOnBlockchain, QrVerificationResult } from "@/lib/certificateAccess";
import {
  ValidityStatusBadge,
  IntegrityStatusBadge,
  LedgerStatusBadge,
} from "@/utils/certificateStatus";
import { formatDateTime } from "@/utils/certificateFormatters";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { Search, QrCode, ShieldCheck, CheckCircle2, XCircle, ScanLine } from "lucide-react";
import QrScanner from "@/components/QrScanner";

interface VerifiedCertificateRow {
  id: string;
  certificateName: string;
  integrity: { result: string } | null;
  ledger: { result: string } | null;
  verifiedAt: string;
}

const ProviderVerification = () => {
  const { toast } = useToast();
  const [token, setToken] = useState("");
  const [qr, setQr] = useState<QrVerificationResult | null>(null);
  const [qrBusy, setQrBusy] = useState(false);
  const [qrError, setQrError] = useState<string | null>(null);
  const [rows, setRows] = useState<Record<string, VerifiedCertificateRow>>({});
  const [checkingId, setCheckingId] = useState<string | null>(null);
  const [scannerOpen, setScannerOpen] = useState(false);

  const { data: list, isLoading } = useProviderCertificates({ perPage: 100 });

  // A scanned QR may be a full verification URL or a bare token.
  const tokenFromRaw = (raw: string) => {
    const v = raw.trim();
    try {
      return new URL(v).searchParams.get("token") || v;
    } catch {
      return v;
    }
  };

  const handleScanResult = (raw: string) => {
    const t = tokenFromRaw(raw);
    if (!t) return;
    setToken(t);
    lookUpQr(t);
  };

  const lookUpQr = async (raw?: string) => {
    const value = (raw ?? token).trim();
    if (!value) return;
    setQrBusy(true);
    setQrError(null);
    setQr(null);
    try {
      const result = await verifyByQrToken(value);
      if (result.result === "NOT_FOUND" || result.result === "INVALID") {
        setQrError("That QR reference is not recognized by the platform.");
      } else {
        setQr(result);
      }
    } catch (err) {
      setQrError(getErrorMessage(err, "Verification failed"));
    } finally {
      setQrBusy(false);
    }
  };

  const fullCheck = async (certId: string, certificateName: string) => {
    setCheckingId(certId);
    try {
      const [integrity, ledger] = await Promise.all([
        verifyCertificateIntegrity(certId),
        verifyCertificateOnBlockchain(certId),
      ]);
      setRows((prev) => ({
        ...prev,
        [certId]: {
          id: certId,
          certificateName,
          integrity: { result: integrity.result },
          ledger: { result: ledger.result },
          verifiedAt: new Date().toISOString(),
        },
      }));
      toast({
        title: "Checked " + certificateName,
        description:
          integrity.result === "MATCH"
            ? "The current file matches its recorded fingerprint."
            : integrity.result === "MISMATCH"
              ? "The current file no longer matches its fingerprint."
              : `Integrity verdict: ${integrity.result}.`,
        variant: integrity.result === "MATCH" ? "default" : "destructive",
      });
    } catch (err) {
      toast({ title: "Could not check", description: getErrorMessage(err), variant: "destructive" });
    } finally {
      setCheckingId(null);
    }
  };

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title="Verification"
          description="Verify a certificate by its public QR reference, or run a full server-side integrity and ledger check on any certificate you have issued."
        />

        <SoftSection className="mb-6">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-muted-foreground">
            <QrCode className="h-4 w-4" /> QR reference lookup
          </h3>
          <div className="flex gap-2">
            <Button variant="secondary" onClick={() => setScannerOpen(true)}>
              <ScanLine className="mr-2 h-4 w-4" /> Scan
            </Button>
            <Input
              placeholder="Scan or paste a QR verification code…"
              value={token}
              onChange={(e) => setToken(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") lookUpQr(); }}
            />
            <Button onClick={() => lookUpQr()} disabled={qrBusy || !token.trim()}>
              <Search className="mr-2 h-4 w-4" /> {qrBusy ? "Checking..." : "Verify"}
            </Button>
          </div>

          {qrError && (
            <p className="mt-3 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive">{qrError}</p>
          )}
          {qr && (
            <div className="mt-4 grid gap-4 md:grid-cols-2">
              <Card>
                <CardHeader>
                  <CardTitle className="flex items-center gap-2 text-base">
                    {qr.result === "VALID"
                      ? <><CheckCircle2 className="h-5 w-5 text-success" /> Valid certificate</>
                      : <><XCircle className="h-5 w-5 text-destructive" /> {qr.result}</>}
                  </CardTitle>
                  <CardDescription>{qr.certificateName || "Certificate"}</CardDescription>
                </CardHeader>
                <CardContent className="space-y-1 text-sm">
                  <p><span className="text-muted-foreground">Student UID:</span> {qr.studentUid || "—"}</p>
                  <p><span className="text-muted-foreground">Issued:</span> {qr.issuedAt ? formatDateTime(qr.issuedAt) : "—"}</p>
                  {qr.validity && qr.validity.result && (
                    <div className="flex items-center gap-2"><span className="text-muted-foreground">Validity:</span><ValidityStatusBadge result={qr.validity.result} /></div>
                  )}
                </CardContent>
              </Card>
              <Card>
                <CardHeader>
                  <CardTitle className="text-base">Public verification summary</CardTitle>
                  <CardDescription>
                    What anyone scanning the QR code sees — public information only.
                  </CardDescription>
                </CardHeader>
                <CardContent className="space-y-2 text-sm">
                  {qr.integrity && qr.integrity.result && (
                    <div className="flex items-center gap-2"><span className="text-muted-foreground">File integrity:</span><IntegrityStatusBadge result={qr.integrity.result} /></div>
                  )}
                  {qr.blockchain && qr.blockchain.result && (
                    <>
                      <div className="flex items-center gap-2"><span className="text-muted-foreground">Ledger:</span><LedgerStatusBadge result={qr.blockchain.result} /></div>
                      {qr.blockchain.anchoredAt && <p className="text-xs text-muted-foreground">Anchored {formatDateTime(qr.blockchain.anchoredAt)}</p>}
                    </>
                  )}
                </CardContent>
              </Card>
            </div>
          )}
        </SoftSection>

        <SoftSection>
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-muted-foreground">
            <ShieldCheck className="h-4 w-4" /> Full check — your certificates
          </h3>
          {isLoading && <LoadingState label="Loading your certificates..." />}
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b border-border/40 text-left text-xs text-muted-foreground">
                  <th className="py-2 pr-4">Certificate</th>
                  <th className="py-2 pr-4">Integrity</th>
                  <th className="py-2 pr-4">Ledger</th>
                  <th className="py-2 pr-4">Last checked</th>
                  <th className="py-2" />
                </tr>
              </thead>
              <tbody>
                {(list?.rows || []).slice(0, 50).map((row) => {
                  const checkedRow = rows[row.id];
                  return (
                    <tr key={row.id} className="border-b border-border/40 last:border-0">
                      <td className="py-2 pr-4 font-medium">{row.certificateName}</td>
                      <td className="py-2 pr-4">
                        {checkedRow ? <IntegrityStatusBadge result={checkedRow.integrity?.result} /> : <span className="text-muted-foreground">Not checked</span>}
                      </td>
                      <td className="py-2 pr-4">
                        {checkedRow ? <LedgerStatusBadge result={checkedRow.ledger?.result} /> : <span className="text-muted-foreground">Not checked</span>}
                      </td>
                      <td className="py-2 pr-4 text-muted-foreground">
                        {checkedRow ? formatDateTime(checkedRow.verifiedAt) : "—"}
                      </td>
                      <td className="py-2">
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() => fullCheck(row.id, row.certificateName)}
                          disabled={checkingId === row.id || row.integrity.result === "FILE_MISSING"}
                        >
                          {checkingId === row.id ? "Checking..." : "Check now"}
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <TermHint className="mt-3">
            The "full check" recomputes the SHA-256 of the stored file and compares it with the
            recorded fingerprint and the ledger anchor — all on the server.
          </TermHint>
        </SoftSection>

        <QrScanner
          open={scannerOpen}
          onOpenChange={setScannerOpen}
          onResult={handleScanResult}
          description="Point your camera at the QR code on the certificate."
        />
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderVerification;