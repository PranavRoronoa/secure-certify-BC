import { useState } from "react";
import ProviderLayout from "@/components/shell/ProviderLayout";
import { EmptyState, KV, KVList, LoadingState, PageContainer, PageHeader, Panel, PanelHeader, RecordStub, TermHint, VerdictPlate, type VerdictState } from "@/components/PageParts";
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
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { ScanLine, Search, FileText, Loader2 } from "lucide-react";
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
        title: `Checked ${certificateName}`,
        description:
          integrity.result === "MATCH"
            ? "The current file matches its recorded fingerprint."
            : integrity.result === "MISMATCH"
              ? "The current file no longer matches its fingerprint."
              : `Integrity verdict: ${integrity.result}.`,
        variant: integrity.result === "MATCH" ? "default" : "destructive",
      });
    } catch (err) {
      toast({ title: "Could not check", description: getErrorMessage(err, "The check could not be completed"), variant: "destructive" });
    } finally {
      setCheckingId(null);
    }
  };

  const verdictState: VerdictState = !qr
    ? "unknown"
    : qr.result === "VALID" ? "valid"
    : qr.result === "REVOKED" ? "revoked"
    : qr.result === "SUPERSEDED" ? "superseded"
    : qr.result === "EXPIRED" ? "expired"
    : qr.result === "DRAFT" ? "pending"
    : qr.result === "FILE_INTEGRITY_MISMATCH" ? "altered"
    : "unknown";
  const issuedRows = (list?.rows || []).slice(0, 50);

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title="Verification"
          description="Check a certificate by its public QR reference, or run a full server-side integrity and ledger check on any certificate you have issued."
        />

        <section aria-labelledby="qr-title" className="sheet-surface mb-5 p-5">
          <h2 id="qr-title" className="text-lg font-bold">QR reference lookup</h2>
          <p className="field-label">Shows exactly what anyone scanning the code would see: public information only.</p>
          <div className="mt-3 flex flex-col gap-2 sm:flex-row">
            <Button size="lg" onClick={() => setScannerOpen(true)}>
              <ScanLine className="h-5 w-5" /> Scan
            </Button>
            <Input aria-label="QR verification code or link" placeholder="Or paste a QR verification code or link" value={token} onChange={(e) => setToken(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") lookUpQr(); }} autoComplete="off" />
            <Button variant="outline" size="lg" onClick={() => lookUpQr()} disabled={qrBusy || !token.trim()}>
              {qrBusy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />} {qrBusy ? "Checking…" : "Verify"}
            </Button>
          </div>
          {qrError && (
            <p role="alert" className="mt-3 rounded-xl border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">{qrError}</p>
          )}
        </section>

        {qr && (
          <div className="mb-5">
            <VerdictPlate state={verdictState} code={verdictState === "pending" ? "Not issued" : undefined} seed={token} title={qr.certificateName || "Certificate"}>
              <KVList>
                <KV label="Student UID" mono>{qr.studentUid || "—"}</KV>
                <KV label="Issued">{qr.issuedAt ? formatDateTime(qr.issuedAt) : "—"}</KV>
                {qr.validity?.result && <KV label="Validity"><ValidityStatusBadge result={qr.validity.result} /></KV>}
                {qr.integrity?.result && <KV label="File integrity"><IntegrityStatusBadge result={qr.integrity.result} /></KV>}
                {qr.blockchain?.result && (
                  <KV label="Ledger">
                    <LedgerStatusBadge result={qr.blockchain.result} />
                    {qr.blockchain.anchoredAt && <span className="field-label block">Anchored {formatDateTime(qr.blockchain.anchoredAt)}</span>}
                  </KV>
                )}
              </KVList>
            </VerdictPlate>
          </div>
        )}

        <Panel>
          <PanelHeader title="Full check of your certificates" description="Recomputes the SHA-256 of the stored file and compares it with the recorded fingerprint and the ledger anchor, all on the server." />
          {isLoading && <LoadingState label="Loading your certificates…" />}
          {!isLoading && issuedRows.length === 0 && (
            <EmptyState className="border-0" icon={FileText} title="No certificates yet" description="Certificates you issue can be re-checked here." />
          )}
          <ul className="divide-y divide-border">
            {issuedRows.map((row) => {
              const checkedRow = rows[row.id];
              return (
                <li key={row.id} className="flex items-stretch">
                  <RecordStub seed={row.id} tone={row.integrity.result === "FILE_MISSING" ? "altered" : "unknown"} className="w-14" />
                  <div className="flex min-w-0 flex-1 flex-col gap-2 p-4 sm:flex-row sm:items-center sm:justify-between">
                    <div className="min-w-0 space-y-1">
                      <p className="break-words font-bold">{row.certificateName}</p>
                      {checkedRow ? (
                        <div className="flex flex-wrap items-center gap-2">
                          <IntegrityStatusBadge result={checkedRow.integrity?.result} />
                          <LedgerStatusBadge result={checkedRow.ledger?.result} />
                          <span className="field-label">Checked {formatDateTime(checkedRow.verifiedAt)}</span>
                        </div>
                      ) : (
                        <p className="field-label">{row.integrity.result === "FILE_MISSING" ? "The stored file is missing, so it cannot be checked" : "Not checked in this session"}</p>
                      )}
                    </div>
                    <Button size="sm" variant="outline" className="shrink-0" onClick={() => fullCheck(row.id, row.certificateName)} disabled={checkingId === row.id || row.integrity.result === "FILE_MISSING"}>
                      {checkingId === row.id && <Loader2 className="h-4 w-4 animate-spin" />}
                      {checkingId === row.id ? "Checking…" : "Check now"}
                    </Button>
                  </div>
                </li>
              );
            })}
          </ul>
          {(list?.rows.length ?? 0) > issuedRows.length && (
            <TermHint className="p-4">Showing the {issuedRows.length} most recent. Open any other record from Records to check it.</TermHint>
          )}
        </Panel>

        <QrScanner open={scannerOpen} onOpenChange={setScannerOpen} onResult={handleScanResult} description="Point your camera at the QR code on the certificate." />
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderVerification;
