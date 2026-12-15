import { useState } from "react";
import DashboardLayout from "@/components/shell/DashboardLayout";
import { PageContainer, PageHeader } from "@/components/PageParts";
import { CertificateUploader } from "@/components/verification/CertificateUploader";
import { VerificationResultView } from "@/components/verification/VerificationResultView";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { verifyUploadedCertificate, type VerificationResult } from "@/lib/verificationApi";
import { RotateCcw } from "lucide-react";

const CertificateVerification = () => {
  const { toast } = useToast();
  const [busy, setBusy] = useState(false);
  const [progress, setProgress] = useState(0);
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [lastFile, setLastFile] = useState<File | null>(null);

  const runVerify = async (file: File) => {
    setBusy(true);
    setProgress(0);
    setError(null);
    setResult(null);
    setLastFile(file);
    try {
      const res = await verifyUploadedCertificate(file, setProgress);
      setResult(res);
    } catch (err) {
      const message = getErrorMessage(err, "Verification failed");
      setError(message);
      toast({ title: "Verification failed", description: message, variant: "destructive" });
    } finally {
      setBusy(false);
    }
  };

  const reset = () => {
    setResult(null);
    setError(null);
    setProgress(0);
    setLastFile(null);
  };

  return (
    <DashboardLayout>
      <PageContainer>
        <PageHeader
          title="Check a file with AI"
          description="Upload a certificate. AI reads the document; the result is decided by the certificate record, SHA-256 file integrity, the ledger and the certificate lifecycle."
          actions={
            result ? (
              <Button variant="outline" onClick={reset}>
                <RotateCcw className="h-4 w-4" /> Verify another file
              </Button>
            ) : undefined
          }
        />

        {/* The uploader stays mounted so a chosen file survives a failed attempt. */}
        <div className={result ? "hidden" : "grid items-start gap-6 lg:grid-cols-[1.5fr_1fr]"}>
          <div className="space-y-4">
            <div className="sheet-surface p-5 sm:p-7">
              <CertificateUploader key={result ? "done" : "new"} onVerify={runVerify} busy={busy} progress={progress} />
            </div>
            {error && !busy && (
              <div role="alert" className="rounded-2xl border border-destructive/40 bg-destructive/10 p-5">
                <p className="font-bold text-destructive">{error}</p>
                <p className="mt-1 text-sm text-muted-foreground">You can try again, or ask an administrator for a manual review.</p>
                {lastFile && (
                  <Button variant="outline" size="sm" className="mt-3" onClick={() => runVerify(lastFile)}>
                    <RotateCcw className="h-4 w-4" /> Retry
                  </Button>
                )}
              </div>
            )}
          </div>
          <div className="space-y-3 text-sm">
            <h2 className="text-lg font-bold">What gets checked</h2>
            <p className="text-muted-foreground">
              AI is used only to extract text. It never proves authenticity: the separate record, integrity, ledger and lifecycle checks do.
            </p>
            <p className="text-muted-foreground">
              A different file (a scan or screenshot of a genuine certificate) is expected to differ from the stored original and is not treated as
              a fake.
            </p>
          </div>
        </div>

        {result && <VerificationResultView result={result} />}
      </PageContainer>
    </DashboardLayout>
  );
};

export default CertificateVerification;
