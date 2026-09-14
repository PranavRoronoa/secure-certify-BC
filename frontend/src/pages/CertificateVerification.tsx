import { useState } from "react";
import DashboardLayout from "@/components/DashboardLayout";
import { PageContainer, PageHeader, SoftSection, TermHint } from "@/components/PageParts";
import { CertificateUploader } from "@/components/verification/CertificateUploader";
import { VerificationResultView } from "@/components/verification/VerificationResultView";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { verifyUploadedCertificate, type VerificationResult } from "@/lib/verificationApi";
import { RotateCcw, ShieldCheck } from "lucide-react";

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
          title="AI-assisted verification"
          description="Upload a certificate file. AI reads the document; the result is decided by the certificate record, SHA-256 file integrity, the local ledger and the certificate lifecycle."
        />

        <SoftSection className="mb-6">
          <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-muted-foreground">
            <ShieldCheck className="h-4 w-4" /> Upload a certificate
          </h3>
          <CertificateUploader onVerify={runVerify} busy={busy} progress={progress} />
          <TermHint className="mt-4">
            AI is used only to extract text. It never proves authenticity — the separate record, integrity,
            ledger and lifecycle checks below do. A different file (a scan or screenshot of a genuine
            certificate) is expected to differ from the stored original and is not treated as a fake.
          </TermHint>
        </SoftSection>

        {error && !busy && (
          <div className="mb-6 rounded-lg border border-destructive/40 bg-destructive/5 p-4">
            <p className="text-sm font-medium text-destructive">{error}</p>
            <p className="mt-1 text-sm text-muted-foreground">
              You can try again, or ask an administrator for a manual review.
            </p>
            {lastFile && (
              <Button variant="outline" size="sm" className="mt-3" onClick={() => runVerify(lastFile)}>
                <RotateCcw className="mr-2 h-4 w-4" /> Retry
              </Button>
            )}
          </div>
        )}

        {result && (
          <>
            <div className="mb-4 flex justify-end">
              <Button variant="outline" size="sm" onClick={reset}>
                <RotateCcw className="mr-2 h-4 w-4" /> Verify another file
              </Button>
            </div>
            <VerificationResultView result={result} />
          </>
        )}
      </PageContainer>
    </DashboardLayout>
  );
};

export default CertificateVerification;
