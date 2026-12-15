import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import ProviderLayout from "@/components/shell/ProviderLayout";
import { PageContainer, PageHeader, LoadingState, KV, KVList } from "@/components/PageParts";
import { Rosette } from "@/components/record/Rosette";
import { issueCertificate } from "@/lib/providerApi";
import { useStudentLookup } from "@/hooks/useStudentLookup";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { cn } from "@/lib/utils";
import { Upload, UserCheck, ArrowLeft, ArrowRight, ShieldAlert, Check, Loader2 } from "lucide-react";

const ALLOWED_EXTENSIONS = ["pdf", "jpg", "jpeg", "png"];
const MAX_SIZE_BYTES = 10 * 1024 * 1024;

const STEPS = ["File", "Student", "Details", "Review", "Done"];

function fileExtension(name: string): string {
  return (name.split(".").pop() || "pdf").toLowerCase();
}

function validateFile(file: File | null): string | null {
  if (!file) return "A certificate file is required.";
  if (!ALLOWED_EXTENSIONS.includes(fileExtension(file.name))) {
    return "Only PDF, JPG, JPEG or PNG certificate files are allowed.";
  }
  if (file.size > MAX_SIZE_BYTES) return "The file must be smaller than 10 MB.";
  if (file.size === 0) return "The file appears to be empty.";
  return null;
}

const ProviderIssueCertificate = () => {
  const { toast } = useToast();
  const [step, setStep] = useState(0);
  const [file, setFile] = useState<File | null>(null);
  const [studentUid, setStudentUid] = useState("");
  const [submittedUid, setSubmittedUid] = useState("");
  const [certificateName, setCertificateName] = useState("");
  const [validUntil, setValidUntil] = useState("");
  const [issuing, setIssuing] = useState(false);
  const [issued, setIssued] = useState<{ id: string; certificateName: string } | null>(null);

  const fileError = file ? validateFile(file) : null;

  useEffect(() => {
    if (issued) setStep(4);
  }, [issued]);

  const lookup = useStudentLookup(submittedUid || null);
  const lookupError = lookup.error ? getErrorMessage(lookup.error, "That student UID could not be resolved") : null;

  const canGoBack = step > 0 && step < 4 && !issuing;
  const canAdvance =
    (step === 0 && !!file && !fileError)
    || (step === 1 && lookup.data !== undefined)
    || (step === 2 && certificateName.trim().length > 0);

  const studentPreview = useMemo(
    () => (lookup.data ? `${lookup.data.fullName} (${lookup.data.studentUid})` : studentUid),
    [lookup.data, studentUid],
  );

  // "Issue another" stays on this route, so the form has to be cleared here.
  const startOver = () => {
    setStep(0);
    setFile(null);
    setStudentUid("");
    setSubmittedUid("");
    setCertificateName("");
    setValidUntil("");
    setIssued(null);
  };

  const fileSize = file ? (file.size / 1024 / 1024 >= 1 ? `${(file.size / 1024 / 1024).toFixed(2)} MB` : `${Math.max(1, Math.round(file.size / 1024))} KB`) : "";

  const confirmIssue = async () => {
    if (!file || !lookup.data) return;
    setIssuing(true);
    try {
      const result = await issueCertificate({
        studentId: lookup.data.id,
        studentUid: lookup.data.studentUid,
        certificateName: certificateName.trim(),
        file,
        validUntil: validUntil ? new Date(validUntil).toISOString() : null,
      });
      setIssued({ id: result.id, certificateName: result.certificateName });
      toast({ title: "Certificate issued", description: `${result.certificateName} was issued successfully.` });
    } catch (err) {
      toast({ title: "Could not issue certificate", description: getErrorMessage(err, "The certificate could not be issued"), variant: "destructive" });
    } finally {
      setIssuing(false);
    }
  };

  return (
    <ProviderLayout>
      <PageContainer className="max-w-5xl">
        <PageHeader
          title="Issue a certificate"
          description="Upload the file, confirm the student, and issue. The file is fingerprinted and every action is recorded before it can ever be verified."
        />

        <ol className="mb-6 grid grid-cols-5 gap-1.5" aria-label="Progress">
          {STEPS.map((label, i) => {
            const done = i < step;
            const active = i === step;
            return (
              <li key={label} aria-current={active ? "step" : undefined}>
                <div className={cn("h-1.5 rounded-full", done ? "bg-success" : active ? "bg-primary" : "bg-border")} />
                <p className={cn("mt-2 flex items-center gap-1 text-xs sm:text-sm", active ? "font-bold text-foreground" : "text-muted-foreground")}>
                  {done && <Check className="hidden h-4 w-4 text-success sm:block" aria-hidden />}
                  {label}
                </p>
              </li>
            );
          })}
        </ol>

        {issued ? (
          <div className="sheet-surface mx-auto max-w-xl overflow-hidden">
            <div className="on-spine flex flex-col items-center px-6 py-10 text-center">
              <Rosette seed={issued.id} className="h-32 w-32" settle />
              <h2 className="mt-4 text-2xl font-extrabold">Certificate issued</h2>
              <p className="mt-1 text-spine-muted">
                <span className="font-bold text-spine-foreground">{issued.certificateName}</span> is now valid for verification.
              </p>
            </div>
            <div className="flex flex-col gap-2 p-5 sm:flex-row sm:justify-center">
              <Button asChild><Link to={`/provider/certificates/${issued.id}`}>View details</Link></Button>
              <Button variant="outline" onClick={startOver}>Issue another</Button>
              <Button variant="ghost" asChild><Link to="/provider">Back to dashboard</Link></Button>
            </div>
          </div>
        ) : (
          <div className="grid items-start gap-5 lg:grid-cols-[1.6fr_1fr]">
            <div className="sheet-surface p-5 sm:p-7">
              {step === 0 && (
                <div>
                  <h2 className="text-xl font-bold">Certificate file</h2>
                  <p className="mt-1 text-sm text-muted-foreground">PDF, JPG, JPEG or PNG, up to 10 MB. The server fingerprints the file with SHA-256 and checks its type from the bytes, not just the extension.</p>
                  <label
                    htmlFor="issue-file"
                    className="mt-4 flex cursor-pointer flex-col items-center gap-2 rounded-2xl border-2 border-dashed border-input bg-muted/50 px-5 py-10 text-center focus-within:ring-2 focus-within:ring-ring hover:border-primary"
                    onDragOver={(e) => e.preventDefault()}
                    onDrop={(e) => {
                      e.preventDefault();
                      setFile(e.dataTransfer.files?.[0] ?? null);
                    }}
                  >
                    <Upload className="h-10 w-10 text-primary" aria-hidden />
                    <span className="break-all font-bold">{file ? file.name : "Drop the file here, or choose it"}</span>
                    <span className="field-label">{file ? `${fileSize}, ${fileExtension(file.name).toUpperCase()}. Choose again to replace it.` : "One file per certificate"}</span>
                    <input id="issue-file" type="file" accept={ALLOWED_EXTENSIONS.map((e) => `.${e}`).join(",")} className="sr-only" onChange={(e) => setFile(e.target.files?.[0] ?? null)} />
                  </label>
                  {fileError && (
                    <p role="alert" className="mt-3 flex items-center gap-1.5 text-sm text-destructive">
                      <ShieldAlert className="h-4 w-4" /> {fileError}
                    </p>
                  )}
                </div>
              )}
              {step === 1 && (
                <div>
                  <h2 className="text-xl font-bold">Who is it for?</h2>
                  <p id="uid-help" className="mt-1 text-sm text-muted-foreground">Enter the student UID. The server resolves the account and confirms it belongs to a student before showing you a preview.</p>
                  <Label htmlFor="issue-uid" className="mt-4 block">Student UID</Label>
                  <div className="mt-2 flex flex-col gap-2 sm:flex-row">
                    <Input id="issue-uid" aria-describedby="uid-help" placeholder="For example 52295324" autoComplete="off" className="font-mono" value={studentUid} onChange={(e) => { setStudentUid(e.target.value); setSubmittedUid(""); }} onKeyDown={(e) => { if (e.key === "Enter" && studentUid.trim()) { e.preventDefault(); setSubmittedUid(studentUid.trim()); } }} />
                    <Button variant="outline" size="lg" onClick={() => setSubmittedUid(studentUid.trim())} disabled={!studentUid.trim() || submittedUid === studentUid.trim()}>
                      Find student
                    </Button>
                  </div>
                  {submittedUid && lookup.isLoading && <LoadingState label="Resolving student UID…" />}
                  {submittedUid && lookupError && !lookup.isLoading && (
                    <p role="alert" className="mt-3 flex items-center gap-1.5 rounded-xl border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
                      <ShieldAlert className="h-4 w-4 shrink-0" /> {lookupError}
                    </p>
                  )}
                  {lookup.data && (
                    <div role="status" className="mt-3 flex items-center gap-3 rounded-xl border border-success/40 bg-success/10 px-4 py-3">
                      <UserCheck className="h-5 w-5 text-success" />
                      <div className="min-w-0">
                        <p className="break-words font-bold">{lookup.data.fullName}</p>
                        <p className="field-label">{lookup.data.studentUid}, confirmed as a student</p>
                      </div>
                    </div>
                  )}
                </div>
              )}
              {step === 2 && (
                <div className="space-y-5">
                  <h2 className="text-xl font-bold">What does it certify?</h2>
                  <div className="space-y-2">
                    <Label htmlFor="issue-name">Certificate name</Label>
                    <Input id="issue-name" placeholder="For example Bachelor of Science in Computer Science" value={certificateName} onChange={(e) => setCertificateName(e.target.value)} />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="issue-valid">Valid until (optional)</Label>
                    <Input id="issue-valid" type="date" value={validUntil} onChange={(e) => setValidUntil(e.target.value)} />
                    <p className="field-label">Leave empty for an open-ended certificate. A past date makes the certificate read as expired immediately.</p>
                  </div>
                </div>
              )}
              {step === 3 && (
                <div className="space-y-4">
                  <h2 className="text-xl font-bold">Check before issuing</h2>
                  <KVList>
                    <KV label="Certificate">{certificateName}</KV>
                    <KV label="Student">{studentPreview}</KV>
                    <KV label="File"><span className="break-all">{file?.name}</span>, {fileSize}</KV>
                    <KV label="Valid until">{validUntil ? new Date(validUntil).toLocaleDateString() : "No expiry"}</KV>
                  </KVList>
                  <p className="field-label">On issue, the platform stores a fingerprint of the file, records an audit event, and generates the QR verification reference this student will use. You can anchor it to the ledger afterwards from its details page.</p>
                </div>
              )}
              <div className="mt-7 flex items-center justify-between border-t border-border pt-4">
                <Button variant="ghost" disabled={!canGoBack} onClick={() => setStep((s) => Math.max(0, s - 1))}>
                  <ArrowLeft className="h-4 w-4" /> Back
                </Button>
                {step < 3 ? (
                  <Button size="lg" disabled={!canAdvance} onClick={() => setStep((s) => Math.min(3, s + 1))}>
                    Continue <ArrowRight className="h-4 w-4" />
                  </Button>
                ) : (
                  <Button size="lg" disabled={issuing} onClick={confirmIssue}>
                    {issuing && <Loader2 className="h-4 w-4 animate-spin" />}
                    {issuing ? "Issuing…" : "Issue certificate"}
                  </Button>
                )}
              </div>
            </div>

            {/* The record as it takes shape. */}
            <aside aria-label="Certificate so far" className="sheet-surface hidden overflow-hidden lg:block">
              <div className="on-spine flex justify-center py-8">
                <Rosette seed={`${certificateName}|${lookup.data?.studentUid ?? ""}|${file?.name ?? ""}`} className="h-28 w-28" />
              </div>
              <div className="p-5">
                <p className="break-words text-lg font-extrabold">{certificateName.trim() || "Untitled certificate"}</p>
                <KVList>
                  <KV label="Student">{lookup.data ? studentPreview : "Not chosen yet"}</KV>
                  <KV label="File"><span className="break-all">{file && !fileError ? file.name : "Not chosen yet"}</span></KV>
                  <KV label="Valid until">{validUntil ? new Date(validUntil).toLocaleDateString() : "No expiry"}</KV>
                </KVList>
              </div>
            </aside>
          </div>
        )}
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderIssueCertificate;
