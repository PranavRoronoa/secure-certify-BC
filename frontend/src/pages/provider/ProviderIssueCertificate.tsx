import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import ProviderLayout from "@/components/provider/ProviderLayout";
import { PageContainer, PageHeader, LoadingState } from "@/components/PageParts";
import { issueCertificate } from "@/lib/providerApi";
import { useStudentLookup } from "@/hooks/useStudentLookup";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { cn } from "@/lib/utils";
import {
  Upload,
  UserCheck,
  FileText,
  Eye,
  CheckCircle2,
  ArrowLeft,
  ArrowRight,
  ShieldAlert,
} from "lucide-react";

const ALLOWED_EXTENSIONS = ["pdf", "jpg", "jpeg", "png"];
const MAX_SIZE_BYTES = 10 * 1024 * 1024;

const STEPS = [
  { label: "Upload file", icon: Upload },
  { label: "Student", icon: UserCheck },
  { label: "Details", icon: FileText },
  { label: "Preview", icon: Eye },
  { label: "Done", icon: CheckCircle2 },
];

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

  // Only call the lookup once the user confirms the UID step.
  const lookup = useStudentLookup(submittedUid || null);
  const lookupError = lookup.error
    ? getErrorMessage(lookup.error, "That Student UID could not be resolved")
    : null;

  const canGoBack = step > 0 && step < 4 && !issuing;
  const canAdvance =
    (step === 0 && !!file && !fileError)
    || (step === 1 && lookup.data !== undefined)
    || (step === 2 && certificateName.trim().length > 0);

  const studentPreview = useMemo(
    () => (lookup.data ? `${lookup.data.fullName} · ${lookup.data.studentUid}` : studentUid),
    [lookup.data, studentUid],
  );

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
      toast({
        title: "Could not issue certificate",
        description: getErrorMessage(err, "The certificate could not be issued"),
        variant: "destructive",
      });
    } finally {
      setIssuing(false);
    }
  };

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title="Issue a Certificate"
          description="Upload, verify the student, and issue. The file is fingerprinted and every action is recorded before it can ever be verified."
        />

        {/* Step indicator */}
        <ol className="mb-8 flex items-center gap-2 overflow-x-auto">
          {STEPS.map((s, i) => {
            const done = i < step;
            const active = i === step;
            return (
              <li key={s.label} className="flex items-center gap-2">
                <div
                  className={cn(
                    "flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs",
                    done && "border-success/40 bg-success/5 text-success",
                    active && "border-primary/40 bg-primary/5 text-primary",
                    !done && !active && "border-border text-muted-foreground",
                  )}
                >
                  <s.icon className="h-3.5 w-3.5" />
                  <span className="whitespace-nowrap font-medium">{s.label}</span>
                </div>
                {i < STEPS.length - 1 && <div className="h-px w-6 bg-border" />}
              </li>
            );
          })}
        </ol>

        {issued ? (
          <Card className="mx-auto max-w-lg">
            <CardHeader>
              <div className="mb-2 flex h-12 w-12 items-center justify-center rounded-full bg-success/10">
                <CheckCircle2 className="h-6 w-6 text-success" />
              </div>
              <CardTitle>Certificate issued</CardTitle>
              <CardDescription>
                <span className="font-medium text-foreground">{issued.certificateName}</span> was
                issued and is now valid for verification.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-wrap gap-2">
              <Button asChild>
                <Link to={`/provider/certificates/${issued.id}`}>View details</Link>
              </Button>
              <Button variant="outline" asChild>
                <Link to="/provider/issue">Issue another</Link>
              </Button>
              <Button variant="ghost" asChild>
                <Link to="/provider">Back to dashboard</Link>
              </Button>
            </CardContent>
          </Card>
        ) : (
          <Card className="mx-auto max-w-2xl">
            <CardContent className="p-6">
              {step === 0 && (
                <div>
                  <Label className="text-sm font-medium">Certificate file</Label>
                  <p className="mt-1 text-xs text-muted-foreground">
                    PDF, JPG, JPEG or PNG. Maximum 10 MB. The server fingerprints the file with
                    SHA-256 and validates its type from the bytes, not just the extension.
                  </p>
                  <input
                    type="file"
                    accept={ALLOWED_EXTENSIONS.map((e) => `.${e}`).join(",")}
                    className="mt-4 block w-full text-sm file:mr-3 file:rounded-md file:border-0 file:bg-primary file:px-3 file:py-1.5 file:text-sm file:text-primary-foreground"
                    onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                  />
                  {file && (
                    <div className="mt-4 flex items-center justify-between rounded-md border border-border bg-muted/40 px-3 py-2 text-sm">
                      <span className="truncate">{file.name}</span>
                      <span className="text-muted-foreground">
                        {(file.size / 1024 / 1024).toFixed(2)} MB · {fileExtension(file.name).toUpperCase()}
                      </span>
                    </div>
                  )}
                  {fileError && (
                    <p className="mt-2 flex items-center gap-1.5 text-sm text-destructive">
                      <ShieldAlert className="h-4 w-4" /> {fileError}
                    </p>
                  )}
                </div>
              )}

              {step === 1 && (
                <div>
                  <Label className="text-sm font-medium">Student UID</Label>
                  <p className="mt-1 text-xs text-muted-foreground">
                    Enter the unique Student UID. The server resolves the account and confirms it
                    belongs to a student before showing you a preview.
                  </p>
                  <div className="mt-3 flex gap-2">
                    <Input
                      placeholder="e.g. UID-2026-0001"
                      value={studentUid}
                      onChange={(e) => {
                        setStudentUid(e.target.value);
                        setSubmittedUid("");
                      }}
                      onKeyDown={(e) => {
                        if (e.key === "Enter" && studentUid.trim()) {
                          e.preventDefault();
                          setSubmittedUid(studentUid.trim());
                        }
                      }}
                    />
                    <Button
                      variant="outline"
                      onClick={() => setSubmittedUid(studentUid.trim())}
                      disabled={!studentUid.trim() || submittedUid === studentUid.trim()}
                    >
                      Preview student
                    </Button>
                  </div>
                  {submittedUid && lookup.isLoading && <LoadingState label="Resolving Student UID..." />}
                  {submittedUid && lookupError && !lookup.isLoading && (
                    <p className="mt-3 flex items-center gap-1.5 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive">
                      <ShieldAlert className="h-4 w-4" />
                      {lookupError}
                    </p>
                  )}
                  {lookup.data && (
                    <div className="mt-3 flex items-center gap-3 rounded-md border border-success/40 bg-success/5 px-3 py-2">
                      <UserCheck className="h-5 w-5 text-success" />
                      <div className="min-w-0">
                        <p className="truncate text-sm font-medium">{lookup.data.fullName}</p>
                        <p className="text-xs text-muted-foreground">
                          {lookup.data.studentUid} · confirmed as a student
                        </p>
                      </div>
                    </div>
                  )}
                </div>
              )}

              {step === 2 && (
                <div className="space-y-4">
                  <div>
                    <Label className="text-sm font-medium">Certificate name</Label>
                    <Input
                      placeholder="e.g. Bachelor of Science in Computer Science"
                      value={certificateName}
                      onChange={(e) => setCertificateName(e.target.value)}
                    />
                  </div>
                  <div>
                    <Label className="text-sm font-medium">
                      Valid until <span className="text-muted-foreground">(optional)</span>
                    </Label>
                    <Input
                      type="date"
                      value={validUntil}
                      onChange={(e) => setValidUntil(e.target.value)}
                    />
                    <p className="mt-1 text-xs text-muted-foreground">
                      Leave empty for an open-ended certificate. A past date makes the certificate
                      read as expired immediately.
                    </p>
                  </div>
                </div>
              )}

              {step === 3 && (
                <div className="space-y-4">
                  <div className="flex items-start gap-3 rounded-md border border-border bg-muted/40 p-4">
                    <FileText className="mt-0.5 h-5 w-5 text-primary" />
                    <div>
                      <p className="font-medium">{certificateName}</p>
                      <p className="text-sm text-muted-foreground">Student: {studentPreview}</p>
                      <p className="text-sm text-muted-foreground">
                        {file?.name} · {(file?.size || 0) / 1024 / 1024 >= 1
                          ? `${(file.size / 1024 / 1024).toFixed(2)} MB`
                          : `${Math.max(1, Math.round((file?.size || 0) / 1024))} KB`}
                      </p>
                      {validUntil && (
                        <p className="text-sm text-muted-foreground">
                          Valid until {new Date(validUntil).toLocaleDateString()}
                        </p>
                      )}
                    </div>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    On issue, the platform stores a fingerprint of the file, records an audit event,
                    and generates the QR verification reference this student will use. You can anchor
                    it to the Local Integrity Ledger afterwards from its details page.
                  </p>
                </div>
              )}

              <div className="mt-6 flex items-center justify-between border-t border-border pt-4">
                <Button variant="ghost" disabled={!canGoBack} onClick={() => setStep((s) => Math.max(0, s - 1))}>
                  <ArrowLeft className="mr-2 h-4 w-4" /> Back
                </Button>
                {step < 3 ? (
                  <Button
                    disabled={!canAdvance}
                    onClick={() => setStep((s) => Math.min(3, s + 1))}
                  >
                    Continue <ArrowRight className="ml-2 h-4 w-4" />
                  </Button>
                ) : (
                  <Button disabled={issuing} onClick={confirmIssue}>
                    {issuing && <span className="mr-2 inline-block h-4 w-4 animate-spin rounded-full border-2 border-primary-foreground/40 border-t-primary-foreground" />}
                    {issuing ? "Issuing..." : "Issue certificate"}
                  </Button>
                )}
              </div>
            </CardContent>
          </Card>
        )}
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderIssueCertificate;