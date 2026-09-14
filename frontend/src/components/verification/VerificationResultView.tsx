import {
  CheckCircle2,
  AlertTriangle,
  XCircle,
  Info,
  ScanText,
  Database,
  FileCheck2,
  Link2,
  History,
} from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { TermHint } from "@/components/PageParts";
import { cn } from "@/lib/utils";
import { formatDateTime } from "@/utils/certificateFormatters";
import { RESULT_META, type VerificationResult, type FieldComparisonRow } from "@/lib/verificationApi";

type Tone = "success" | "warning" | "danger" | "neutral";

const toneClasses: Record<Tone, string> = {
  success: "border-success/40 bg-success/5 text-success",
  warning: "border-warning/40 bg-warning/5 text-warning",
  danger: "border-destructive/40 bg-destructive/5 text-destructive",
  neutral: "border-border/60 bg-muted/40 text-muted-foreground",
};

const pillClasses: Record<Tone, string> = {
  success: "bg-success/10 text-success",
  warning: "bg-warning/10 text-warning",
  danger: "bg-destructive/10 text-destructive",
  neutral: "bg-muted text-muted-foreground",
};

function Pill({ tone, children }: { tone: Tone; children: React.ReactNode }) {
  return (
    <span className={cn("inline-flex items-center rounded-full px-2.5 py-0.5 text-xs font-medium", pillClasses[tone])}>
      {children}
    </span>
  );
}

// Integrity / ledger / field-status vocabularies → label + tone. Every status
// the server can send is spelled out; an unknown one renders neutral rather
// than crashing.
const INTEGRITY_META: Record<string, { label: string; tone: Tone; note: string }> = {
  MATCH: { label: "Match", tone: "success", note: "The uploaded file is the exact original on record." },
  NOT_ORIGINAL_FILE: { label: "Not the original file", tone: "warning", note: "The uploaded file differs from the recorded original (e.g. a scan or re-export). Not proof of a fake." },
  NO_FINGERPRINT: { label: "No fingerprint", tone: "neutral", note: "The matched record has no stored fingerprint to compare against." },
  MISMATCH: { label: "Mismatch", tone: "danger", note: "The file does not match the recorded fingerprint." },
  FILE_MISSING: { label: "File missing", tone: "neutral", note: "The stored file could not be found on the server." },
};

const LEDGER_META: Record<string, { label: string; tone: Tone; note: string }> = {
  MATCH: { label: "Anchor verified", tone: "success", note: "The uploaded file matches the fingerprint anchored on the local ledger." },
  MISMATCH: { label: "Anchor mismatch", tone: "danger", note: "The uploaded file does not match the anchored fingerprint." },
  NOT_ANCHORED: { label: "Not anchored", tone: "neutral", note: "This certificate was never anchored on the local ledger." },
  ERROR: { label: "Ledger error", tone: "danger", note: "The ledger could not be checked." },
};

const LIFECYCLE_META: Record<string, { label: string; tone: Tone }> = {
  VALID: { label: "Valid", tone: "success" },
  EXPIRED: { label: "Expired", tone: "warning" },
  REVOKED: { label: "Revoked", tone: "danger" },
  SUPERSEDED: { label: "Superseded", tone: "warning" },
  UNKNOWN: { label: "Unknown", tone: "neutral" },
};

const FIELD_LABELS: Record<string, string> = {
  certificate_id: "Certificate ID",
  student_uid: "Student UID",
  student_name: "Student name",
  certificate_name: "Certificate name",
  issue_date: "Issue date",
  valid_until: "Valid until",
  institution_name: "Institution",
  course_name: "Course",
  registration_number: "Registration no.",
  grade: "Grade",
  marks: "Marks",
  issuer_name: "Issuer",
};

const FIELD_STATUS_META: Record<string, { label: string; tone: Tone }> = {
  match: { label: "Match", tone: "success" },
  mismatch: { label: "Differs", tone: "danger" },
  missing: { label: "Not detected", tone: "neutral" },
  not_on_record: { label: "Informational", tone: "neutral" },
};

function ResultIcon({ tone }: { tone: Tone }) {
  if (tone === "success") return <CheckCircle2 className="h-6 w-6" />;
  if (tone === "danger") return <XCircle className="h-6 w-6" />;
  if (tone === "warning") return <AlertTriangle className="h-6 w-6" />;
  return <Info className="h-6 w-6" />;
}

function FieldComparisonTable({ rows }: { rows: FieldComparisonRow[] }) {
  if (!rows || rows.length === 0) return null;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-border/40 text-left text-xs text-muted-foreground">
            <th className="py-2 pr-4">Field</th>
            <th className="py-2 pr-4">Extracted from file</th>
            <th className="py-2 pr-4">On record</th>
            <th className="py-2">Status</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const meta = FIELD_STATUS_META[r.status] || { label: r.status, tone: "neutral" as Tone };
            return (
              <tr key={r.field} className="border-b border-border/30 last:border-0 align-top">
                <td className="py-2 pr-4 font-medium">{FIELD_LABELS[r.field] || r.field}</td>
                <td className="py-2 pr-4">{r.extractedValue || <span className="text-muted-foreground">—</span>}</td>
                <td className="py-2 pr-4">
                  {r.status === "not_on_record"
                    ? <span className="text-muted-foreground">not stored on record</span>
                    : r.recordValue || <span className="text-muted-foreground">—</span>}
                </td>
                <td className="py-2"><Pill tone={meta.tone}>{meta.label}</Pill></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

export function VerificationResultView({ result }: { result: VerificationResult }) {
  const meta = RESULT_META[result.result] || {
    label: result.result,
    tone: "neutral" as Tone,
    explanation: "",
  };
  const ex = result.extraction;
  const match = result.match;
  const integrity = INTEGRITY_META[result.integrity.result] || { label: result.integrity.result, tone: "neutral" as Tone, note: "" };
  const storedMeta = result.integrity.storedFile ? (INTEGRITY_META[result.integrity.storedFile] || { label: result.integrity.storedFile, tone: "neutral" as Tone, note: "" }) : null;
  const ledger = LEDGER_META[result.ledger.result] || { label: result.ledger.result, tone: "neutral" as Tone, note: "" };
  const lifecycle = LIFECYCLE_META[result.lifecycle.result] || { label: result.lifecycle.result, tone: "neutral" as Tone };

  const extractedFieldRows = Object.entries(ex.fields || {}).filter(([, v]) => v);

  return (
    <div className="space-y-6">
      {/* Headline verdict */}
      <div className={cn("flex items-start gap-4 rounded-xl border p-5", toneClasses[meta.tone])}>
        <ResultIcon tone={meta.tone} />
        <div className="space-y-1">
          <h2 className="text-xl font-semibold">{meta.label}</h2>
          <p className="text-sm opacity-90">{meta.explanation}</p>
        </div>
      </div>

      {/* Why — the reasons the server gave */}
      {result.reasons?.length > 0 && (
        <div className="rounded-lg border border-border/50 bg-card p-4">
          <h3 className="mb-2 text-sm font-semibold text-muted-foreground">Why this result</h3>
          <ul className="list-disc space-y-1 pl-5 text-sm">
            {result.reasons.map((r, i) => (
              <li key={i}>{r}</li>
            ))}
          </ul>
        </div>
      )}

      {/* Manual review recommendation */}
      {result.manualReviewRecommended && (
        <div className="flex items-start gap-3 rounded-lg border border-warning/40 bg-warning/5 p-4">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-warning" />
          <div>
            <p className="text-sm font-medium text-warning">Manual review recommended</p>
            <p className="text-sm text-muted-foreground">
              An automated result is not enough here. A person should confirm this certificate before relying on it.
            </p>
          </div>
        </div>
      )}

      {/* Stage 1 — AI extraction (advisory) */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base"><ScanText className="h-4 w-4" /> AI extraction</CardTitle>
          <CardDescription>
            What the AI read from the document. Advisory only — it does not decide the result.
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-muted-foreground">Confidence:</span>
            {ex.confidence !== null ? (
              <Pill tone={ex.confidence >= result.confidenceThreshold ? "success" : "warning"}>
                {(ex.confidence * 100).toFixed(0)}% (threshold {(result.confidenceThreshold * 100).toFixed(0)}%)
              </Pill>
            ) : (
              <Pill tone="neutral">No AI signal</Pill>
            )}
            {ex.model?.mode && <Pill tone="neutral">mode: {ex.model.mode}</Pill>}
            {ex.model?.name && <Pill tone="neutral">{ex.model.name}</Pill>}
          </div>

          {extractedFieldRows.length > 0 ? (
            <div className="grid gap-x-6 gap-y-1 sm:grid-cols-2">
              {extractedFieldRows.map(([k, v]) => (
                <div key={k} className="flex justify-between gap-3 border-b border-border/20 py-1">
                  <span className="text-muted-foreground">{FIELD_LABELS[k] || k}</span>
                  <span className="text-right font-medium">{v}</span>
                </div>
              ))}
            </div>
          ) : (
            <p className="text-muted-foreground">No fields could be extracted from the document.</p>
          )}

          {ex.missingFields?.length > 0 && (
            <p className="text-xs text-muted-foreground">
              Not detected: {ex.missingFields.map((f) => FIELD_LABELS[f] || f).join(", ")}. Missing fields lower
              confidence — they are not, by themselves, evidence of a problem.
            </p>
          )}

          {ex.suspiciousObservations?.length > 0 && (
            <div className="rounded-md border border-warning/30 bg-warning/5 p-3">
              <p className="mb-1 text-xs font-semibold text-warning">Observations to review</p>
              <ul className="list-disc space-y-0.5 pl-5 text-xs">
                {ex.suspiciousObservations.map((s, i) => <li key={i}>{s}</li>)}
              </ul>
            </div>
          )}

          {ex.warnings?.length > 0 && (
            <ul className="list-disc space-y-0.5 pl-5 text-xs text-muted-foreground">
              {ex.warnings.map((w, i) => <li key={i}>{w}</li>)}
            </ul>
          )}

          {ex.note && <TermHint>{ex.note}</TermHint>}
        </CardContent>
      </Card>

      {/* Stage 2 — Database match */}
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base"><Database className="h-4 w-4" /> Database match</CardTitle>
          <CardDescription>The matching certificate record on this platform, if any.</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          {match.found ? (
            <>
              <div className="grid gap-x-6 gap-y-1 sm:grid-cols-2">
                <div className="flex justify-between gap-3 border-b border-border/20 py-1"><span className="text-muted-foreground">Certificate</span><span className="text-right font-medium">{match.certificateName}</span></div>
                <div className="flex justify-between gap-3 border-b border-border/20 py-1"><span className="text-muted-foreground">Certificate ID</span><span className="text-right font-medium">{match.certificateId}</span></div>
                <div className="flex justify-between gap-3 border-b border-border/20 py-1"><span className="text-muted-foreground">Student UID</span><span className="text-right font-medium">{match.studentUid || "—"}</span></div>
                <div className="flex justify-between gap-3 border-b border-border/20 py-1"><span className="text-muted-foreground">Issued</span><span className="text-right font-medium">{match.issuedAt ? formatDateTime(match.issuedAt) : "—"}</span></div>
                <div className="flex justify-between gap-3 border-b border-border/20 py-1"><span className="text-muted-foreground">Matched by</span><span className="text-right font-medium">{(match.matchedBy || "").replace(/_/g, " ") || "—"}</span></div>
              </div>
              {match.fieldComparison && <FieldComparisonTable rows={match.fieldComparison} />}
            </>
          ) : (
            <p className="text-muted-foreground">
              {match.ambiguous
                ? `More than one record (${match.candidateCount}) could apply; none was matched automatically.`
                : "No certificate record matched the uploaded file."}
            </p>
          )}
        </CardContent>
      </Card>

      {/* Stages 3-5 — authoritative checks */}
      <div className="grid gap-4 md:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-sm"><FileCheck2 className="h-4 w-4" /> File integrity</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            <Pill tone={integrity.tone}>{integrity.label}</Pill>
            <p className="text-xs text-muted-foreground">{integrity.note}</p>
            {storedMeta && (
              <p className="text-xs text-muted-foreground">
                Stored original: <Pill tone={storedMeta.tone}>{storedMeta.label}</Pill>
              </p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-sm"><Link2 className="h-4 w-4" /> Local ledger</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            <Pill tone={ledger.tone}>{ledger.label}</Pill>
            <p className="text-xs text-muted-foreground">{ledger.note}</p>
            {result.ledger.anchoredAt && (
              <p className="text-xs text-muted-foreground">Anchored {formatDateTime(result.ledger.anchoredAt)}</p>
            )}
            <TermHint>A local hash-linked ledger — not a public blockchain or cryptocurrency.</TermHint>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-2">
            <CardTitle className="flex items-center gap-2 text-sm"><History className="h-4 w-4" /> Lifecycle</CardTitle>
          </CardHeader>
          <CardContent className="space-y-2">
            <Pill tone={lifecycle.tone}>{lifecycle.label}</Pill>
            {result.lifecycle.validUntil && (
              <p className="text-xs text-muted-foreground">Valid until {formatDateTime(result.lifecycle.validUntil)}</p>
            )}
            <TermHint>Reported separately from file integrity.</TermHint>
          </CardContent>
        </Card>
      </div>

      <p className="text-xs text-muted-foreground">{result.disclaimer}</p>
    </div>
  );
}
