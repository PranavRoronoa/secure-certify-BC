import { AlertTriangle } from "lucide-react";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { KV, KVList, Panel, PanelHeader, TermHint, VerdictPlate, type VerdictState } from "@/components/PageParts";
import { cn } from "@/lib/utils";
import { formatDateTime } from "@/utils/certificateFormatters";
import { SecuritySummary } from "@/components/SecuritySummary";
import { RESULT_META, type VerificationResult, type FieldComparisonRow } from "@/lib/verificationApi";

type Tone = "success" | "warning" | "danger" | "neutral";

const VERDICT_OF: Record<Tone, { state: VerdictState; word: string }> = {
  success: { state: "valid", word: "Passed" },
  warning: { state: "expired", word: "Review" },
  danger: { state: "revoked", word: "Failed" },
  neutral: { state: "unknown", word: "Unconfirmed" },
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
  MATCH: { label: "Ledger anchor verified", tone: "success", note: "The uploaded file matches the fingerprint anchored on the local ledger." },
  MISMATCH: { label: "Ledger anchor mismatch", tone: "danger", note: "The uploaded file does not match the anchored fingerprint." },
  NOT_ANCHORED: { label: "Not on ledger", tone: "neutral", note: "This certificate was never anchored on the local ledger." },
  ERROR: { label: "Ledger error", tone: "danger", note: "The ledger could not be checked." },
};

const LIFECYCLE_META: Record<string, { label: string; tone: Tone }> = {
  VALID: { label: "Valid", tone: "success" },
  EXPIRED: { label: "Expired", tone: "warning" },
  REVOKED: { label: "Revoked", tone: "danger" },
  SUPERSEDED: { label: "Superseded", tone: "warning" },
  DRAFT: { label: "Draft", tone: "neutral" },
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

function FieldComparisonTable({ rows, withheld }: { rows: FieldComparisonRow[]; withheld?: boolean }) {
  if (!rows || rows.length === 0) return null;
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b border-border/40 text-left text-xs text-muted-foreground">
            <th className="py-2 pr-4 font-semibold">Field</th>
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
                    : withheld
                    ? <span className="text-muted-foreground">hidden</span>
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

  const verdict = VERDICT_OF[meta.tone];
  const pair = (label: string, value: React.ReactNode) => <KV label={label}>{value}</KV>;

  return (
    <div className="space-y-5">
      {/* Headline verdict */}
      <VerdictPlate
        state={verdict.state}
        code={verdict.word}
        seed={match.certificateId ?? result.result}
        title={meta.label}
        description={meta.explanation}
      >
        {/* Why: the reasons the server gave */}
        {result.reasons?.length > 0 && (
          <>
            <h3 className="mb-2 text-sm font-bold">Why this result</h3>
            <ul className="list-disc space-y-1 pl-5 text-sm">
              {result.reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
          </>
        )}
      </VerdictPlate>

      <SecuritySummary security={result.security} />

      {result.manualReviewRecommended && (
        <div className="flex items-start gap-3 rounded-2xl border border-warning/40 bg-warning/10 p-4">
          <AlertTriangle className="mt-0.5 h-5 w-5 shrink-0 text-warning" />
          <div>
            <p className="text-sm font-bold text-warning">Manual review recommended</p>
            <p className="text-sm text-muted-foreground">
              An automated result is not enough here. A person should confirm this certificate before relying on it.
            </p>
          </div>
        </div>
      )}

      {/* The authoritative checks */}
      <Panel>
        <PanelHeader title="Checks that decide the result" />
        <dl className="grid divide-y divide-border md:grid-cols-3 md:divide-x md:divide-y-0">
          <div className="space-y-2 p-5">
            <dt className="text-sm font-bold">File integrity</dt>
            <dd className="space-y-2">
              <Pill tone={integrity.tone}>{integrity.label}</Pill>
              <p className="field-label">{integrity.note}</p>
              {storedMeta && (
                <p className="field-label">
                  Stored original: <Pill tone={storedMeta.tone}>{storedMeta.label}</Pill>
                </p>
              )}
            </dd>
          </div>
          <div className="space-y-2 p-5">
            <dt className="text-sm font-bold">Local ledger</dt>
            <dd className="space-y-2">
              <Pill tone={ledger.tone}>{ledger.label}</Pill>
              <p className="field-label">{ledger.note}</p>
              {result.ledger.anchoredAt && <p className="field-label">Anchored {formatDateTime(result.ledger.anchoredAt)}</p>}
              <TermHint>A local hash-linked ledger, not a public blockchain or cryptocurrency.</TermHint>
            </dd>
          </div>
          <div className="space-y-2 p-5">
            <dt className="text-sm font-bold">Lifecycle</dt>
            <dd className="space-y-2">
              <Pill tone={lifecycle.tone}>{lifecycle.label}</Pill>
              {result.lifecycle.validUntil && <p className="field-label">Valid until {formatDateTime(result.lifecycle.validUntil)}</p>}
              <TermHint>Reported separately from file integrity.</TermHint>
            </dd>
          </div>
        </dl>
      </Panel>

      {/* Database match */}
      <Panel>
        <PanelHeader title="Database match" description="The matching certificate record on this platform, if any." />
        <div className="space-y-4 p-5 text-sm">
          {match.found && match.detailsWithheld ? (
            <>
              <p className="max-w-xl text-muted-foreground">
                A matching record exists. Its details are shown to the holder, the issuer, an administrator and anyone
                the holder has given verification access, or when the original file is uploaded.
              </p>
              {match.fieldComparison && <FieldComparisonTable rows={match.fieldComparison} withheld />}
            </>
          ) : match.found ? (
            <>
              <KVList>
                {pair("Certificate", match.certificateName)}
                <KV label="Certificate ID" mono>{match.certificateId}</KV>
                {pair("Student UID", match.studentUid || "—")}
                {pair("Issued", match.issuedAt ? formatDateTime(match.issuedAt) : "—")}
                {pair("Matched by", (match.matchedBy || "").replace(/_/g, " ") || "—")}
              </KVList>
              {match.fieldComparison && <FieldComparisonTable rows={match.fieldComparison} />}
            </>
          ) : (
            <p className="text-muted-foreground">
              {match.ambiguous
                ? `More than one record (${match.candidateCount}) could apply; none was matched automatically.`
                : "No certificate record matched the uploaded file."}
            </p>
          )}
        </div>
      </Panel>

      {/* AI extraction (advisory) */}
      <Panel>
        <PanelHeader title="AI extraction" description="What the AI read from the document. Advisory only: it does not decide the result." />
        <div className="space-y-4 p-5 text-sm">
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
            <KVList>
              {extractedFieldRows.map(([k, v]) => (
                <KV key={k} label={FIELD_LABELS[k] || k}>{v}</KV>
              ))}
            </KVList>
          ) : (
            <p className="text-muted-foreground">No fields could be extracted from the document.</p>
          )}

          {ex.missingFields?.length > 0 && (
            <p className="field-label">
              Not detected: {ex.missingFields.map((f) => FIELD_LABELS[f] || f).join(", ")}. Missing fields lower
              confidence; they are not, by themselves, evidence of a problem.
            </p>
          )}

          {ex.suspiciousObservations?.length > 0 && (
            <div className="rounded-xl border border-warning/30 bg-warning/10 p-3">
              <p className="mb-1 font-bold text-warning">Observations to review</p>
              <ul className="list-disc space-y-0.5 pl-5">
                {ex.suspiciousObservations.map((o, i) => <li key={i}>{o}</li>)}
              </ul>
            </div>
          )}

          {ex.warnings?.length > 0 && (
            <ul className="field-label list-disc space-y-0.5 pl-5">
              {ex.warnings.map((w, i) => <li key={i}>{w}</li>)}
            </ul>
          )}

          {ex.note && <TermHint>{ex.note}</TermHint>}
        </div>
      </Panel>

      <p className="field-label">{result.disclaimer}</p>
    </div>
  );
}
