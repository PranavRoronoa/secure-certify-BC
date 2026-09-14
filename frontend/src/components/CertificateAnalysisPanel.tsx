import { ReactNode, useState } from "react";
import {
  Sparkles,
  FileSearch,
  ShieldAlert,
  ShieldCheck,
  ShieldQuestion,
  ChevronDown,
  Workflow,
  ArrowRight,
  Compass,
  Circle,
  CheckCircle2,
  Loader2,
} from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import { cn } from "@/lib/utils";
import { AiModelStatusBadge } from "@/components/CertificateBadges";
import { AiAdvisoryPanel } from "@/components/AiAdvisoryPanel";
import { AiAdvisory, CertificateAnalysis } from "@/lib/certificateAccess";

/**
 * Presentation layer for the Certificate Analysis dialog (Phase: UI polish).
 *
 * Pulls the existing dialog body out of Certificates.tsx into a dedicated
 * component so the risk hero / compact signals / disclosure sections stay
 * readable on their own. No values are computed here beyond simple display
 * formatting — every field rendered is a field `fetchCertificateAnalysis`
 * already returned. Missing-is-not-zero and advisory-is-not-a-verdict stay
 * exactly as strict as they were in the markup this replaces.
 *
 * The default view is deliberately narrow: risk hero, a couple of plain
 * status chips, the recap sentence, the recommended next step, and a
 * three-question assistant. Everything else that was previously always
 * visible (the technical pipeline breakdown, fraud probability, anomaly
 * score) still exists — it now lives behind "View details", the same place
 * the rule-based findings and AI advisory block already lived.
 */

// Certificate lifecycle state this panel needs to phrase "what did we check"
// and "what should you verify next" — a subset of what Certificates.tsx
// already holds for the card. `integrityResult` is undefined (not null) when
// no integrity check has run yet this session; that is deliberately distinct
// from a result that came back and reported something, and must not be
// guessed at.
export interface CertificateAnalysisContext {
  status: string;
  blockchainStatus?: string | null;
  integrityResult?: string | null;
}

// --- Scanning phase --------------------------------------------------------
//
// Shown in place of the plain "Running OCR and AI analysis..." spinner while
// the dialog's fetch is in flight. Purely decorative — it does not know
// whether any given stage has actually finished, it just choreographs a
// short (~1.5s) reveal of the stage names and then holds on the last one
// (with the scan-line still sweeping) until the real result arrives. All
// motion is CSS-driven with `animation-fill-mode: forwards`, so there is no
// timer/state to keep in sync with the fetch.
//
// `motion-reduce:`/`motion-safe:` are Tailwind's built-in
// `prefers-reduced-motion` variants — no JS check needed. A reduced-motion
// viewer gets a static label with a plain spinner instead of the sweep/step
// choreography.
const scanSteps = [
  "Reading document",
  "Matching fingerprint",
  "Checking ledger anchor",
  "Running advisory model",
] as const;

const SCAN_STEP_INTERVAL_MS = 400; // 4 steps * 400ms = 1.6s, under the ~2s budget

export const CertificateAnalysisScanning = () => (
  <div className="py-6">
    <div className="hidden motion-safe:flex flex-col items-center gap-5">
      <div className="relative flex h-14 w-14 items-center justify-center overflow-hidden rounded-lg border bg-muted/30">
        <FileSearch className="h-6 w-6 text-muted-foreground" />
        <span
          className="absolute inset-x-1 h-px bg-primary/70 animate-scan-sweep"
          aria-hidden="true"
        />
      </div>
      <ul className="flex w-full max-w-[240px] flex-col gap-2.5">
        {scanSteps.map((step, i) => (
          <li key={step} className="flex items-center gap-2.5 text-xs">
            <span className="relative flex h-4 w-4 shrink-0 items-center justify-center">
              <Circle className="absolute h-4 w-4 text-muted-foreground/30" />
              <CheckCircle2
                className="absolute h-4 w-4 text-success opacity-0 animate-step-check"
                style={{ animationDelay: `${i * SCAN_STEP_INTERVAL_MS}ms` }}
              />
            </span>
            <span
              className="text-muted-foreground animate-step-label"
              style={{ animationDelay: `${i * SCAN_STEP_INTERVAL_MS}ms` }}
            >
              {step}
            </span>
          </li>
        ))}
      </ul>
    </div>
    <div className="flex motion-safe:hidden items-center justify-center gap-2 text-sm text-muted-foreground">
      <Loader2 className="h-4 w-4 animate-spin" />
      Running OCR and AI analysis — this can take a few seconds...
    </div>
  </div>
);

const riskHeroStyles: Record<string, string> = {
  HIGH: "border-destructive/40 bg-destructive/5",
  MEDIUM: "border-warning/40 bg-warning/5",
  LOW: "border-success/40 bg-success/5",
};

const riskHeroIcon: Record<string, typeof ShieldAlert> = {
  HIGH: ShieldAlert,
  MEDIUM: ShieldAlert,
  LOW: ShieldCheck,
};

const riskHeroIconClass: Record<string, string> = {
  HIGH: "text-destructive",
  MEDIUM: "text-warning",
  LOW: "text-success",
};

// Compact chip used in the signal/status row. Deliberately small and
// low-contrast — this is a status strip, not a second verdict.
const SignalChip = ({
  icon: Icon,
  label,
  children,
}: {
  icon: typeof Sparkles;
  label: string;
  children: ReactNode;
}) => (
  <div className="flex items-center gap-2 rounded-md border bg-muted/30 px-2.5 py-2 text-xs">
    <Icon className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
    <div className="flex min-w-0 flex-1 items-center justify-between gap-2">
      <span className="text-muted-foreground">{label}</span>
      <span className="font-medium">{children}</span>
    </div>
  </div>
);

const SectionDisclosure = ({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) => (
  <Collapsible>
    <CollapsibleTrigger asChild>
      <Button
        variant="ghost"
        size="sm"
        className="w-full justify-between px-2 font-medium [&[data-state=open]>svg]:rotate-180"
      >
        <span>{label}</span>
        <ChevronDown className="h-3.5 w-3.5 shrink-0" />
      </Button>
    </CollapsibleTrigger>
    <CollapsibleContent className="space-y-2 px-2 pb-2 pt-1">{children}</CollapsibleContent>
  </Collapsible>
);

// --- "How SecureCertify checked this" (technical) --------------------------
//
// One row per stage of the pipeline that can actually be checked. Each
// stage's status comes only from data this panel already has; a stage that
// has not run yet in this session (e.g. no integrity check performed) says
// so rather than guessing. Deliberately five independent rows, not one
// combined score. Lives inside "View details" now — see
// CertificateAnalysisPanel below — so a first-time reader isn't shown a
// pipeline diagram before they've seen the result it explains.
const workflowTone = {
  success: "text-success",
  warning: "text-warning",
  destructive: "text-destructive",
  muted: "text-muted-foreground",
} as const;

const WorkflowRow = ({
  label,
  value,
  tone,
}: {
  label: string;
  value: string;
  tone: keyof typeof workflowTone;
}) => (
  <div className="flex items-center justify-between gap-2 rounded-md px-2 py-1 text-xs">
    <span className="text-muted-foreground">{label}</span>
    <span className={cn("font-medium", workflowTone[tone])}>{value}</span>
  </div>
);

function describeIntegrityStage(integrityResult?: string | null): { value: string; tone: keyof typeof workflowTone } {
  switch (integrityResult) {
    case "MATCH":
      return { value: "Verified", tone: "success" };
    case "MISMATCH":
      return { value: "Tampered", tone: "destructive" };
    case "FILE_MISSING":
      return { value: "File missing", tone: "destructive" };
    case "NO_FINGERPRINT":
      return { value: "No fingerprint on record", tone: "muted" };
    default:
      // undefined: no integrity check has been run yet this session. This is
      // not the same as "unknown result" — nothing has been asked yet.
      return { value: "Not checked yet", tone: "muted" };
  }
}

function describeOcrStage(ocrStatus: CertificateAnalysis["ocrStatus"], hasOcrData: boolean): { value: string; tone: keyof typeof workflowTone } {
  switch (ocrStatus) {
    case "completed":
      return hasOcrData ? { value: "Completed", tone: "success" } : { value: "Completed — no fields extracted", tone: "muted" };
    case "failed":
      return { value: "Failed", tone: "warning" };
    case "unsupported_format":
      return { value: "Unsupported file format", tone: "muted" };
    default:
      return { value: "Not available", tone: "muted" };
  }
}

function describeAiStage(ai?: AiAdvisory | null): { value: string; tone: keyof typeof workflowTone } {
  if (!ai) return { value: "No advisory recorded", tone: "muted" };
  switch (ai.modelStatus) {
    case "ready":
      return { value: "Model ready", tone: "success" };
    case "degraded":
      return { value: "Model degraded", tone: "warning" };
    case "error":
      return { value: "Model error", tone: "destructive" };
    case "unavailable":
      return { value: "Model unavailable", tone: "muted" };
    default:
      return { value: "Status unknown", tone: "muted" };
  }
}

function describeBlockchainStage(blockchainStatus?: string | null): { value: string; tone: keyof typeof workflowTone } {
  switch (blockchainStatus) {
    case "anchored":
      return { value: "Anchored", tone: "success" };
    case "revoke_pending":
      return { value: "Sync pending", tone: "warning" };
    case "superseded":
      return { value: "Superseded", tone: "muted" };
    default:
      return { value: "Not anchored", tone: "muted" };
  }
}

function describeStatusStage(status: string): { value: string; tone: keyof typeof workflowTone } {
  if (status === "revoked") return { value: "Revoked", tone: "destructive" };
  if (status === "issued") return { value: "Issued", tone: "success" };
  return { value: status || "Unknown", tone: "muted" };
}

const pipelineStages = ["Document", "SHA-256 Fingerprint", "OCR / Rule-Based", "AI Advisory", "Blockchain Record", "Certificate Status"];

const HowThisWasChecked = ({
  data,
  context,
}: {
  data: CertificateAnalysis;
  context: CertificateAnalysisContext;
}) => {
  const ai = data.aiAnalysis?.ai;
  const sha256 = describeIntegrityStage(context.integrityResult);
  const ocr = describeOcrStage(data.ocrStatus, !!data.ocrData);
  const aiStage = describeAiStage(ai);
  const chain = describeBlockchainStage(context.blockchainStatus);
  const status = describeStatusStage(context.status);

  return (
    <div className="rounded-lg border p-3 space-y-2.5">
      <p className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
        <Workflow className="h-3.5 w-3.5" />
        How SecureCertify checked this
      </p>
      <div className="flex flex-wrap items-center gap-x-1 gap-y-1 text-[10px] text-muted-foreground">
        {pipelineStages.map((stage, i) => (
          <span key={stage} className="flex items-center gap-1">
            <span className="rounded bg-muted px-1.5 py-0.5">{stage}</span>
            {i < pipelineStages.length - 1 && <ArrowRight className="h-2.5 w-2.5 shrink-0" />}
          </span>
        ))}
      </div>
      <div className="divide-y rounded-md border">
        <WorkflowRow label="SHA-256" value={sha256.value} tone={sha256.tone} />
        <WorkflowRow label="OCR" value={ocr.value} tone={ocr.tone} />
        <WorkflowRow label="AI Advisory" value={aiStage.value} tone={aiStage.tone} />
        <WorkflowRow label="Blockchain" value={chain.value} tone={chain.tone} />
        <WorkflowRow label="Certificate Status" value={status.value} tone={status.tone} />
      </div>
      <p className="text-[10px] text-muted-foreground">
        These are complementary checks, not one combined score: SHA-256 checks file integrity, AI
        is advisory only, blockchain records the fingerprint, and certificate status determines
        validity.
      </p>
    </div>
  );
};

// --- Recommended next step + AI Certificate Assistant ----------------------
//
// getRecommendedNextStep is the single source of truth for "what should you
// check next" — used both in the always-visible recommendation line below
// the hero and as the assistant's answer to the same question, so the two
// can never say different things.
export function getRecommendedNextStep(
  context: CertificateAnalysisContext,
  ai?: AiAdvisory | null,
): string {
  if (context.status === "revoked") {
    return "This certificate is revoked. Do not treat it as valid. Review the certificate status and revocation information.";
  }
  if (context.blockchainStatus === "superseded") {
    return "This certificate has been superseded. Use the newer certificate version for current verification.";
  }
  if (context.integrityResult === "MISMATCH") {
    return "Integrity mismatch detected. Review the certificate file and integrity result before relying on this certificate.";
  }
  if (context.integrityResult === "FILE_MISSING") {
    return "The certificate file could not be read for an integrity check. Confirm the file is available, then re-check integrity.";
  }
  if (!context.blockchainStatus) {
    return "Recommended next step: Create a Blockchain Anchor to record the certificate's SHA-256 fingerprint on the tamper-evident ledger.";
  }
  if (context.blockchainStatus === "anchored" || context.blockchainStatus === "revoke_pending") {
    return "Recommended next step: Verify the Blockchain Record and confirm certificate integrity.";
  }
  if (!ai?.available || ai?.modelStatus === "unavailable" || ai?.modelStatus === "error") {
    return "AI analysis was unavailable. Continue with certificate status and SHA-256 integrity verification, which remain authoritative.";
  }
  return "Certificate analysis completed. Continue with certificate status and SHA-256 integrity verification for authoritative verification.";
}

// Answers "How was this checked?" — kept short and in plain language. Only
// reports whether OCR ran and whether an AI classifier ran; the technical
// pipeline breakdown itself lives in the "View details" disclosure below,
// not repeated here.
function describeHowThisWasChecked(data: CertificateAnalysis): string {
  const ai = data.aiAnalysis?.ai;
  const ocrSentence =
    data.ocrStatus === "completed"
      ? "OCR read the document's text so the rule-based checks below could run on it."
      : data.ocrStatus === "unsupported_format"
        ? "OCR did not run because this file format isn't supported for text extraction — a format limitation, not a finding."
        : data.ocrStatus === "failed"
          ? "OCR was attempted but couldn't extract text, so field-level checks could not run."
          : "No OCR data is recorded for this certificate yet.";

  const aiSentence = ai?.available
    ? "An advisory AI classifier also reviewed the document and added a separate signal — it does not vote on the result above."
    : "No AI advisory classifier ran for this analysis.";

  return [
    "SecureCertify checked this certificate using document rules and available OCR/AI analysis.",
    ocrSentence,
    aiSentence,
    "File integrity (SHA-256) and certificate status are checked separately, and remain authoritative.",
  ].join(" ");
}

// Answers "Did anything unusual appear?" — reports only the rule-based
// findings that are already computed and shown (in full) further down the
// dialog. An available AI signal is only mentioned when it actually ran, so
// an unavailable model is never read as "nothing unusual" by omission — see
// describeHowThisWasChecked above, which already states plainly when no AI
// classifier ran at all.
function describeAnythingUnusual(data: CertificateAnalysis): string {
  const analysis = data.aiAnalysis;
  if (!analysis) {
    return "No analysis has been run yet, so there is nothing to report. Run the analysis to check for unusual findings.";
  }
  const { findings } = analysis;
  const ai = analysis.ai;

  if (findings.length === 0) {
    const aiNote = ai?.available ? " The advisory AI signal did not flag anything either." : "";
    return `No unusual findings were detected in this document.${aiNote}`;
  }

  const onlyOcrLimitations = findings.every((f) => f.type.startsWith("ocr_"));
  const counts: Record<string, number> = {};
  findings.forEach((f) => {
    counts[f.severity] = (counts[f.severity] || 0) + 1;
  });
  const severitySummary = (["HIGH", "MEDIUM", "LOW"] as const)
    .filter((sev) => counts[sev])
    .map((sev) => `${counts[sev]} ${sev.toLowerCase()}`)
    .join(", ");
  const plural = findings.length === 1 ? "" : "s";

  if (onlyOcrLimitations) {
    return `${findings.length} finding${plural} raised (${severitySummary} severity), but these reflect limitations of automated OCR — such as an unsupported format or a field that could not be read — not evidence the certificate is forged.`;
  }

  return `${findings.length} finding${plural} detected (${severitySummary} severity). This does not mean the certificate is fraudulent — review the finding${plural} below before making a decision.`;
}

type AssistantPromptKey = "how" | "unusual" | "next";

const assistantPrompts: { key: AssistantPromptKey; label: string; icon: typeof FileSearch }[] = [
  { key: "how", label: "How was this checked?", icon: FileSearch },
  { key: "unusual", label: "Did anything unusual appear?", icon: ShieldAlert },
  { key: "next", label: "What should I do next?", icon: Compass },
];

const AiCertificateAssistant = ({
  data,
  context,
}: {
  data: CertificateAnalysis;
  context: CertificateAnalysisContext;
}) => {
  const [open, setOpen] = useState<AssistantPromptKey | null>(null);

  const answers: Record<AssistantPromptKey, string> = {
    how: describeHowThisWasChecked(data),
    unusual: describeAnythingUnusual(data),
    next: getRecommendedNextStep(context, data.aiAnalysis?.ai),
  };

  return (
    <div className="rounded-lg border p-3 space-y-2.5">
      <div>
        <p className="flex items-center gap-1.5 text-xs font-semibold text-foreground">
          <Sparkles className="h-3.5 w-3.5" />
          AI Certificate Assistant
        </p>
        <p className="text-[11px] text-muted-foreground">
          Understand this analysis and decide what to check next.
        </p>
      </div>
      <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3">
        {assistantPrompts.map(({ key, label, icon: Icon }) => (
          <Button
            key={key}
            type="button"
            variant={open === key ? "secondary" : "outline"}
            size="sm"
            className="h-auto justify-start whitespace-normal px-2 py-1.5 text-left text-xs font-normal"
            onClick={() => setOpen((prev) => (prev === key ? null : key))}
          >
            <Icon className="mr-1.5 h-3.5 w-3.5 shrink-0" />
            {label}
          </Button>
        ))}
      </div>
      {open && (
        <div className="rounded-md bg-muted/40 p-2.5 text-xs text-foreground/90">
          {answers[open]}
        </div>
      )}
    </div>
  );
};

// The lead sentence for the result phase — a direct, first-person answer
// synthesizing the four signals this dialog already renders in full further
// down (rule-based risk level, rule-based findings, AI advisory status, OCR
// status). Every clause reads a value the API already returned; nothing here
// is a new computation or an invented finding/score.
function buildResultSummary(data: CertificateAnalysis): string {
  const ai = data.aiAnalysis?.ai;
  const riskLevel = data.aiAnalysis?.riskLevel;
  const findings = data.aiAnalysis?.findings ?? [];

  const riskClause = riskLevel
    ? `this document came back as ${riskLevel.toLowerCase()} risk`
    : "I wasn't able to determine a rule-based risk level for this document";
  const findingsClause =
    findings.length === 0
      ? "with no rule-based findings"
      : `with ${findings.length} rule-based finding${findings.length === 1 ? "" : "s"} raised`;

  const ocrClause =
    data.ocrStatus === "completed"
      ? data.ocrData
        ? "OCR successfully read the document"
        : "OCR ran but didn't extract any fields"
      : data.ocrStatus === "failed"
        ? "OCR attempted to read the document but failed"
        : data.ocrStatus === "unsupported_format"
          ? "OCR couldn't run because this file format isn't supported"
          : "no OCR data is available for this document";

  const aiClause = !ai?.available
    ? "no AI advisory model ran for this analysis"
    : ai.modelStatus === "ready"
      ? "the advisory AI model is ready and added a separate signal"
      : ai.modelStatus === "degraded"
        ? "the advisory AI model ran in a degraded state"
        : ai.modelStatus === "error"
          ? "the advisory AI model returned an error"
          : ai.modelStatus === "unavailable"
            ? "the advisory AI model was unavailable"
            : "the advisory AI model's status is unknown";

  return `Here's what I found: ${riskClause}, ${findingsClause}. ${ocrClause}, and ${aiClause}.`;
}

export const CertificateAnalysisPanel = ({
  data,
  context,
  onRerun,
}: {
  data: CertificateAnalysis;
  context: CertificateAnalysisContext;
  onRerun: () => void;
}) => {
  const ai = data.aiAnalysis?.ai;
  const riskLevel = data.aiAnalysis?.riskLevel;
  const score = data.aiAnalysis?.score;
  const findings = data.aiAnalysis?.findings ?? [];

  const ocrLabel =
    data.ocrStatus === "completed"
      ? data.ocrData
        ? "Completed"
        : "Completed — no fields extracted"
      : data.ocrStatus === "failed"
        ? "Failed"
        : data.ocrStatus === "unsupported_format"
          ? "Unsupported file format"
          : "Not available";

  // A revoked certificate must never read as "safe" via the risk score's
  // green/success styling — status and validity are a separate signal from
  // the rule-based risk score and take visual precedence over it wherever
  // both could otherwise render together. This overrides the score's color
  // regardless of what the numeric score/level actually is.
  const isRevoked = context.status === "revoked";
  const RiskIcon = (riskLevel && riskHeroIcon[riskLevel]) || ShieldQuestion;
  const iconStyle = isRevoked
    ? "text-muted-foreground"
    : (riskLevel && riskHeroIconClass[riskLevel]) || "text-muted-foreground";

  const recommendedNextStep = getRecommendedNextStep(context, ai);
  const resultSummary = buildResultSummary(data);

  return (
    <div className="space-y-4">
      {/* Lead answer: a direct, first-person synthesis of the four signals
          below (risk level, rule-based findings, OCR status, AI model
          status) — see buildResultSummary. This replaces the old
          badges-first hero as the first thing a reader sees. The amber
          border on a revoked certificate is a status cue, distinct from the
          (now neutral) risk icon — it never borrows the risk score's own
          green/amber/red vocabulary. */}
      <div
        className={cn(
          "flex items-start gap-2.5 rounded-lg border p-3.5",
          isRevoked && "border-warning/50",
        )}
      >
        <RiskIcon className={cn("mt-0.5 h-5 w-5 shrink-0", iconStyle)} />
        <p className="text-sm text-foreground/90">{resultSummary}</p>
      </div>

      {/* Recommended next step stays visible above the fold — it's the one
          actionable line, kept out of the technical-details toggle below. */}
      <div className="flex items-start gap-2 rounded-md border bg-muted/30 px-3 py-2 text-xs">
        <Compass className="mt-0.5 h-3.5 w-3.5 shrink-0 text-muted-foreground" />
        <p>
          <span className="font-medium text-foreground">Recommended next step: </span>
          {recommendedNextStep.replace(/^Recommended next step:\s*/, "")}
        </p>
      </div>

      <AiCertificateAssistant data={data} context={context} />

      <Collapsible>
        <CollapsibleTrigger asChild>
          <Button
            variant="outline"
            size="sm"
            className="w-full justify-between [&[data-state=open]>svg]:rotate-180"
          >
            Show technical details
            <ChevronDown className="h-4 w-4" />
          </Button>
        </CollapsibleTrigger>
        <CollapsibleContent className="space-y-1 pt-4">
          <div className="grid grid-cols-1 gap-1.5 pb-2 sm:grid-cols-3">
            <SignalChip icon={ShieldAlert} label="Risk score">
              {/* A revoked certificate's score never renders in
                  success/green — status overrides the score's own color
                  regardless of the number, so a revoked cert can't read as
                  "safe" from this badge alone. */}
              <Badge
                variant={
                  isRevoked
                    ? "outline"
                    : riskLevel === "HIGH"
                      ? "destructive"
                      : riskLevel === "MEDIUM"
                        ? "warning"
                        : riskLevel === "LOW"
                          ? "success"
                          : "outline"
                }
                className={cn("text-[10px]", isRevoked && "border-warning/60 text-warning")}
              >
                {typeof score === "number" ? `${score}/100` : "N/A"}
              </Badge>
            </SignalChip>
            <SignalChip icon={Sparkles} label="AI model">
              <AiModelStatusBadge status={ai?.modelStatus} />
            </SignalChip>
            <SignalChip icon={FileSearch} label="OCR">
              {ocrLabel}
            </SignalChip>
          </div>

          <SectionDisclosure label="Verification pipeline">
            <HowThisWasChecked data={data} context={context} />
          </SectionDisclosure>

          <SectionDisclosure label="Rule-based findings">
            <p className="text-sm text-muted-foreground">{data.aiAnalysis?.recommendation}</p>
            {findings.length > 0 ? (
              findings.map((f, i) => (
                <div key={i} className="border rounded-lg p-2 text-xs space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-medium">{f.type.replace(/_/g, " ")}</span>
                    <Badge variant={f.severity === "HIGH" ? "destructive" : "secondary"} className="text-[10px]">
                      {f.severity}
                    </Badge>
                  </div>
                  <p className="text-muted-foreground">{f.message}</p>
                </div>
              ))
            ) : (
              <p className="text-xs text-muted-foreground">No rule-based findings were raised.</p>
            )}
          </SectionDisclosure>

          <SectionDisclosure label="AI advisory">
            <AiAdvisoryPanel ai={ai} />
          </SectionDisclosure>

          <SectionDisclosure label="Extracted information (OCR)">
            <div className="space-y-1 text-xs">
              <p className="font-medium text-muted-foreground">OCR status: {data.ocrStatus}</p>
              {data.ocrData ? (
                <div className="grid grid-cols-2 gap-1">
                  {(["studentName", "certificateName", "institution", "course", "issueDate", "completionDate", "certificateNumber", "grade"] as const).map((key) => (
                    <div key={key}>
                      <span className="text-muted-foreground">{key}: </span>
                      <span>{data.ocrData?.[key] || "—"}</span>
                      {typeof data.ocrData?.confidence?.[key] === "number" && (
                        <span className="text-muted-foreground"> ({Math.round(data.ocrData.confidence[key] * 100)}%)</span>
                      )}
                    </div>
                  ))}
                </div>
              ) : (
                <p className="text-muted-foreground">No OCR data available for this file.</p>
              )}
            </div>
          </SectionDisclosure>

          <p className="text-[10px] text-muted-foreground italic pt-3 mt-2 border-t">
            {data.aiAnalysis?.disclaimer}
          </p>

          <Button variant="ghost" size="sm" className="w-full" onClick={onRerun}>
            Re-run analysis
          </Button>
        </CollapsibleContent>
      </Collapsible>
    </div>
  );
};
