import { Badge } from "@/components/ui/badge";
import { AiRiskSignalBadge, AiModelStatusBadge } from "@/components/CertificateBadges";
import { AiAdvisory } from "@/lib/certificateAccess";

// --- Advisory ML block (Phase 3A) -----------------------------------------
//
// Rendered BESIDE the rule-based verdict, never merged into it. The model does
// not vote on riskLevel/score/findings and this section must not let a reader
// think it does, so it carries its own heading, its own badge vocabulary and
// the server's own advisory note verbatim underneath.
//
// Nothing here is invented: every value shown is a field the server actually
// returned. A missing score renders as "not reported", never 0% — "0%" would
// read as a clean bill of health, which is the opposite of "no signal". Model
// provenance (artifact SHA-256, schema fingerprints, pipeline internals) is
// typed in certificateAccess.ts but deliberately never displayed.
export const AiAdvisoryPanel = ({ ai }: { ai?: AiAdvisory | null }) => {
  // Analyses cached before Phase 3A have no `ai` block at all. Say so plainly
  // rather than rendering an empty model card that implies one ran.
  if (!ai) {
    return (
      <div className="border-t pt-3 space-y-1 text-xs">
        <p className="font-medium text-muted-foreground">ML advisory</p>
        <p className="text-muted-foreground">
          No machine-learning advisory was recorded for this analysis. The rule-based result
          above is unaffected.
        </p>
      </div>
    );
  }

  // "ready"/"degraded" are the only states in which a model actually scored the
  // document; "unavailable"/"error" — and any state a future server adds — are
  // not scored, and neither is a null score under a state that claims it was.
  const scored =
    (ai.modelStatus === "ready" || ai.modelStatus === "degraded") &&
    typeof ai.fraudProbability === "number";
  const flags = ai.evidence?.flags ? Object.entries(ai.evidence.flags) : [];

  return (
    <div className="border-t pt-3 space-y-2">
      <div className="flex items-center justify-between gap-2">
        <p className="text-xs font-medium text-muted-foreground">
          ML advisory — separate from the rule-based analysis above
        </p>
        <AiModelStatusBadge status={ai.modelStatus} />
      </div>

      <div className="flex items-center justify-between">
        <span className="text-sm font-medium">Model risk signal</span>
        <AiRiskSignalBadge level={ai.riskLevel} />
      </div>

      <div className="grid grid-cols-2 gap-1 text-xs">
        <div>
          <span className="text-muted-foreground">Fraud probability: </span>
          <span>
            {typeof ai.fraudProbability === "number"
              ? `${Math.round(ai.fraudProbability * 100)}%`
              : "not reported"}
          </span>
        </div>
        <div>
          {/*
            Raw isolation-forest output. It is not a probability and is not
            calibrated to 0..1, so it is shown as the number it is rather than
            dressed up as a percentage next to the one that is.
          */}
          <span className="text-muted-foreground">Anomaly score (uncalibrated): </span>
          <span>
            {typeof ai.anomalyScore === "number" ? ai.anomalyScore.toFixed(3) : "not reported"}
          </span>
        </div>
      </div>

      {!scored && (
        <p className="text-xs text-muted-foreground">
          No model scored this certificate, so there is no machine-learning signal either way.
        </p>
      )}

      {ai.error?.message && <p className="text-xs text-destructive">{ai.error.message}</p>}

      {ai.evidence && (
        <div className="space-y-1 text-xs">
          <p className="text-muted-foreground">
            {typeof ai.evidence.features_measured === "number" &&
            typeof ai.evidence.features_total === "number"
              ? `Measured ${ai.evidence.features_measured} of ${ai.evidence.features_total} document features.`
              : "Feature coverage was not reported."}
          </p>
          {flags.length > 0 && (
            <div className="flex flex-wrap gap-1">
              {flags.map(([name, value]) => (
                <Badge key={name} variant="outline" className="text-[10px] font-normal">
                  {name.replace(/_/g, " ")}: {String(value)}
                </Badge>
              ))}
            </div>
          )}
        </div>
      )}

      {ai.model?.name && (
        <p className="text-[10px] text-muted-foreground">
          Model: {ai.model.name}
          {ai.model.version ? ` (${ai.model.version})` : ""}
        </p>
      )}

      {/* The server's own advisory wording, reproduced rather than rephrased. */}
      <p className="text-[10px] text-muted-foreground italic">{ai.note}</p>
    </div>
  );
};
