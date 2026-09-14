// Rule-based advisory analysis over OCR output (server/ocr.cjs) plus a
// small amount of TRUSTED database context (the certificate owner's on-file
// name). This module never touches the database itself and never returns
// anything stronger than "potential inconsistency" / "requires review" —
// it must not, and does not, assert that a certificate is fake or forged.
// SHA-256 fingerprinting (server/fileAccess.cjs) remains the sole
// authoritative integrity check; this is a separate, non-authoritative
// advisory layer only.
//
// PHASE 3A: the trained model is merged in as a SEPARATE `ai` block.
//
// The rule-based riskLevel/score/findings above it are unchanged - the model
// does not vote on them. That is deliberate. The rules are deterministic,
// explainable and were what the product already showed; the model is a weak
// advisory signal (roughly 2% false positives at its HIGH band, catching under
// a fifth of this generator's forgeries) and folding it into a single number
// would make a reviewer unable to tell which layer said what. They are
// reported side by side so a disagreement is visible instead of averaged away.
//
// The `ai` block can never carry integrity, validity, revocation, authorization
// or ledger state: Python refuses to build such a response, server/mlInference
// re-checks and discards one that tries, and `summariseAiEnvelope` below only
// copies an explicit allow-list of fields.

const SEVERITY_SCORE = { LOW: 10, MEDIUM: 25, HIGH: 50 };

function parseDateLoose(str) {
  if (!str) return null;
  const d = new Date(str);
  return Number.isNaN(d.getTime()) ? null : d;
}

function normalizeNameWords(str) {
  return str.toLowerCase().replace(/[^a-z\s]/g, ' ').split(/\s+/).filter((w) => w.length > 2);
}

// Copies only what a reviewer needs, by allow-list. A response the model layer
// should never have produced cannot survive this, because nothing is copied
// wholesale.
function summariseAiEnvelope(envelope) {
  if (!envelope || typeof envelope !== 'object') {
    return {
      available: false,
      modelStatus: 'unavailable',
      riskLevel: 'UNKNOWN',
      fraudProbability: null,
      anomalyScore: null,
      model: null,
      evidence: null,
      error: null,
      advisory: true,
      authoritative: false,
      note:
        'No machine-learning analysis was performed for this certificate. '
        + 'Advisory model output only; it does not verify authenticity, integrity '
        + 'or validity. SHA-256 fingerprinting, the ledger record, revocation state '
        + 'and access authorization remain the only authoritative checks.',
    };
  }

  const scores = envelope.scores || {};
  const model = envelope.model || {};
  const indicators = Array.isArray(envelope.indicators) ? envelope.indicators : [];
  const evidenceIndicator = indicators.find((i) => i && i.code === 'evidence_summary');

  return {
    // "ready"/"degraded" mean a model actually scored the document.
    available: envelope.model_status === 'ready' || envelope.model_status === 'degraded',
    modelStatus: envelope.model_status || 'unavailable',
    // UNKNOWN is distinct from LOW and must stay that way: "no signal" and
    // "looked and found nothing" read very differently to a human.
    riskLevel: envelope.risk_level || 'UNKNOWN',
    // Null, never 0. A zero here would read as a clean bill of health.
    fraudProbability: typeof scores.fraud_probability === 'number' ? scores.fraud_probability : null,
    anomalyScore: typeof scores.anomaly_score === 'number' ? scores.anomaly_score : null,
    model: model && model.name ? {
      name: model.name,
      version: model.version || null,
      artifactSha256: model.artifact_sha256 || null,
      trainedAt: model.trained_at || null,
      pipelineStages: Array.isArray(model.pipeline_stages) ? model.pipeline_stages : [],
      featureSchemaVersion: model.feature_schema_version || null,
      featureSchemaFingerprint: model.feature_schema_fingerprint || null,
      modelView: model.model_view || null,
    } : null,
    evidence: evidenceIndicator ? evidenceIndicator.evidence || null : null,
    error: envelope.error ? {
      code: envelope.error.code || null,
      message: envelope.error.message || null,
    } : null,
    durationMs: typeof envelope.duration_ms === 'number' ? envelope.duration_ms : null,
    advisory: true,
    authoritative: false,
    note:
      'Advisory model output only. It does not verify authenticity, integrity or '
      + 'validity. SHA-256 fingerprinting, the ledger record, revocation state and '
      + 'access authorization remain the only authoritative checks.',
  };
}

function analyzeCertificate({ ocrStatus, ocrData, certificate, ownerFullName, aiEnvelope }) {
  const findings = [];

  if (ocrStatus === 'unsupported_format') {
    findings.push({
      type: 'ocr_unavailable',
      severity: 'LOW',
      message: 'OCR could not be performed on this file format; automated analysis is limited to database records only.',
      evidence: certificate?.file_type || 'unknown format',
    });
  } else if (ocrStatus === 'failed') {
    findings.push({
      type: 'ocr_failed',
      severity: 'MEDIUM',
      message: 'OCR text extraction failed for this certificate file; its content could not be reviewed automatically.',
      evidence: null,
    });
  } else if (ocrStatus === 'completed' && ocrData) {
    const expectedFields = ['studentName', 'certificateName', 'institution', 'issueDate'];
    for (const field of expectedFields) {
      if (!ocrData[field]) {
        findings.push({
          type: 'missing_field',
          severity: 'LOW',
          message: `Expected certificate field "${field}" could not be detected on the document — low confidence signal, not evidence of a problem by itself.`,
          evidence: null,
        });
      }
    }

    if (typeof ocrData.overallConfidence === 'number' && ocrData.overallConfidence < 0.55) {
      findings.push({
        type: 'low_ocr_confidence',
        severity: 'MEDIUM',
        message: 'Overall OCR confidence is low; extracted text may be unreliable and requires manual review.',
        evidence: `overallConfidence=${ocrData.overallConfidence}`,
      });
    }

    const keyFields = ['studentName', 'certificateName', 'institution'];
    for (const field of keyFields) {
      const fieldConfidence = ocrData.confidence?.[field];
      if (ocrData[field] && typeof fieldConfidence === 'number' && fieldConfidence < 0.5) {
        findings.push({
          type: 'low_field_confidence',
          severity: 'LOW',
          message: `The detected "${field}" value has low OCR confidence and may not be accurate.`,
          evidence: `${field}="${ocrData[field]}" (confidence=${fieldConfidence})`,
        });
      }
    }

    const issueDate = parseDateLoose(ocrData.issueDate);
    const completionDate = parseDateLoose(ocrData.completionDate);
    if (issueDate && completionDate && completionDate.getTime() > issueDate.getTime()) {
      findings.push({
        type: 'date_inconsistency',
        severity: 'MEDIUM',
        message: 'A completion date detected on the certificate appears to be after the issue date — a potential inconsistency requiring review.',
        evidence: `issueDate=${ocrData.issueDate}, completionDate=${ocrData.completionDate}`,
      });
    }

    if (ocrData.certificateNumber && !/[A-Za-z0-9]/.test(ocrData.certificateNumber)) {
      findings.push({
        type: 'malformed_reference_number',
        severity: 'LOW',
        message: 'The detected certificate/reference number does not resemble a typical identifier — may be an OCR error or a suspicious formatting signal.',
        evidence: ocrData.certificateNumber,
      });
    }

    if (ocrData.studentName && ownerFullName) {
      const ocrWords = new Set(normalizeNameWords(ocrData.studentName));
      const ownerWords = new Set(normalizeNameWords(ownerFullName));
      const overlap = [...ocrWords].some((w) => ownerWords.has(w));
      if (!overlap) {
        findings.push({
          type: 'name_mismatch',
          severity: 'MEDIUM',
          message: 'The student name detected on the certificate does not obviously match the name on file for the account that owns it. This is a potential inconsistency, not confirmation of fraud — OCR misreads are common.',
          evidence: `ocrName="${ocrData.studentName}", accountName="${ownerFullName}"`,
        });
      }
    }
  } else {
    findings.push({
      type: 'ocr_not_yet_available',
      severity: 'LOW',
      message: 'No OCR data is available for this certificate yet.',
      evidence: null,
    });
  }

  const score = Math.min(100, findings.reduce((sum, f) => sum + (SEVERITY_SCORE[f.severity] || 10), 0));
  const riskLevel = score >= 60 ? 'HIGH' : score >= 25 ? 'MEDIUM' : 'LOW';

  const summary = findings.length === 0
    ? 'No significant inconsistencies were detected by automated analysis.'
    : `${findings.length} potential issue${findings.length === 1 ? '' : 's'} identified by automated analysis; manual review is recommended.`;

  const recommendation = riskLevel === 'HIGH'
    ? 'Manual review strongly recommended before relying on this certificate. Multiple inconsistencies or a low-confidence extraction were detected.'
    : riskLevel === 'MEDIUM'
      ? 'Manual review recommended; some inconsistencies were detected that may warrant a closer look.'
      : 'No action required beyond standard review. This automated check found no notable issues.';

  return {
    riskLevel,
    score,
    findings,
    summary,
    recommendation,
    // The model's opinion, reported beside the rules rather than mixed into
    // them. `riskLevel`/`score` above are the rule-based verdict and are
    // computed exactly as they were before Phase 3A.
    ai: summariseAiEnvelope(aiEnvelope),
    disclaimer:
      'This analysis is automated and advisory only. It does not verify authenticity and must not be treated as proof of fraud or validity. SHA-256 fingerprinting and manual verification remain authoritative for integrity and trust.',
  };
}

export { analyzeCertificate, summariseAiEnvelope };
