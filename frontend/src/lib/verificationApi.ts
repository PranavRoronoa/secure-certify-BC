import type { SecuritySummaryData } from "@/components/SecuritySummary";
// Client for the AI-assisted upload verification endpoint
// (POST /api/certificate-verification/upload).
//
// The server owns every decision: this module only uploads the file (with
// progress) and narrows the typed response. The AI extraction shown here is
// advisory; the `result` is computed server-side from the certificate record
// plus SHA-256 integrity, the ledger and the lifecycle — never from the AI.

// API base URL. Empty string (Docker/nginx same-origin) sends requests to the
// current origin, which the reverse proxy forwards to the backend. Falls back
// to the local dev backend when VITE_API_URL is not set at build time.
const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:3001";

export const VERIFICATION_RESULTS = [
  "VERIFIED",
  "RECORD_MATCH_FILE_DIFFERENT",
  "POSSIBLE_MODIFICATION",
  "CERTIFICATE_NOT_FOUND",
  "NEEDS_MANUAL_REVIEW",
  "REVOKED",
  "EXPIRED",
  "SUPERSEDED",
  "DRAFT",
  "FILE_INTEGRITY_MISMATCH",
] as const;

export type VerificationResultType = (typeof VERIFICATION_RESULTS)[number] | (string & {});

export type FieldComparisonStatus = "match" | "mismatch" | "missing" | "not_on_record" | (string & {});

export interface FieldComparisonRow {
  field: string;
  extractedValue: string | null;
  recordValue: string | null;
  status: FieldComparisonStatus;
}

export interface ExtractionBlock {
  available: boolean;
  status: string;
  fields: Record<string, string | null>;
  confidence: number | null;
  missingFields: string[];
  suspiciousObservations: string[];
  warnings: string[];
  extractedTextLength: number;
  model: { name: string | null; mode: string | null } | null;
  error: { code: string; message: string } | null;
  note: string | null;
}

export interface MatchBlock {
  found: boolean;
  matchedBy: string | null;
  candidateCount: number | null;
  ambiguous?: boolean;
  /** The server kept the record's contents back: this account has no claim on it. */
  detailsWithheld?: boolean;
  certificateId?: string | null;
  certificateName?: string | null;
  studentUid?: string | null;
  issuedAt?: string | null;
  validUntil?: string | null;
  fieldComparison?: FieldComparisonRow[];
}

export interface VerificationResult {
  result: VerificationResultType;
  reasons: string[];
  manualReviewRecommended: boolean;
  flags: string[];
  confidenceThreshold: number;
  extraction: ExtractionBlock;
  match: MatchBlock;
  integrity: { result: string; storedFile: string | null };
  ledger: { result: string; anchoredAt: string | null };
  security?: SecuritySummaryData | null;
  lifecycle: { result: string; validUntil: string | null; supersededBy: unknown };
  file: { fileType: string; sizeBytes: number | null; sha256Prefix: string | null };
  disclaimer: string;
}

// Uploads a file for verification, reporting upload progress (0-100). Uses XHR
// because fetch cannot report upload progress in the browser.
export function verifyUploadedCertificate(
  file: File,
  onProgress?: (percent: number) => void,
): Promise<VerificationResult> {
  return new Promise((resolve, reject) => {
    const token = localStorage.getItem("supabase.auth.token") || "";
    const form = new FormData();
    form.append("file", file);

    const xhr = new XMLHttpRequest();
    xhr.open("POST", `${API_URL}/api/certificate-verification/upload`);
    xhr.setRequestHeader("Authorization", `Bearer ${token}`);

    if (xhr.upload && onProgress) {
      xhr.upload.onprogress = (e) => {
        if (e.lengthComputable) onProgress(Math.round((e.loaded / e.total) * 100));
      };
    }

    xhr.onload = () => {
      let body: { data?: VerificationResult; error?: string } = {};
      try {
        body = JSON.parse(xhr.responseText || "{}");
      } catch {
        return reject(new Error("The server returned an unreadable response."));
      }
      if (xhr.status >= 200 && xhr.status < 300 && body.data) {
        resolve(body.data);
      } else {
        reject(new Error(body.error || `Verification failed (${xhr.status})`));
      }
    };
    xhr.onerror = () => reject(new Error("Could not reach the verification service."));
    xhr.ontimeout = () => reject(new Error("The verification request timed out."));
    xhr.timeout = 120_000;

    xhr.send(form);
  });
}

// Human-facing copy for each verdict. Kept here so the page and any future
// surface describe a status identically.
export const RESULT_META: Record<
  string,
  { label: string; tone: "success" | "warning" | "danger" | "neutral"; explanation: string }
> = {
  VERIFIED: {
    label: "Verified",
    tone: "success",
    explanation:
      "The uploaded file matches the original certificate on record and the certificate is currently valid.",
  },
  RECORD_MATCH_FILE_DIFFERENT: {
    label: "Record match — different file",
    tone: "warning",
    explanation:
      "The certificate details match an existing record, but the uploaded file is not the exact original on file (for example a scan, screenshot or re-export). This is common and is not, by itself, evidence of a fake.",
  },
  POSSIBLE_MODIFICATION: {
    label: "Possible modification",
    tone: "danger",
    explanation:
      "A record was matched but one or more key fields differ from it. The document may have been edited. A person should review it.",
  },
  CERTIFICATE_NOT_FOUND: {
    label: "Not found",
    tone: "danger",
    explanation:
      "No certificate record on this platform matched the uploaded file. It may not have been issued here.",
  },
  NEEDS_MANUAL_REVIEW: {
    label: "Needs manual review",
    tone: "warning",
    explanation:
      "The document could not be analysed confidently, or more than one record could apply. A person should confirm it.",
  },
  REVOKED: {
    label: "Revoked",
    tone: "danger",
    explanation: "The matched certificate has been revoked and should not be relied upon.",
  },
  EXPIRED: {
    label: "Expired",
    tone: "warning",
    explanation: "The matched certificate has passed its valid-until date.",
  },
  SUPERSEDED: {
    label: "Superseded",
    tone: "warning",
    explanation: "The matched certificate has been replaced by a newer certificate.",
  },
  DRAFT: {
    label: "Not issued",
    tone: "neutral",
    explanation: "The matched certificate is still a draft. It has not been issued and should not be relied upon.",
  },
  FILE_INTEGRITY_MISMATCH: {
    label: "File integrity mismatch",
    tone: "danger",
    explanation:
      "The stored original for this record no longer matches its recorded fingerprint. The record itself needs investigation.",
  },
};
