// Certificate matching + field comparison + final verdict for the AI-assisted
// upload verification flow (server/routes/certificateVerification.js).
//
// DESIGN RULE (repeated across this codebase): the AI only extracts. Nothing in
// this module trusts the AI's opinion as proof. The final verdict is derived
// from the EXISTING certificate records plus the authoritative checks the app
// already owns — SHA-256 file integrity, the local hash-linked ledger, and the
// certificate lifecycle (services/fileAccess.js, ledger.js, lifecycle.js). The
// extracted fields are used only to FIND a candidate record and to explain a
// field-by-field comparison; they never, on their own, decide authenticity.
//
// This module is deliberately free of database and filesystem access so it can
// be unit-tested in isolation. `findCertificateMatch` takes an injected `repo`
// (backed by Mongoose in the route, a fake in tests). Every other function is
// pure.

// The result vocabulary. Kept here so the route, the tests and the frontend all
// name the same states and none invents one of its own.
const RESULT = {
  VERIFIED: 'VERIFIED',
  RECORD_MATCH_FILE_DIFFERENT: 'RECORD_MATCH_FILE_DIFFERENT',
  POSSIBLE_MODIFICATION: 'POSSIBLE_MODIFICATION',
  CERTIFICATE_NOT_FOUND: 'CERTIFICATE_NOT_FOUND',
  NEEDS_MANUAL_REVIEW: 'NEEDS_MANUAL_REVIEW',
  REVOKED: 'REVOKED',
  EXPIRED: 'EXPIRED',
  SUPERSEDED: 'SUPERSEDED',
  DRAFT: 'DRAFT',
  FILE_INTEGRITY_MISMATCH: 'FILE_INTEGRITY_MISMATCH',
};

// How a candidate record was located. Ordered strongest → weakest.
const MATCHED_BY = {
  FILE_HASH: 'file_hash',
  CERTIFICATE_ID: 'certificate_id',
  UID_AND_NAME: 'student_uid_and_name',
  STUDENT_UID: 'student_uid',
  NONE: null,
};

// ---------------------------------------------------------------------------
// Normalisation helpers
// ---------------------------------------------------------------------------

function normalizeText(str) {
  if (str === null || str === undefined) return '';
  return String(str)
    .toLowerCase()
    .replace(/[^a-z0-9\s]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function normalizeId(str) {
  if (str === null || str === undefined) return '';
  // IDs must be compared exactly, but tolerating surrounding whitespace and
  // case only. Internal punctuation (CERT-2026-00125) is preserved.
  return String(str).trim().toUpperCase();
}

// Levenshtein edit distance, iterative and allocation-light.
function editDistance(a, b) {
  if (a === b) return 0;
  if (!a.length) return b.length;
  if (!b.length) return a.length;
  let prev = new Array(b.length + 1);
  for (let j = 0; j <= b.length; j += 1) prev[j] = j;
  for (let i = 1; i <= a.length; i += 1) {
    let cur = [i];
    for (let j = 1; j <= b.length; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost);
    }
    prev = cur;
  }
  return prev[b.length];
}

// Similarity in [0,1] on normalised text. 1 = identical after normalisation.
function similarity(a, b) {
  const na = normalizeText(a);
  const nb = normalizeText(b);
  if (!na && !nb) return 1;
  if (!na || !nb) return 0;
  if (na === nb) return 1;
  const dist = editDistance(na, nb);
  const longest = Math.max(na.length, nb.length);
  return longest === 0 ? 1 : 1 - dist / longest;
}

// Token-overlap: do the two strings share any meaningful word? Names OCR badly
// and word order varies, so a shared surname is a stronger signal than raw edit
// distance for the name field specifically.
function tokenOverlap(a, b) {
  const wa = new Set(normalizeText(a).split(' ').filter((w) => w.length > 2));
  const wb = new Set(normalizeText(b).split(' ').filter((w) => w.length > 2));
  if (wa.size === 0 || wb.size === 0) return 0;
  let shared = 0;
  for (const w of wa) if (wb.has(w)) shared += 1;
  return shared / Math.min(wa.size, wb.size);
}

// ---------------------------------------------------------------------------
// Date parsing / comparison
// ---------------------------------------------------------------------------

const MONTHS = {
  jan: 1, feb: 2, mar: 3, apr: 4, may: 5, jun: 6,
  jul: 7, aug: 8, sep: 9, oct: 10, nov: 11, dec: 12,
};

function pad2(n) {
  return String(n).padStart(2, '0');
}

// Parses one date string into a set of candidate YYYY-MM-DD strings. A set,
// not a single value, because dd/mm vs mm/dd is genuinely ambiguous on a
// certificate — both interpretations are returned so a comparison can accept
// either rather than guessing wrong and reporting a false mismatch.
function parseDateCandidates(input) {
  const out = new Set();
  if (input === null || input === undefined) return out;
  const str = String(input).trim();
  if (!str) return out;

  const addYmd = (y, m, d) => {
    if (!y || !m || !d) return;
    if (m < 1 || m > 12 || d < 1 || d > 31) return;
    const yyyy = y < 100 ? 2000 + y : y;
    out.add(`${yyyy}-${pad2(m)}-${pad2(d)}`);
  };

  // ISO or Date-parseable (e.g. "April 10, 2026", full ISO timestamps).
  const native = new Date(str);
  if (!Number.isNaN(native.getTime()) && /\d{4}/.test(str)) {
    out.add(`${native.getUTCFullYear()}-${pad2(native.getUTCMonth() + 1)}-${pad2(native.getUTCDate())}`);
  }

  // YYYY-MM-DD / YYYY/MM/DD
  let m = str.match(/^(\d{4})[/\-.](\d{1,2})[/\-.](\d{1,2})$/);
  if (m) addYmd(Number(m[1]), Number(m[2]), Number(m[3]));

  // DD/MM/YYYY or MM/DD/YYYY (ambiguous → add both interpretations)
  m = str.match(/^(\d{1,2})[/\-.](\d{1,2})[/\-.](\d{2,4})$/);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    const y = Number(m[3]);
    addYmd(y, b, a); // day-first
    addYmd(y, a, b); // month-first
  }

  // 10-Apr-2026 / 10 April 2026
  m = str.match(/^(\d{1,2})[\s\-]([A-Za-z]{3,})[\s\-](\d{2,4})$/);
  if (m) {
    const mon = MONTHS[m[2].slice(0, 3).toLowerCase()];
    addYmd(Number(m[3]), mon, Number(m[1]));
  }

  // April 10, 2026 / Apr 10 2026
  m = str.match(/^([A-Za-z]{3,})\s+(\d{1,2}),?\s+(\d{4})$/);
  if (m) {
    const mon = MONTHS[m[1].slice(0, 3).toLowerCase()];
    addYmd(Number(m[3]), mon, Number(m[2]));
  }

  return out;
}

// Normalises any date-ish value (string or Date) to a single YYYY-MM-DD, or
// null. Used for the record side, which is a trusted Date/ISO string.
function toIsoDate(value) {
  if (!value) return null;
  const d = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(d.getTime())) return null;
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
}

// Compares an extracted date against a record date. Returns 'match',
// 'mismatch', or 'missing' (one side absent). Accepts any ambiguous parse.
function compareDate(extracted, recordValue) {
  const recIso = toIsoDate(recordValue);
  const cands = parseDateCandidates(extracted);
  if (!recIso && cands.size === 0) return 'missing';
  if (!recIso || cands.size === 0) return 'missing';
  return cands.has(recIso) ? 'match' : 'mismatch';
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

// Confidence thresholds for a fuzzy field to count as "consistent" rather than
// "mismatched". Deliberately lenient — OCR noise must not manufacture a
// mismatch, per the spec ("missing fields must not automatically mean fake").
const NAME_MATCH_THRESHOLD = 0.6;
const TEXT_MATCH_THRESHOLD = 0.7;

// Finds the single best candidate record for the extracted certificate.
//
// `repo` must expose async byHash(hash), byId(id), byUid(uid). Each returns a
// plain record object (or null / array). This module never imports Mongoose.
//
// Search order mirrors the spec: file hash, certificate id, uid+name, uid.
// Certificate id (and file hash) are authoritative locators; the name/uid paths
// can be ambiguous, which is reported rather than resolved by guessing.
async function findCertificateMatch({ extracted, uploadedHash, repo }) {
  const reasons = [];

  // 1. Exact original file: the uploaded bytes hash to a stored fingerprint.
  //    This needs no AI at all and is the strongest possible locator.
  if (uploadedHash) {
    const byHash = await repo.byHash(uploadedHash);
    if (byHash) {
      reasons.push('Uploaded file SHA-256 matches a stored certificate fingerprint.');
      return { match: byHash, matchedBy: MATCHED_BY.FILE_HASH, candidateCount: 1, ambiguous: false, reasons };
    }
  }

  // 2. Certificate ID (exact). The primary matching field per the spec.
  const certId = extracted && extracted.certificate_id;
  if (certId && normalizeId(certId)) {
    const byId = await repo.byId(String(certId).trim());
    if (byId) {
      reasons.push('Extracted certificate ID matches an existing record.');
      return { match: byId, matchedBy: MATCHED_BY.CERTIFICATE_ID, candidateCount: 1, ambiguous: false, reasons };
    }
    reasons.push('Extracted certificate ID was not found in the records.');
  }

  // 3/4. Student UID (+ certificate name to disambiguate).
  const uid = extracted && extracted.student_uid;
  if (uid && String(uid).trim()) {
    const byUid = await repo.byUid(String(uid).trim());
    const rows = Array.isArray(byUid) ? byUid : byUid ? [byUid] : [];
    if (rows.length === 1) {
      reasons.push('Matched by Student UID.');
      return { match: rows[0], matchedBy: MATCHED_BY.STUDENT_UID, candidateCount: 1, ambiguous: false, reasons };
    }
    if (rows.length > 1) {
      // Disambiguate by certificate name when one is available.
      const wantName = extracted.certificate_name;
      if (wantName) {
        const scored = rows
          .map((r) => ({ r, s: similarity(r.certificate_name, wantName) }))
          .sort((a, b) => b.s - a.s);
        if (scored[0].s >= TEXT_MATCH_THRESHOLD && (scored.length === 1 || scored[0].s - scored[1].s > 0.15)) {
          reasons.push('Matched by Student UID and certificate name.');
          return { match: scored[0].r, matchedBy: MATCHED_BY.UID_AND_NAME, candidateCount: rows.length, ambiguous: false, reasons };
        }
      }
      reasons.push(`Student UID matched ${rows.length} records; certificate name did not resolve a single one.`);
      return { match: null, matchedBy: MATCHED_BY.NONE, candidateCount: rows.length, ambiguous: true, reasons };
    }
  }

  reasons.push('No record matched the extracted certificate ID, Student UID or file fingerprint.');
  return { match: null, matchedBy: MATCHED_BY.NONE, candidateCount: 0, ambiguous: false, reasons };
}

// ---------------------------------------------------------------------------
// Field comparison
// ---------------------------------------------------------------------------

// Which comparison fields are "key" — a mismatch on any of these is a strong
// signal, whereas a mismatch on an informational field (institution, course)
// that records do not even store is not.
const KEY_FIELDS = new Set(['certificate_id', 'student_uid', 'certificate_name', 'student_name', 'issue_date']);

// Builds a field-by-field comparison between the extracted data and the matched
// record (plus the owner's on-file full name for the student-name check).
//
// status per field: 'match' | 'mismatch' | 'missing' | 'not_on_record'.
//   - 'not_on_record': the record does not store this field, so the extracted
//     value is shown for the human but cannot be a mismatch (institution,
//     course, registration number, grade, marks, issuer). Never a fraud signal.
function compareFields({ extracted = {}, record, ownerFullName = null }) {
  const rows = [];
  const push = (field, extractedValue, recordValue, status) => {
    rows.push({ field, extractedValue: extractedValue ?? null, recordValue: recordValue ?? null, status });
  };

  // certificate_id — exact. The record side is the printed registration number
  // when the record has one (the number a verifier reads off the document).
  // Records without a stored printed number fall back to 'not_on_record':
  // the internal UUID `id` is bookkeeping, not the printed reference, so a
  // legitimate externally-issued number must never be flagged as a mismatch
  // against it.
  {
    const ex = extracted.certificate_id;
    const rec = record ? (record.registration_number ? normalizeId(record.registration_number) : null) : null;
    if (!ex) push('certificate_id', ex, rec || record?.id || null, 'missing');
    else if (!rec) push('certificate_id', ex, record ? record.id : null, 'not_on_record');
    else push('certificate_id', ex, normalizeId(record.registration_number), normalizeId(ex) === rec ? 'match' : 'mismatch');
  }

  // student_uid — exact (case-insensitive, trimmed)
  {
    const ex = extracted.student_uid;
    const rec = record ? record.student_uid : null;
    if (!ex) push('student_uid', ex, rec, 'missing');
    else if (!rec) push('student_uid', ex, rec, 'missing');
    else push('student_uid', ex, rec, normalizeId(ex) === normalizeId(rec) ? 'match' : 'mismatch');
  }

  // student_name — compared against the OWNER'S on-file name (records don't
  // store the printed name). Fuzzy + token overlap; lenient on purpose.
  {
    const ex = extracted.student_name;
    const rec = ownerFullName;
    if (!ex) push('student_name', ex, rec, 'missing');
    else if (!rec) push('student_name', ex, rec, 'not_on_record');
    else {
      const ok = similarity(ex, rec) >= NAME_MATCH_THRESHOLD || tokenOverlap(ex, rec) >= 0.5;
      push('student_name', ex, rec, ok ? 'match' : 'mismatch');
    }
  }

  // certificate_name — normalised fuzzy
  {
    const ex = extracted.certificate_name;
    const rec = record ? record.certificate_name : null;
    if (!ex) push('certificate_name', ex, rec, 'missing');
    else if (!rec) push('certificate_name', ex, rec, 'missing');
    else push('certificate_name', ex, rec, similarity(ex, rec) >= TEXT_MATCH_THRESHOLD ? 'match' : 'mismatch');
  }

  // issue_date — date-aware
  {
    const ex = extracted.issue_date;
    const rec = record ? record.issued_at : null;
    push('issue_date', ex, toIsoDate(rec), compareDate(ex, rec));
  }

  // valid_until — date-aware
  {
    const ex = extracted.valid_until;
    const rec = record ? record.valid_until : null;
    push('valid_until', ex, toIsoDate(rec), compareDate(ex, rec));
  }

  // Informational fields the records do not store. Shown, never a mismatch.
  // (`registration_number` is intentionally absent: it is the printed reference
  // and is compared as the certificate_id field above.)
  for (const f of ['institution_name', 'course_name', 'grade', 'marks', 'issuer_name']) {
    if (extracted[f] !== undefined && extracted[f] !== null && String(extracted[f]).trim() !== '') {
      push(f, extracted[f], null, 'not_on_record');
    }
  }

  return rows;
}

// ---------------------------------------------------------------------------
// Verdict
// ---------------------------------------------------------------------------

// Which comparison fields carry a real mismatch (key fields only).
function keyMismatches(fieldComparison) {
  return fieldComparison.filter((r) => KEY_FIELDS.has(r.field) && r.status === 'mismatch');
}

function keyMatchesPresent(fieldComparison) {
  return fieldComparison.filter((r) => KEY_FIELDS.has(r.field) && r.status === 'match');
}

// Derives the final verdict from records + authoritative checks. The AI's
// confidence only gates whether a happy result is trusted or sent to manual
// review; it never turns a non-match into a match.
//
// Inputs:
//   matchResult      : output of findCertificateMatch
//   fieldComparison  : output of compareFields
//   integrity        : 'MATCH' | 'NOT_ORIGINAL_FILE' | 'NO_FINGERPRINT'
//                      (uploaded-file vs matched record's stored fingerprint)
//   storedIntegrity  : 'MATCH' | 'MISMATCH' | 'NO_FINGERPRINT' | 'FILE_MISSING'
//                      (matched record's OWN stored file vs its fingerprint)
//   validity         : 'VALID' | 'REVOKED' | 'EXPIRED' | 'SUPERSEDED' | 'UNKNOWN'
//   extraction       : { available, confidence, invalidJson, missingKeyFields }
//   confidenceThreshold : number in [0,1]
function decideVerdict({
  matchResult,
  fieldComparison = [],
  integrity,
  storedIntegrity,
  validity,
  extraction = {},
  confidenceThreshold = 0.75,
}) {
  const reasons = [...(matchResult.reasons || [])];
  const flags = [];

  // --- No record found ------------------------------------------------------
  if (!matchResult.match) {
    if (matchResult.ambiguous) {
      reasons.push('Multiple possible records were found; a person must decide which, if any, is correct.');
      return { result: RESULT.NEEDS_MANUAL_REVIEW, reasons, manualReviewRecommended: true, flags };
    }
    // If the document could not be read at all (AI unavailable or unusable) and
    // the file did not hash to any stored original, we cannot honestly say the
    // certificate does not exist — we could not look it up. That is a manual
    // review, not a "not found".
    if (extraction.invalidJson || !extraction.available) {
      reasons.push('The document could not be analysed and the file did not match any stored original, so it could not be looked up automatically.');
      return { result: RESULT.NEEDS_MANUAL_REVIEW, reasons, manualReviewRecommended: true, flags };
    }
    return { result: RESULT.CERTIFICATE_NOT_FOUND, reasons, manualReviewRecommended: false, flags };
  }

  const mismatched = keyMismatches(fieldComparison);
  const matched = keyMatchesPresent(fieldComparison);
  const uploadIsOriginal = matchResult.matchedBy === MATCHED_BY.FILE_HASH || integrity === 'MATCH';
  const certIdRow = fieldComparison.find((r) => r.field === 'certificate_id');
  const certIdMatches = certIdRow && certIdRow.status === 'match';

  // Extraction quality gate. The file-hash path bypasses it entirely: an exact
  // byte match is proof of the file regardless of what the AI could read.
  const lowConfidence = extraction.available
    && typeof extraction.confidence === 'number'
    && extraction.confidence < confidenceThreshold;
  const extractionUntrustworthy =
    matchResult.matchedBy !== MATCHED_BY.FILE_HASH
    && (extraction.invalidJson || !extraction.available || lowConfidence || extraction.missingKeyFields);

  // --- Lifecycle takes visible precedence (SUPERSEDED > REVOKED > EXPIRED) ---
  // These are reported as the headline because they change whether the
  // certificate should be relied on at all, independent of the uploaded file.
  if (validity === 'SUPERSEDED') {
    reasons.push('The matched certificate has been superseded by a newer certificate.');
    return { result: RESULT.SUPERSEDED, reasons, manualReviewRecommended: false, flags };
  }
  if (validity === 'REVOKED') {
    reasons.push('The matched certificate has been revoked.');
    return { result: RESULT.REVOKED, reasons, manualReviewRecommended: false, flags };
  }
  if (validity === 'DRAFT') {
    reasons.push('The matched certificate is still a draft and has not been issued.');
    return { result: RESULT.DRAFT, reasons, manualReviewRecommended: false, flags };
  }

  // --- Stored record's own file was tampered (independent of this upload) ----
  if (storedIntegrity === 'MISMATCH') {
    flags.push('stored_file_integrity_mismatch');
    reasons.push('The stored original for this record no longer matches its recorded fingerprint; the record itself needs investigation.');
    return { result: RESULT.FILE_INTEGRITY_MISMATCH, reasons, manualReviewRecommended: true, flags };
  }

  if (validity === 'EXPIRED') {
    reasons.push('The matched certificate has passed its valid-until date.');
    return { result: RESULT.EXPIRED, reasons, manualReviewRecommended: false, flags };
  }

  // --- From here the record is VALID; decide based on file + fields ----------

  // Clear tampering signal: the certificate ID matches but other key fields
  // disagree — the same identifier carrying different content. This can only be
  // a modification when the uploaded file is NOT the exact recorded original;
  // byte-identical originals are handled authoritatively just below.
  if (!uploadIsOriginal && certIdMatches && mismatched.some((r) => r.field !== 'certificate_id')) {
    reasons.push('The certificate ID matches an existing record but other key fields differ — possible modification.');
    return { result: RESULT.POSSIBLE_MODIFICATION, reasons, manualReviewRecommended: true, flags };
  }

  if (uploadIsOriginal) {
    // The uploaded bytes ARE the recorded original file (exact SHA-256 match).
    // That byte-for-byte identity is authoritative proof the file is the genuine,
    // unmodified certificate on record — nothing the AI reads can override it.
    // Lifecycle validity and the stored record's own integrity were already
    // confirmed above, so the result is VERIFIED.
    //
    // The field comparison here pits the document's REAL-WORLD text (its printed
    // certificate number, title, issue date) against this platform's internal
    // bookkeeping (an internal UUID `id`, the provider's short label, the
    // platform issue timestamp). For an externally issued certificate those
    // legitimately differ; they are ADVISORY only and must not downgrade a proven
    // exact original to manual review.
    if (mismatched.length > 0 || (certIdRow && certIdRow.status === 'not_on_record')) {
      flags.push('advisory_field_differences');
      reasons.push('Some fields the AI read differ from the internal record (for example an internal ID versus the certificate number printed on the document, or the platform issue date versus the printed one). On an exact byte-for-byte original these are advisory and do not change the result.');
    }
    reasons.push('The uploaded file matches the recorded original and the certificate is valid.');
    return { result: RESULT.VERIFIED, reasons, manualReviewRecommended: false, flags };
  }

  // The uploaded file is NOT the recorded original (a scan, screenshot,
  // re-export, or a different copy). The hash differing is expected here and is
  // NOT, by itself, evidence of a fake.
  if (mismatched.length === 0 && matched.length > 0 && !extractionUntrustworthy) {
    reasons.push('The certificate details match an existing record, but the uploaded file is not the exact original on file (e.g. a scan, screenshot or re-export).');
    return { result: RESULT.RECORD_MATCH_FILE_DIFFERENT, reasons, manualReviewRecommended: false, flags };
  }

  if (mismatched.length > 0) {
    reasons.push('The uploaded file is not the recorded original and one or more key fields differ from the record.');
    return { result: RESULT.POSSIBLE_MODIFICATION, reasons, manualReviewRecommended: true, flags };
  }

  // Matched a record, file differs, but the extraction was too weak to compare
  // fields confidently. Honest answer: a person should look.
  reasons.push('A record was matched, but the extracted information was not confident enough to compare automatically.');
  return { result: RESULT.NEEDS_MANUAL_REVIEW, reasons, manualReviewRecommended: true, flags };
}

export {
  RESULT,
  MATCHED_BY,
  normalizeText,
  normalizeId,
  similarity,
  tokenOverlap,
  parseDateCandidates,
  toIsoDate,
  compareDate,
  findCertificateMatch,
  compareFields,
  decideVerdict,
  keyMismatches,
  KEY_FIELDS,
  NAME_MATCH_THRESHOLD,
  TEXT_MATCH_THRESHOLD,
};
