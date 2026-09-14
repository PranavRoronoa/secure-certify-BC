#!/usr/bin/env node
/*
 * AI-assisted upload verification — in-process validation.
 *
 * Exercises the pure logic that decides the verdict (matching, field
 * comparison, verdict precedence) and the extraction bridge's contract
 * (advisory-only, forbidden keys discarded, missing-is-not-zero), plus static
 * guarantees about the route (temp cleanup, no secret leakage). No server, no
 * MongoDB, no Python, no network — every dependency is injected or stubbed, so
 * this stays green on any machine and reads the real source.
 */
import fs from 'fs';
import path from 'path';

const ROOT = path.resolve(import.meta.dirname, '..', '..');

let passed = 0;
let failed = 0;
function check(name, ok, extra) {
  if (ok) { passed++; console.log(`  PASS  ${name}`); }
  else { failed++; console.log(`  FAIL  ${name}${extra ? ` :: ${extra}` : ''}`); }
}

const {
  findCertificateMatch, compareFields, decideVerdict, RESULT, MATCHED_BY,
  compareDate, parseDateCandidates, similarity,
} = await import('../../server/services/verificationMatching.js');

const { sanitiseExtraction, unavailableExtraction, ALLOWED_FIELDS } =
  await import('../../server/services/aiExtraction.js');

// --- A tiny in-memory certificate repository --------------------------------
function makeRepo(rows) {
  return {
    byHash: async (h) => rows.find((r) => r.sha256_hash === h) || null,
    byId: async (id) => rows.find((r) => r.id === id) || null,
    byUid: async (uid) => rows.filter((r) => r.student_uid === uid),
  };
}

const baseCert = {
  id: 'CERT-2026-00125',
  student_uid: 'STU-777',
  certificate_name: 'Course Completion Certificate',
  issued_at: '2026-04-10T00:00:00.000Z',
  valid_until: null,
  sha256_hash: 'a'.repeat(64),
  status: 'issued',
};

// --- Date parsing -----------------------------------------------------------
check('date: DD/MM/YYYY parses', parseDateCandidates('10/04/2026').has('2026-04-10'));
check('date: April 10, 2026 parses', parseDateCandidates('April 10, 2026').has('2026-04-10'));
check('date: 10-Apr-2026 parses', parseDateCandidates('10-Apr-2026').has('2026-04-10'));
check('date: ambiguous slash accepts record', compareDate('04/10/2026', new Date('2026-04-10')) === 'match');
check('date: clear mismatch reported', compareDate('2025-01-01', new Date('2026-04-10')) === 'mismatch');

// --- Matching ---------------------------------------------------------------
{
  const repo = makeRepo([baseCert]);
  const r = await findCertificateMatch({ extracted: {}, uploadedHash: 'a'.repeat(64), repo });
  check('match: file hash is strongest locator', r.match && r.matchedBy === MATCHED_BY.FILE_HASH);
}
{
  const repo = makeRepo([baseCert]);
  const r = await findCertificateMatch({ extracted: { certificate_id: 'CERT-2026-00125' }, uploadedHash: null, repo });
  check('match: certificate id locates record', r.match && r.matchedBy === MATCHED_BY.CERTIFICATE_ID);
}
{
  const repo = makeRepo([baseCert]);
  const r = await findCertificateMatch({ extracted: { certificate_id: 'CERT-NOPE' }, uploadedHash: null, repo });
  check('match: unknown id + nothing else → not found', !r.match && r.candidateCount === 0);
}
{
  const two = [{ ...baseCert, id: 'C1', certificate_name: 'Diploma A', sha256_hash: 'x' }, { ...baseCert, id: 'C2', certificate_name: 'Diploma B', sha256_hash: 'y' }];
  const repo = makeRepo(two);
  const r = await findCertificateMatch({ extracted: { student_uid: 'STU-777' }, uploadedHash: null, repo });
  check('match: ambiguous UID (2 certs, no name) → ambiguous', !r.match && r.ambiguous === true && r.candidateCount === 2);
}

// --- Verdict: VERIFIED on exact original + valid ----------------------------
{
  const repo = makeRepo([baseCert]);
  const m = await findCertificateMatch({ extracted: {}, uploadedHash: 'a'.repeat(64), repo });
  const fc = compareFields({ extracted: {}, record: baseCert, ownerFullName: 'Sambath S' });
  const v = decideVerdict({ matchResult: m, fieldComparison: fc, integrity: 'MATCH', storedIntegrity: 'MATCH', validity: 'VALID', extraction: { available: false, confidence: null, invalidJson: false, missingKeyFields: true } });
  check('verdict: exact original + valid → VERIFIED (AI not required)', v.result === RESULT.VERIFIED, v.result);
}

// --- Verdict: exact original whose printed fields differ from internal record -
// An externally issued certificate (e.g. a LetsUpgrade PDF) uploaded as its
// exact original: the AI reads the document's printed certificate number, title
// and real-world issue date, none of which equal this platform's internal UUID
// id, provider label or platform issue timestamp. Those differences are advisory
// and must NOT downgrade a proven byte-for-byte original to manual review.
{
  const repo = makeRepo([baseCert]);
  const extracted = {
    certificate_id: 'LUERJSFEB1252332',            // printed no. ≠ internal id
    certificate_name: 'CERTIFICATE NO: LUERJSFEB1252332', // ≠ 'Course Completion Certificate'
    issue_date: '10 MARCH 2025',                    // printed date ≠ issued_at
    student_name: 'Sambath S',
  };
  const m = await findCertificateMatch({ extracted, uploadedHash: 'a'.repeat(64), repo });
  const fc = compareFields({ extracted, record: baseCert, ownerFullName: 'Sambath S' });
  const v = decideVerdict({ matchResult: m, fieldComparison: fc, integrity: 'MATCH', storedIntegrity: 'MATCH', validity: 'VALID', extraction: { available: true, confidence: 0.53, invalidJson: false, missingKeyFields: false } });
  check('verdict: exact original + printed fields differ → VERIFIED (advisory only)', v.result === RESULT.VERIFIED, v.result);
  check('verdict: field differences on exact original are flagged advisory', v.flags.includes('advisory_field_differences'));
  check('verdict: exact original does not recommend manual review', v.manualReviewRecommended === false);
}

// --- Verdict: RECORD_MATCH_FILE_DIFFERENT (scan/re-export) ------------------
{
  const repo = makeRepo([baseCert]);
  const extracted = { certificate_id: 'CERT-2026-00125', student_uid: 'STU-777', certificate_name: 'Course Completion Certificate', student_name: 'Sambath S', issue_date: '2026-04-10' };
  const m = await findCertificateMatch({ extracted, uploadedHash: 'different'.padEnd(64, '0'), repo });
  const fc = compareFields({ extracted, record: baseCert, ownerFullName: 'Sambath S' });
  const v = decideVerdict({ matchResult: m, fieldComparison: fc, integrity: 'NOT_ORIGINAL_FILE', storedIntegrity: 'MATCH', validity: 'VALID', extraction: { available: true, confidence: 0.9, invalidJson: false, missingKeyFields: false } });
  check('verdict: matching fields, different file → RECORD_MATCH_FILE_DIFFERENT', v.result === RESULT.RECORD_MATCH_FILE_DIFFERENT, v.result);
  check('verdict: file-different is NOT auto-fake', v.result !== RESULT.POSSIBLE_MODIFICATION);
}

// --- Verdict: POSSIBLE_MODIFICATION (id matches, name differs) -------------
{
  const repo = makeRepo([baseCert]);
  const extracted = { certificate_id: 'CERT-2026-00125', student_name: 'Someone Else', certificate_name: 'Course Completion Certificate' };
  const m = await findCertificateMatch({ extracted, uploadedHash: 'diff'.padEnd(64, '0'), repo });
  const fc = compareFields({ extracted, record: baseCert, ownerFullName: 'Sambath S' });
  const v = decideVerdict({ matchResult: m, fieldComparison: fc, integrity: 'NOT_ORIGINAL_FILE', storedIntegrity: 'MATCH', validity: 'VALID', extraction: { available: true, confidence: 0.9, invalidJson: false, missingKeyFields: false } });
  check('verdict: id matches but name differs → POSSIBLE_MODIFICATION', v.result === RESULT.POSSIBLE_MODIFICATION, v.result);
}

// --- Verdict: lifecycle precedence -----------------------------------------
{
  const repo = makeRepo([baseCert]);
  const m = await findCertificateMatch({ extracted: {}, uploadedHash: 'a'.repeat(64), repo });
  const fc = compareFields({ extracted: {}, record: baseCert, ownerFullName: 'Sambath S' });
  for (const [validity, expected] of [['REVOKED', RESULT.REVOKED], ['SUPERSEDED', RESULT.SUPERSEDED], ['EXPIRED', RESULT.EXPIRED]]) {
    const v = decideVerdict({ matchResult: m, fieldComparison: fc, integrity: 'MATCH', storedIntegrity: 'MATCH', validity, extraction: { available: false, confidence: null, invalidJson: false, missingKeyFields: true } });
    check(`verdict: lifecycle ${validity} surfaces as ${expected}`, v.result === expected, v.result);
  }
}

// --- Verdict: stored record tampered → FILE_INTEGRITY_MISMATCH -------------
{
  const repo = makeRepo([baseCert]);
  const m = await findCertificateMatch({ extracted: { certificate_id: 'CERT-2026-00125' }, uploadedHash: 'diff'.padEnd(64, '0'), repo });
  const fc = compareFields({ extracted: { certificate_id: 'CERT-2026-00125' }, record: baseCert, ownerFullName: 'Sambath S' });
  const v = decideVerdict({ matchResult: m, fieldComparison: fc, integrity: 'NOT_ORIGINAL_FILE', storedIntegrity: 'MISMATCH', validity: 'VALID', extraction: { available: true, confidence: 0.9, invalidJson: false, missingKeyFields: false } });
  check('verdict: stored file tampered → FILE_INTEGRITY_MISMATCH', v.result === RESULT.FILE_INTEGRITY_MISMATCH, v.result);
}

// --- Verdict: CERTIFICATE_NOT_FOUND -----------------------------------------
{
  const repo = makeRepo([]);
  const m = await findCertificateMatch({ extracted: { certificate_id: 'NOPE' }, uploadedHash: null, repo });
  const v = decideVerdict({ matchResult: m, fieldComparison: [], integrity: 'NO_FINGERPRINT', storedIntegrity: null, validity: 'UNKNOWN', extraction: { available: true, confidence: 0.9, invalidJson: false, missingKeyFields: false } });
  check('verdict: no record → CERTIFICATE_NOT_FOUND', v.result === RESULT.CERTIFICATE_NOT_FOUND, v.result);
}

// --- Verdict: AI unavailable + no match → manual review (not "not found") ---
{
  const repo = makeRepo([baseCert]);
  const m = await findCertificateMatch({ extracted: {}, uploadedHash: 'nomatch'.padEnd(64, '0'), repo });
  const v = decideVerdict({ matchResult: m, fieldComparison: [], integrity: 'NO_FINGERPRINT', storedIntegrity: null, validity: 'UNKNOWN', extraction: { available: false, confidence: null, invalidJson: false, missingKeyFields: true } });
  check('verdict: unreadable doc + no hash match → NEEDS_MANUAL_REVIEW', v.result === RESULT.NEEDS_MANUAL_REVIEW, v.result);
}

// --- Verdict: low-confidence extraction + file different → manual review ----
{
  const repo = makeRepo([baseCert]);
  const extracted = { student_uid: 'STU-777' };
  const m = await findCertificateMatch({ extracted, uploadedHash: 'diff'.padEnd(64, '0'), repo });
  const fc = compareFields({ extracted, record: baseCert, ownerFullName: 'Sambath S' });
  const v = decideVerdict({ matchResult: m, fieldComparison: fc, integrity: 'NOT_ORIGINAL_FILE', storedIntegrity: 'MATCH', validity: 'VALID', extraction: { available: true, confidence: 0.2, invalidJson: false, missingKeyFields: true } });
  check('verdict: weak extraction, file different → NEEDS_MANUAL_REVIEW', v.result === RESULT.NEEDS_MANUAL_REVIEW, v.result);
}

// --- Extraction contract: advisory-only / forbidden keys / missing ---------
{
  const clean = sanitiseExtraction({ status: 'ok', confidence: 0.9, fields: { certificate_id: 'CERT-1', student_name: 'A', certificate_name: 'X', issue_date: '2026-01-01' } });
  check('extraction: valid response accepted', clean.available === true && clean.fields.certificate_id === 'CERT-1');

  const forbidden = sanitiseExtraction({ status: 'ok', confidence: 0.9, verified: true, fields: { certificate_id: 'CERT-1' } });
  check('extraction: forbidden top-level key discards whole response', forbidden.available === false && forbidden.error && forbidden.error.code === 'AI_CONTRACT_VIOLATION');

  const forbiddenField = sanitiseExtraction({ status: 'ok', fields: { certificate_id: 'CERT-1', sha256_hash: 'x' } });
  check('extraction: forbidden field key discards response', forbiddenField.available === false);

  const un = unavailableExtraction('AI_DISABLED', 'off');
  check('extraction: unavailable envelope has all null fields', ALLOWED_FIELDS.every((f) => un.fields[f] === null) && un.confidence === null && un.missingKeyFields === true);
}

// --- Static guarantees over the route source --------------------------------
{
  const src = fs.readFileSync(path.join(ROOT, 'server', 'routes', 'certificateVerification.js'), 'utf-8');
  check('route: requires authentication', src.includes('requireAuth'));
  check('route: is rate limited', src.includes('verifyLimiter'));
  check('route: validates magic bytes', src.includes('magicBytesMatch'));
  check('route: removes temp file in finally', /finally\s*\{[\s\S]*safeUnlink/.test(src));
  check('route: never returns qr_token / file_url / student_id in response', !/qr_token:\s|file_url:\s|student_id:\s/.test(src));
  check('route: verdict comes from decideVerdict, not the AI', src.includes('decideVerdict('));
  check('route: caps file size at 10MB', src.includes('10 * 1024 * 1024'));
}

console.log('');
console.log(`  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
