/*
 * Backfill for Student UIDs on accounts that predate automatic issuance.
 *
 * A Student UID is a hard precondition for receiving a certificate:
 * authorizeCertificates refuses to issue to a profile that has none, rather
 * than guessing. Any student account that signed up before the UID became
 * server-generated would therefore be permanently unissuable, with no way for
 * the student to fix it — the write path in middleware/authorize.js is
 * deliberately closed to `student_uid` for every caller.
 *
 * This module closes that gap by doing the one thing the request layer must
 * never do: adding a UID to an account that has none. It is strictly additive.
 *
 * Invariants, each of which the accompanying script asserts in --verify mode:
 *
 *   1. A valid existing UID is never touched. Selection is restricted to
 *      profiles whose stored UID does not match the canonical pattern, so
 *      re-running is a no-op rather than a renumbering that would detach every
 *      already-issued certificate from its owner.
 *   2. "No usable UID" is one predicate, not three. A null, a missing field, a
 *      blank string, a wrong-typed value and a malformed string all fail the
 *      same pattern check, and the single negated match below covers every one
 *      of them. That is what makes this safe against a database that predates
 *      the Profile validator: a legacy garbage value is genuinely unusable, and
 *      leaving it in place would keep the account locked out.
 *   3. Only student accounts are considered. A provider or interviewer holding
 *      a stale UID keeps it; it is inert for them, and removing it would be a
 *      destructive edit this has no mandate to make.
 *   4. Uniqueness comes from the database, not from the bookkeeping here. The
 *      partial unique index on Profile.student_uid is the guarantee; a 11000
 *      means another backfill (or a sign-up) claimed the same value first, and
 *      the correct response is to roll a new one, not to relax the index.
 */

import { Profile, UserRole } from '../models/index.js';
import { generateUniqueStudentUid } from '../db.js';

// Kept in step with STUDENT_UID_PATTERN in models/Profile.js and
// routes/auth.js. Deliberately the same predicate, not a looser one: a value
// this module would accept but the issuance path would not is worse than no
// backfill at all.
const STUDENT_UID_PATTERN = /^[A-Z0-9][A-Z0-9-]{2,31}$/;

// `{$not: <regex>}` is the natural Mongo spelling of "this UID is unusable",
// and it is the only form used below. Its behaviour is the whole reason the
// selection is a single clause: a value that fails the pattern includes null,
// an absent field, '', and any wrong-typed value, so enumerating those cases
// separately would be redundant rather than clearer.
//
// Cost, stated plainly: a negated regex is not index-backed, so this scans the
// profiles collection. That is accepted deliberately. It runs once at startup
// against a single small collection, it selects nothing on a healthy database,
// and the alternative — an index on a derived "is this UID well-formed" column
// — would add a write-path invariant to every profile save to optimise a
// repair that is a one-off. If the collection ever grows large enough for this
// to matter, the indexed subset `{student_uid: null}` (which covers the case a
// real pre-migration database actually contains, and is index-backed) can be
// used as a fast first pass with the full scan kept only as a fallback.
const UNUSABLE_UID_FILTER = { $not: STUDENT_UID_PATTERN };

const DEFAULT_BATCH_SIZE = 200;
const MAX_UID_ATTEMPTS = 8;

/**
 * True when a profile's stored UID can stand: a string in the canonical shape.
 * Anything else is treated as "never had a usable one".
 */
export function hasUsableStudentUid(profile) {
  const uid = profile?.student_uid;
  return typeof uid === 'string' && STUDENT_UID_PATTERN.test(uid);
}

async function findStudentIds() {
  const rows = await UserRole.find({ role: 'student' }).select('user_id').lean();
  return rows.map((r) => r.user_id);
}

/**
 * The one place a "gap" is defined, so selection, counting and auditing cannot
 * drift apart. `$in` scopes to students (invariant 3); `$nin` drops the rows a
 * previous pass failed on.
 */
function buildGapFilter(studentIds, excludeIds = []) {
  const idFilter = { $in: studentIds };
  if (excludeIds.length > 0) idFilter.$nin = excludeIds;
  return { id: idFilter, student_uid: UNUSABLE_UID_FILTER };
}

/**
 * Student profiles that need a UID, oldest first.
 *
 * The role restriction is applied in the query rather than in JavaScript after
 * the fact. That ordering is not incidental: every provider, interviewer and
 * admin profile has no Student UID, so all of them match UNUSABLE_UID_FILTER —
 * which is what makes that filter work at all. Selecting a page first and
 * filtering it down afterwards therefore fills the page with accounts that are
 * not gaps, and once there are more of them than a batch holds, the student
 * rows sorted after them are never reached and the backfill reports that it
 * found nothing to do. Intersecting in the database means the limit and the
 * count both apply to real gaps.
 *
 * `excludeIds` is how a row that could not be written is kept out of the next
 * selection. Without it a permanently-unwritable profile is selected again on
 * every pass and the loop below never terminates.
 */
export async function findProfilesMissingUid(limit = DEFAULT_BATCH_SIZE, excludeIds = []) {
  const studentIds = await findStudentIds();
  if (studentIds.length === 0) return [];

  return Profile.find(buildGapFilter(studentIds, excludeIds))
    .select('id email full_name student_uid created_at')
    .sort({ created_at: 1, id: 1 })
    .limit(limit)
    .lean();
}

/**
 * How many student accounts still need a UID, over the same population
 * `findProfilesMissingUid` selects from.
 */
export async function countProfilesMissingUid(excludeIds = []) {
  const studentIds = await findStudentIds();
  if (studentIds.length === 0) return 0;
  return Profile.countDocuments(buildGapFilter(studentIds, excludeIds));
}

/**
 * Writes one UID to one profile, re-rolling on a collision.
 *
 * The write is a conditional `$set` that only fires while the row is still in
 * the "no usable UID" state it was selected in. That makes the function safe to
 * run concurrently with itself: two passes that pick the same profile race for
 * the same row and exactly one wins, so a UID can never be overwritten by a
 * slower backfill working from stale data.
 *
 * A conditional update rather than a document save, for the same reason: a save
 * writes back every field it loaded and would silently revert a concurrent,
 * legitimate edit to `full_name`.
 */
export async function assignStudentUid(profileId) {
  for (let attempt = 0; attempt < MAX_UID_ATTEMPTS; attempt++) {
    const uid = await generateUniqueStudentUid();

    const result = await Profile.updateOne(
      { id: profileId, student_uid: UNUSABLE_UID_FILTER },
      { $set: { student_uid: uid } }
    );

    if (result.modifiedCount === 1) return { profileId, uid, assigned: true };
  }
  return { profileId, uid: null, assigned: false };
}

/**
 * Fills every student account that is missing a UID.
 *
 * Idempotent: a second call finds no gaps and writes nothing. Returns a summary
 * rather than throwing, because this runs on server startup (see index.js) and
 * must never stop the process from serving traffic — a failure here degrades to
 * "some legacy students cannot be issued a certificate yet", which is
 * recoverable, and must not become "the application does not start".
 *
 * Termination is a property of the loop, not something to be hoped for: this
 * runs before `listen`, so a loop that cannot finish is a server that never
 * starts, and a single unwritable profile must not be able to cause one. The
 * loop ends when a pass selects nothing, and it can only reach that state if
 * every row it has seen is either written or excluded — hence `failedIds`,
 * which grows with every failure and is fed back into the selection below.
 * The remaining rows are genuinely still gaps, and are reported as such by
 * `--verify` and by the returned summary.
 */
export async function backfillMissingStudentUids({ dryRun = false, batchSize = DEFAULT_BATCH_SIZE } = {}) {
  const summary = { scanned: 0, assigned: 0, failed: 0, dryRun, failures: [] };

  if (dryRun) {
    // Counted in one query rather than paged through. Nothing is written, so
    // every pass would select the same rows again; iterating to "count them
    // all" would not terminate, and reporting only the first page would read as
    // "there are fewer gaps than there are".
    summary.scanned = await countProfilesMissingUid();
    summary.assigned = summary.scanned;
    return summary;
  }

  const failedIds = [];

  for (;;) {
    // Re-selected on every pass rather than paged off a snapshot: after a
    // successful write the profile no longer matches, so the next page is
    // simply the next gap. Rows that failed are excluded so they are not
    // retried forever.
    const batch = await findProfilesMissingUid(batchSize, failedIds);
    if (batch.length === 0) break;

    summary.scanned += batch.length;

    for (const profile of batch) {
      let result;
      try {
        result = await assignStudentUid(profile.id);
      } catch (err) {
        summary.failed += 1;
        summary.failures.push({ id: profile.id, error: err.message });
        failedIds.push(profile.id);
        continue;
      }
      if (result.assigned) {
        summary.assigned += 1;
      } else {
        summary.failed += 1;
        summary.failures.push({ id: profile.id, error: 'exhausted UID generation attempts' });
        failedIds.push(profile.id);
      }
    }
  }

  return summary;
}

/**
 * Coverage check for `--verify`: how many student accounts still lack a UID,
 * and whether any duplicate exists despite the unique index.
 */
export async function auditStudentUidCoverage() {
  const [studentRoleRows, missing, duplicates] = await Promise.all([
    UserRole.find({ role: 'student' }).select('user_id').lean(),
    findProfilesMissingUid(DEFAULT_BATCH_SIZE * 5),
    Profile.aggregate([
      { $match: { student_uid: { $type: 'string' } } },
      { $group: { _id: '$student_uid', count: { $sum: 1 }, ids: { $push: '$id' } } },
      { $match: { count: { $gt: 1 } } },
      { $project: { _id: 1, count: 1, ids: 1 } },
    ]),
  ]);

  return {
    totalStudents: studentRoleRows.length,
    missing: missing.length,
    missingIds: missing.map((p) => p.id),
    duplicates,
  };
}
