import { Certificate, CertificateAccessGrant, CertificateTrackingEvent } from '../models/index.js';
import { generateTrackingEventId } from '../db.js';
import { computeValidity } from './lifecycle.js';
import {
  computeTrackingState,
  defaultVisibilityFor,
  redactTimelineForAudience,
  buildPublicTrackingSummary,
  normaliseAt,
  isoOrNull,
} from '../utils/trackingState.js';

/*
 * Certificate tracking.
 *
 * The write side of the trail that used to live in `Certificate.events[]`. Every
 * meaningful thing that happens to a certificate becomes one row here, which is
 * what makes the questions "what has happened to this certificate", "who has
 * looked at it" and "how many certificates were verified this week" answerable
 * by the database instead of by loading documents and filtering arrays in
 * memory.
 *
 * The pure state machine and the redaction rules live in
 * `utils/trackingState.js` so they can be tested without a database; this
 * module is only the persistence and query surface.
 *
 * Nothing here ever updates or deletes a tracking row. Revocation and
 * supersession are additional rows, not modifications, so the order in which
 * actions happened stays the order a verifier reads back.
 */

/**
 * Records one tracking event.
 *
 * `actor` is either a `req.authUser` (owner/provider/interviewer/admin) or
 * null for an anonymous request. No IP address or user agent is captured — see
 * the note on the model for why.
 *
 * The certificate is loaded to denormalise `owner_user_id` /
 * `provider_user_id` onto the row so role-scoped feeds are a single indexed
 * query. `certificateHint` lets a caller that already has the document pass it
 * in and skip that read.
 */
async function recordTrackingEvent(certificateId, action, actor = null, detail = null, options = {}) {
  if (!certificateId || !action) return null;

  const visibility = options.visibility || defaultVisibilityFor(action);

  let cert = options.certificateHint || null;
  if (!cert) {
    cert = await Certificate.findOne({ id: certificateId })
      .select('id student_id provider_id')
      .lean();
  }

  const actorId = actor?.id || null;
  // The user code is the identity the UI shows and the one that survives an
  // account being removed; the raw id is kept alongside it so "my own rows"
  // queries can match on a stable key. Mirrors how `events[].by` was written.
  const actorCode = actor?.userCode || actor?.user_code || null;
  const actorRole = actorId ? actor?.role || null : 'public';

  const doc = {
    id: options.id || generateTrackingEventId(),
    certificate_id: certificateId,
    owner_user_id: cert?.student_id || null,
    provider_user_id: cert?.provider_id || null,
    actor_user_id: actorId,
    actor_user_code: actorCode,
    actor_role: actorRole,
    action,
    at: options.at ? new Date(options.at) : new Date(),
    detail: detail ?? null,
    visibility,
  };

  await CertificateTrackingEvent.create(doc);
  return doc;
}

/**
 * Records a read event ("hit") — someone opened, viewed, or downloaded the
 * certificate. Kept as its own function so the action vocabulary around access
 * lives in one place and the analytics can count on the same action names.
 */
async function recordHit(certificateId, kind, actor = null, options = {}) {
  const action = kind === 'download' ? 'downloaded' : kind === 'public' ? 'public_verified' : 'viewed';
  return recordTrackingEvent(certificateId, action, actor, options.detail ?? null, {
    visibility: options.visibility,
    certificateHint: options.certificateHint,
  });
}

/** Every tracking row for one certificate, oldest first. */
async function listCertificateEvents(certificateId, { limit = 500 } = {}) {
  if (!certificateId) return [];
  const rows = await CertificateTrackingEvent.find({ certificate_id: certificateId })
    .sort({ at: 1, id: 1 })
    .limit(limit)
    .lean();
  return rows;
}

/**
 * The derived tracking state for a single certificate, loading its events
 * first. Convenience over `computeTrackingState(cert, events)` for the list
 * routes, where a page of certificates is rendered as a grid of badges.
 */
async function buildTrackingStateForCertificate(cert) {
  if (!cert) return computeTrackingState(null, []);
  const events = await listCertificateEvents(cert.id);
  return computeTrackingState(cert, events);
}

/**
 * Builds the full tracking payload for an authorised viewer: the derived state,
 * a redacted timeline, and the access-hit log.
 *
 * `audience` is 'insider' for the owner/provider/admin and 'granted' for an
 * interviewer holding a grant. Redaction happens here so no route has to
 * remember to apply it.
 */
async function buildTrackingPayload(cert, actor, audience = 'insider', options = {}) {
  const events = await listCertificateEvents(cert.id);
  const validity = await computeValidity(cert);
  const tracking = computeTrackingState(cert, events);
  const timeline = redactTimelineForAudience(events, audience, {
    id: actor?.id || null,
    userCode: actor?.userCode || null,
  });

  // A granted interviewer's hit log is their own activity on this certificate,
  // not everyone else's — the owner and the provider get the full one.
  const hits = options.includeAllHits
    ? timeline.filter((e) => ['viewed', 'downloaded', 'public_verified', 'tracking_viewed'].includes(e.action))
    : timeline.filter(
        (e) => ['viewed', 'downloaded', 'public_verified', 'tracking_viewed'].includes(e.action)
          && (!options.hitViewerId || e.actor_user_id === options.hitViewerId)
      );

  return {
    certificate: {
      id: cert.id,
      certificateName: cert.certificate_name,
      studentUid: cert.student_uid,
      registrationNumber: cert.registration_number,
      status: cert.status,
      issuedAt: isoOrNull(cert.issued_at),
      validUntil: validity.validUntil,
      fileType: cert.file_type,
      blockchainStatus: cert.blockchain_status,
      ipfsCid: cert.ipfs_cid,
      qrToken: options.includeQrToken ? cert.qr_token : undefined,
    },
    validity: { result: validity.validity, validUntil: validity.validUntil, supersededBy: validity.supersededBy },
    tracking,
    timeline,
    hits,
  };
}

/**
 * The public payload, for an anonymous holder of the QR token who also knows
 * the registration number. Deliberately a summary: no timeline, no actor, no
 * detail payloads.
 */
async function buildPublicTrackingPayload(cert) {
  const events = await listCertificateEvents(cert.id);
  const validity = await computeValidity(cert);
  return buildPublicTrackingSummary(cert, events, validity);
}

/**
 * The viewer's own access history across every certificate, newest first.
 * This is the interviewer-facing surface: "what have I looked at, and did
 * anything about it change while I was away".
 */
async function listViewerActivity(viewer, { limit = 50, before = null } = {}) {
  if (!viewer?.id) return [];
  const query = { actor_user_id: viewer.id };
  if (before) {
    const beforeDate = normaliseAt(before);
    if (beforeDate) query.at = { $lt: beforeDate };
  }
  const rows = await CertificateTrackingEvent.find(query)
    .sort({ at: -1 })
    .limit(limit)
    .lean();

  // Join the certificate names in one extra query rather than per row.
  const certIds = [...new Set(rows.map((r) => r.certificate_id))];
  const certs = await Certificate.find({ id: { $in: certIds } })
    .select('id certificate_name student_uid status')
    .lean();
  const byId = new Map(certs.map((c) => [c.id, c]));

  return rows.map((row) => {
    const cert = byId.get(row.certificate_id);
    return {
      id: row.id,
      certificateId: row.certificate_id,
      certificateName: cert?.certificate_name || null,
      studentUid: cert?.student_uid || null,
      certificateStatus: cert?.status || null,
      action: row.action,
      at: isoOrNull(row.at),
      detail: row.detail ?? null,
      visibility: row.visibility,
      // The reader is looking at their own activity, so the actor fields are
      // their own identity and are safe to echo back.
      actor_user_code: row.actor_user_code,
      actor_role: row.actor_role,
    };
  });
}

/**
 * Who has touched this certificate, newest first. Restricted by the caller to
 * the owner, the provider, or an admin.
 */
async function listCertificateHits(certificateId, { limit = 100 } = {}) {
  const rows = await CertificateTrackingEvent.find({
    certificate_id: certificateId,
    action: { $in: ['viewed', 'downloaded', 'public_verified', 'tracking_viewed'] },
  })
    .sort({ at: -1 })
    .limit(limit)
    .lean();
  return rows.map((row) => ({
    id: row.id,
    action: row.action,
    at: isoOrNull(row.at),
    actor_user_code: row.actor_user_code,
    actor_user_id: row.actor_user_id,
    actor_role: row.actor_role,
  }));
}

/**
 * Aggregated tracking statistics for a provider (or the whole system for an
 * admin): totals per action, a daily volume series, and the most-tracked
 * certificates. Bounded so a large provider cannot produce an unbounded
 * response — the same cap style as the provider dashboard's
 * INTEGRITY_CHECK_CAP.
 */
const ANALYTICS_EVENT_CAP = 20000;
const ANALYTICS_TOP_N = 10;

async function buildTrackingAnalytics({ providerUserId = null, days = 30 } = {}) {
  const windowDays = Math.min(Math.max(Number(days) || 30, 1), 365);
  const since = new Date(Date.now() - windowDays * 24 * 60 * 60 * 1000);
  const scope = providerUserId ? { provider_user_id: providerUserId } : {};

  const rows = await CertificateTrackingEvent.find({ ...scope, at: { $gte: since } })
    .sort({ at: -1 })
    .limit(ANALYTICS_EVENT_CAP)
    .select('certificate_id action at actor_role visibility')
    .lean();

  const byAction = new Map();
  const byDay = new Map();
  const byCertificate = new Map();
  const actorRoles = new Map();

  for (const row of rows) {
    byAction.set(row.action, (byAction.get(row.action) || 0) + 1);

    const day = isoOrNull(row.at)?.slice(0, 10);
    if (day) byDay.set(day, (byDay.get(day) || 0) + 1);

    const cert = byCertificate.get(row.certificate_id) || { certificateId: row.certificate_id, events: 0, views: 0, downloads: 0, verifications: 0 };
    cert.events += 1;
    if (row.action === 'viewed' || row.action === 'tracking_viewed') cert.views += 1;
    else if (row.action === 'downloaded') cert.downloads += 1;
    else if (row.action === 'public_verified' || row.action === 'integrity_verified' || row.action === 'external_verification') {
      cert.verifications += 1;
    }
    byCertificate.set(row.certificate_id, cert);

    if (row.actor_role) actorRoles.set(row.actor_role, (actorRoles.get(row.actor_role) || 0) + 1);
  }

  const topIds = [...byCertificate.values()].sort((a, b) => b.events - a.events).slice(0, ANALYTICS_TOP_N);
  const topCerts = topIds.length > 0
    ? await Certificate.find({ id: { $in: topIds.map((t) => t.certificateId) } })
        .select('id certificate_name student_uid status')
        .lean()
    : [];
  const certById = new Map(topCerts.map((c) => [c.id, c]));

  // Fill in every day in the window, including the ones with no activity, so a
  // chart does not silently compress gaps into a straight line between spikes.
  const series = [];
  for (let i = windowDays - 1; i >= 0; i--) {
    const day = new Date(Date.now() - i * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
    series.push({ day, events: byDay.get(day) || 0 });
  }

  return {
    windowDays,
    totalEvents: rows.length,
    byAction: Object.fromEntries([...byAction.entries()].sort((a, b) => b[1] - a[1])),
    byActorRole: Object.fromEntries([...actorRoles.entries()].sort((a, b) => b[1] - a[1])),
    series,
    topCertificates: topIds.map((t) => ({
      ...t,
      certificateName: certById.get(t.certificateId)?.certificate_name || null,
      studentUid: certById.get(t.certificateId)?.student_uid || null,
      status: certById.get(t.certificateId)?.status || null,
    })),
  };
}

/**
 * Marks a tracking alert as acknowledged. The acknowledgement is itself
 * recorded as an event, so "who dismissed this" is itself auditable — the same
 * append-only property the rest of the trail has.
 */
async function acknowledgeAlert(certificateId, actor, eventId) {
  const event = await CertificateTrackingEvent.findOne({ id: eventId, certificate_id: certificateId }).lean();
  if (!event) return { acknowledged: false };
  await recordTrackingEvent(
    certificateId,
    'alert_acknowledged',
    actor,
    { acknowledgedEventId: eventId, acknowledgedAction: event.action },
    { visibility: 'private' }
  );
  return { acknowledged: true };
}

/**
 * Resolves the certificates a viewer currently holds an interviewer grant on.
 * Used to scope the tracking feed so a granted interviewer sees the
 * certificates they were actually given, not a wider set.
 */
async function listGrantedCertificateIds(interviewerUserId) {
  if (!interviewerUserId) return [];
  const now = new Date();
  const grants = await CertificateAccessGrant.find({
    interviewer_user_id: interviewerUserId,
    revoked_at: null,
    $or: [{ expires_at: null }, { expires_at: { $gt: now } }],
  })
    .select('certificate_id permissions')
    .lean();
  // Only a grant carrying `view` can justify reading a tracking timeline.
  return grants
    .filter((g) => {
      const perms = g.permissions;
      const list = Array.isArray(perms) ? perms : typeof perms === 'string' ? safeParse(perms) : [];
      return list.includes('view') || list.includes('verify');
    })
    .map((g) => g.certificate_id);
}

function safeParse(value) {
  try {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

/**
 * Whether a user may read a certificate's tracking timeline, and at what
 * audience. Centralised here so the interviewer's new access path is defined in
 * exactly one place and cannot drift from the route that uses it.
 */
async function resolveTrackingAudience(user, cert) {
  if (!user || !cert) return { allowed: false, audience: 'public', reason: 'not_authenticated' };
  if (user.role === 'student_admin') return { allowed: true, audience: 'insider' };
  if (cert.student_id === user.id) return { allowed: true, audience: 'insider' };
  if (cert.provider_id === user.id) return { allowed: true, audience: 'insider' };

  if (user.role === 'interviewer') {
    const ids = await listGrantedCertificateIds(user.id);
    if (ids.includes(cert.id)) return { allowed: true, audience: 'granted' };
  }

  return { allowed: false, audience: 'public', reason: 'no_grant' };
}

export {
  recordTrackingEvent,
  recordHit,
  listCertificateEvents,
  buildTrackingStateForCertificate,
  buildTrackingPayload,
  buildPublicTrackingPayload,
  listViewerActivity,
  listCertificateHits,
  buildTrackingAnalytics,
  acknowledgeAlert,
  listGrantedCertificateIds,
  resolveTrackingAudience,
  safeParse,
};
