import mongoose from 'mongoose';

/*
 * Certificate tracking events.
 *
 * A first-class, indexed record of everything that happens to a certificate.
 * This replaces the `events[]` array that used to live inside the certificate
 * document, because that array could not be indexed or aggregated:
 * `GET /api/providers/audit` had to load every certificate a provider owned
 * and filter/sort the embedded arrays in memory. A row per event makes the
 * same question answerable by the database.
 *
 * Append-only. Nothing in the codebase updates or deletes one of these rows;
 * revocation and supersession are recorded as *additional* events, exactly as
 * they were when they were entries in an array. That preserves the property
 * the audit trail depends on: the order actions happened is the order a
 * verifier reads them back.
 *
 * --- Fields that are denormalised on purpose -------------------------------
 *
 * `owner_user_id` and `provider_user_id` are copied from the certificate at
 * write time. They let every role-scoped feed (a student's own activity, a
 * provider's audit, an interviewer's granted certificates) be a single indexed
 * query instead of a join or a two-phase load. They are snapshots: if a
 * certificate were ever reassigned the older rows would keep pointing at the
 * old owner, which is the correct behaviour for an audit trail.
 *
 * --- `visibility` ---------------------------------------------------------
 *
 * `public`  - safe for an anonymous holder of the certificate's QR token.
 *             Lifecycle facts only: when it was issued, that it was anchored,
 *             that it was revoked.
 * `private` - carries actor identity or internal detail, so it is only ever
 *             returned to the owner, the issuing provider, an admin, or a
 *             granted interviewer looking at their own rows.
 *
 * This is the field that lets a public tracking page exist without becoming a
 * directory of who revoked what and when.
 *
 * --- Deliberately not recorded ---------------------------------------------
 *
 * No IP address and no user agent. A tracking record is permanent and
 * append-only, which makes anything written to it effectively immutable and
 * therefore a liability; an identity (`actor_user_code`) plus an action plus a
 * timestamp answers every question this feature actually needs to answer
 * ("who has seen my certificate", "was this tampered with") without turning the
 * trail into a location log. Anonymous verifications record `actor_user_id:
 * null` and `actor_role: 'public'`.
 */

const TRACKING_ACTIONS = [
  // Issuance and lifecycle — visible to a QR-token holder.
  'created',
  'issued',
  'anchored',
  'revoked',
  'superseded',
  'replaced_certificate',
  'published_ipfs',

  // Verification — `public_verified` is the anonymous QR scan.
  'integrity_verified',
  'public_verified',
  'external_verification',

  // Access events. `private` because they name an interviewer.
  'access_granted',
  'access_revoked',

  // Read tracking. `viewed`/`downloaded` are the hit-tracking rows.
  'viewed',
  'downloaded',
  'tracking_viewed',

  // Edits and alerts.
  'metadata_updated',
  'alert_acknowledged',
];

// Actions whose `detail` payload is safe to hand to an anonymous QR-token
// holder. Anything absent from this list is treated as `private`, so adding a
// new action cannot accidentally leak it — new actions are private by default.
const PUBLIC_ACTIONS = new Set([
  'created',
  'issued',
  'anchored',
  'revoked',
  'superseded',
  'replaced_certificate',
  'published_ipfs',
  'public_verified',
]);

const TRACKING_ROLES = [
  'public',
  'student',
  'student_admin',
  'certificate_provider',
  'interviewer',
];

const trackingEventSchema = new mongoose.Schema(
  {
    id: {
      type: String,
      required: true,
      unique: true,
    },
    certificate_id: {
      type: String,
      required: true,
    },
    // Denormalised scoping keys, copied from the certificate at write time.
    owner_user_id: {
      type: String,
      default: null,
    },
    provider_user_id: {
      type: String,
      default: null,
    },
    // `null` actor means an anonymous request (a public QR verification).
    actor_user_id: {
      type: String,
      default: null,
    },
    // The human-facing identity, e.g. "USR-K3MQ7X". Preferred over the raw id
    // because it survives an account being deleted from a reader's point of
    // view, matching how the old `events[].by` field was written.
    actor_user_code: {
      type: String,
      default: null,
    },
    actor_role: {
      type: String,
      default: null,
      enum: TRACKING_ROLES,
    },
    action: {
      type: String,
      required: true,
      enum: TRACKING_ACTIONS,
    },
    at: {
      type: Date,
      required: true,
      default: () => new Date(),
    },
    detail: {
      type: mongoose.Schema.Types.Mixed,
      default: null,
    },
    // Explicit rather than derived at read time: a row written before an
    // action was reclassified must keep the classification it was stored with,
    // or the audit trail would rewrite history retroactively.
    visibility: {
      type: String,
      required: true,
      enum: ['public', 'private'],
      default: 'private',
    },
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: 'updated_at' },
    collection: 'certificate_tracking_events',
  }
);

// The timeline read: one certificate's events in chronological order.
trackingEventSchema.index({ certificate_id: 1, at: 1 });
// Role-scoped feeds, newest first. These replace the in-memory scans that
// previously walked a provider's or student's whole certificate set.
trackingEventSchema.index({ owner_user_id: 1, at: -1 });
trackingEventSchema.index({ provider_user_id: 1, at: -1 });
// "What has this interviewer looked at" and "who has touched my certificate".
trackingEventSchema.index({ actor_user_id: 1, at: -1 });
// Analytics: volume per action over time.
trackingEventSchema.index({ action: 1, at: -1 });
// Global newest-first feed / retention sweeps.
trackingEventSchema.index({ at: -1 });

const CertificateTrackingEvent = mongoose.model(
  'CertificateTrackingEvent',
  trackingEventSchema
);

export { TRACKING_ACTIONS, TRACKING_ROLES, PUBLIC_ACTIONS };
export default CertificateTrackingEvent;
