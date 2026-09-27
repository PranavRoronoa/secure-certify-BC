/*
 * Certificate tracking — pure state derivation and audience redaction.
 *
 * Split out from `services/tracking.js` for the same reason
 * `utils/queryOptions.js` and `services/verificationMatching.js` are: this
 * module imports nothing at all, so the rules that decide what a tracker shows
 * and who is allowed to see it can be exercised without a database, a server,
 * or a network. `services/tracking.js` owns the writes and the queries; this
 * file owns the meaning.
 *
 * Two rules govern everything below:
 *
 *   1. There is one authority per question. `computeTrackingState` is the only
 *      place a certificate's tracking state is decided, exactly as
 *      `lifecycle.js:computeValidity` is the only place its validity is
 *      decided. No route re-derives a step count.
 *
 *   2. Redaction is subtractive and fail-closed. A public reader is shown
 *      strictly less than a private one, and a new event action is withheld
 *      from the public surface until it is explicitly classified as safe. The
 *      default is always "do not show it".
 */

// The happy path, in the order a certificate actually travels it. Each step is
// satisfied by the first event carrying one of its `satisfiedBy` actions.
const TRACKING_STEPS = [
  {
    key: 'issued',
    label: 'Issued',
    description: 'The certificate was created and issued to the student.',
    satisfiedBy: ['issued', 'created'],
  },
  {
    key: 'integrity_verified',
    label: 'Integrity verified',
    description: 'The stored file was hashed and matched against the issued hash.',
    satisfiedBy: ['integrity_verified', 'external_verification', 'public_verified'],
  },
  {
    key: 'anchored',
    label: 'Anchored to the ledger',
    description: 'The certificate hash was written to the blockchain ledger.',
    satisfiedBy: ['anchored'],
  },
  {
    key: 'published',
    label: 'Published to IPFS',
    description: 'The certificate was pinned to decentralized storage.',
    satisfiedBy: ['published_ipfs'],
  },
];

/*
 * States that end the journey. These outrank progress: a certificate that has
 * been revoked did not stop at "anchored", it ended. The ordering mirrors
 * lifecycle.js's VALIDITY_ORDER and for the same reason — supersession outranks
 * revocation, because once a certificate is superseded the replacement is the
 * authoritative document and a later revocation of the original is incidental.
 */
const TRACKING_TERMINAL_STATES = ['SUPERSEDED', 'REVOKED', 'EXPIRED', 'DRAFT'];

const TRACKING_TERMINAL_PRECEDENCE = ['SUPERSEDED', 'REVOKED', 'EXPIRED', 'DRAFT'];

// The read actions that make up the "hits" summary on a tracker.
const HIT_ACTIONS = ['viewed', 'downloaded', 'public_verified', 'tracking_viewed'];

/**
 * Normalises a timestamp that may arrive as a Date, an ISO string, or null.
 * Returns null for anything unparseable rather than an Invalid Date, so a
 * malformed row degrades to "no timestamp" instead of rendering "Invalid Date"
 * in the UI.
 */
function normaliseAt(value) {
  if (!value) return null;
  const asDate = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(asDate.getTime())) return null;
  return asDate;
}

function isoOrNull(value) {
  const asDate = normaliseAt(value);
  return asDate ? asDate.toISOString() : null;
}

/**
 * The terminal state for a certificate, or null if it is still travelling.
 *
 * Mirrors computeValidity's precedence exactly so the tracker and the verdict a
 * verifier is shown can never disagree about whether a certificate is dead.
 */
function computeTerminalState(cert) {
  if (!cert) return null;
  if (cert.superseded_by_certificate_id || cert.status === 'superseded') return 'SUPERSEDED';
  if (cert.status === 'revoked' || cert.revoked_at) return 'REVOKED';
  if (cert.status === 'draft') return 'DRAFT';
  const validUntil = normaliseAt(cert.valid_until);
  if (validUntil && validUntil.getTime() < Date.now()) return 'EXPIRED';
  return null;
}

/**
 * Builds the step list and overall tracking state for a certificate.
 *
 * `events` is the certificate's full tracking timeline in any order — the
 * function sorts a copy, because a caller passing the raw query result should
 * not have its array mutated out from under it.
 *
 * Returns:
 *   state          the single label to show (e.g. 'ANCHORED', 'REVOKED')
 *   currentStep    0-based index of the first incomplete step, or
 *                  TRACKING_STEPS.length when the journey is complete
 *   totalSteps     always TRACKING_STEPS.length
 *   steps[]        { key, label, description, state, at, actor, actions[] }
 *   counts         { views, downloads, verifications, total }
 *   lastActivityAt ISO timestamp of the most recent event, or null
 */
function computeTrackingState(cert, events = []) {
  const ordered = [...(events || [])]
    .filter(Boolean)
    .sort((a, b) => {
      const left = normaliseAt(a.at)?.getTime() ?? 0;
      const right = normaliseAt(b.at)?.getTime() ?? 0;
      if (left !== right) return left - right;
      // Stable tiebreak so two events written in the same millisecond (which
      // happens in the lifecycle tests, where issuance and anchoring can land
      // together) still render in a deterministic order.
      return String(a.id || '').localeCompare(String(b.id || ''));
    });

  const steps = TRACKING_STEPS.map((step) => {
    // A milestone is satisfied by its FIRST qualifying event. Re-verifying a
    // certificate three months later must not move the moment it was anchored.
    const match = ordered.find((e) => step.satisfiedBy.includes(e.action));
    let state = 'pending';
    if (match) state = 'done';
    return {
      key: step.key,
      label: step.label,
      description: step.description,
      state,
      at: match ? isoOrNull(match.at) : null,
      actor: match ? match.actor_user_code || match.by || null : null,
      actions: step.satisfiedBy,
    };
  });

  // The first step that has not happened is the one the certificate is on.
  let currentStep = steps.findIndex((s) => s.state !== 'done');
  if (currentStep === -1) currentStep = steps.length;

  const terminal = computeTerminalState(cert);
  let state;
  if (terminal) {
    state = terminal;
    // A dead certificate does not sit on a progress step pretending to be
    // mid-journey, so any step it never reached is marked as not-taken rather
    // than pending.
    for (const step of steps) {
      if (step.state === 'pending') step.state = 'not_taken';
    }
  } else if (currentStep >= steps.length) {
    state = 'COMPLETE';
  } else if (currentStep === 0) {
    // Nothing has happened yet.
    state = 'NOT_ISSUED';
  } else {
    // The state names the last milestone the certificate REACHED, not the one
    // it is waiting for. A certificate that has been issued and not yet
    // verified reads "ISSUED" with `currentStep` pointing at the verification
    // step — naming the outstanding step instead would describe a certificate
    // that has not been issued as "ISSUED", and would call a fully-anchored
    // certificate "PUBLISHED" before it was ever pinned.
    state = steps[currentStep - 1].key.toUpperCase();
  }

  const counts = { views: 0, downloads: 0, verifications: 0, total: ordered.length };
  for (const event of ordered) {
    if (event.action === 'viewed' || event.action === 'tracking_viewed') counts.views += 1;
    else if (event.action === 'downloaded') counts.downloads += 1;
    else if (event.action === 'public_verified' || event.action === 'integrity_verified' || event.action === 'external_verification') {
      counts.verifications += 1;
    }
  }

  const lastEvent = ordered.length > 0 ? ordered[ordered.length - 1] : null;

  return {
    state,
    terminal,
    isTerminal: Boolean(terminal),
    currentStep,
    totalSteps: steps.length,
    steps,
    counts,
    lastActivityAt: lastEvent ? isoOrNull(lastEvent.at) : null,
  };
}

/**
 * The `visibility` an action gets when a caller does not state one.
 *
 * Mirrors the PUBLIC_ACTIONS set on the model, but lives here as well so the
 * pure module stays the single place the rule is expressed and the model only
 * has to enforce the resulting value. New actions are private by default.
 */
function defaultVisibilityFor(action) {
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
  return PUBLIC_ACTIONS.has(action) ? 'public' : 'private';
}

/**
 * Strips a detail payload down to what a public reader may see.
 *
 * The allowlist is explicit rather than a denylist: keys not named here are
 * dropped. A future action that starts writing `{ revokedByRole: ... }` is
 * therefore withheld from the public surface by default, instead of shipping
 * and being discovered in production.
 */
const PUBLIC_DETAIL_KEYS = new Set([
  'result',
  'reference',
  'txHash',
  'alreadyAnchored',
  'anchoredAt',
  'cid',
  'replacementCertificateId',
  'replacedCertificateId',
  'revokedByRole',
  'fields',
]);

function redactDetailForPublic(detail) {
  if (!detail || typeof detail !== 'object' || Array.isArray(detail)) return null;
  const out = {};
  for (const [key, value] of Object.entries(detail)) {
    if (!PUBLIC_DETAIL_KEYS.has(key)) continue;
    out[key] = value;
  }
  return Object.keys(out).length > 0 ? out : null;
}

/**
 * The audience a request is being served to.
 *
 * `public`      — an anonymous holder of the certificate's QR token. Sees
 *                 public-visibility events only, with no actor identity.
 * `granted`     — an interviewer holding a grant. Sees public events plus
 *                 their OWN private events (so they can see "you viewed this on
 *                 the 3rd") but nobody else's private history.
 * `insider`     — the owning student, the issuing provider, or an admin. Sees
 *                 everything.
 */
function normaliseAudience(audience) {
  if (audience === 'public' || audience === 'granted' || audience === 'insider') return audience;
  return 'public';
}

/**
 * Applies audience rules to a timeline.
 *
 * `viewer` identifies the 'granted' reader so their own rows can be kept. Pass
 * `{ id, userCode }`; the match is on either so a caller that only has the
 * session id still gets the right answer.
 */
function redactTimelineForAudience(events, audience, viewer = null) {
  const resolved = normaliseAudience(audience);
  const viewerId = viewer?.id || null;
  const viewerCode = viewer?.userCode || viewer?.user_code || null;

  return (events || []).filter(Boolean).filter((event) => {
    if (resolved === 'insider') return true;
    if (event.visibility === 'public') return true;
    if (resolved === 'public') return false;
    // 'granted': private events are visible only to their own author.
    if (!viewerId && !viewerCode) return false;
    if (event.actor_user_id && viewerId && event.actor_user_id === viewerId) return true;
    if (event.actor_user_code && viewerCode && event.actor_user_code === viewerCode) return true;
    return false;
  }).map((event) => {
    if (resolved === 'insider') {
      return { ...event, at: isoOrNull(event.at) ?? event.at ?? null };
    }
    // A public or granted reader is told *that* something happened and never
    // who did it. Even the granted reader does not see other people's
    // identities — they only see their own rows, and those are their own.
    const isOwn = (event.actor_user_id && viewerId && event.actor_user_id === viewerId)
      || (event.actor_user_code && viewerCode && event.actor_user_code === viewerCode);
    if (resolved === 'granted' && isOwn) {
      return { ...event, at: isoOrNull(event.at) ?? event.at ?? null };
    }
    return {
      id: event.id || null,
      certificate_id: event.certificate_id,
      action: event.action,
      at: isoOrNull(event.at) ?? event.at ?? null,
      actor_user_id: null,
      actor_user_code: null,
      actor_role: null,
      detail: redactDetailForPublic(event.detail),
      visibility: event.visibility,
    };
  });
}

/**
 * The public tracking payload for an anonymous QR-token holder: the lifecycle
 * steps and counts, but never a timeline. The step list is a *summary* the
 * tracker computes from the certificate's own state, not a replay of who did
 * what, which is why it is safe to expose without the events behind it.
 */
function buildPublicTrackingSummary(cert, events = [], validity = null) {
  const tracking = computeTrackingState(cert, events);
  return {
    certificateId: cert?.id || null,
    certificateName: cert?.certificate_name || null,
    studentUid: cert?.student_uid || null,
    registrationNumber: cert?.registration_number || null,
    issuedAt: isoOrNull(cert?.issued_at),
    validUntil: isoOrNull(cert?.valid_until) || (validity?.validUntil ?? null),
    validity: validity?.validity || tracking.state,
    trackingState: tracking.state,
    isTerminal: tracking.isTerminal,
    currentStep: tracking.currentStep,
    totalSteps: tracking.totalSteps,
    // Only the step labels and whether they are done — no actor, no timestamp.
    steps: tracking.steps.map((s) => ({ key: s.key, label: s.label, state: s.state })),
    counts: { views: tracking.counts.views, downloads: tracking.counts.downloads },
    lastActivityAt: tracking.lastActivityAt,
  };
}

export {
  TRACKING_STEPS,
  TRACKING_TERMINAL_STATES,
  TRACKING_TERMINAL_PRECEDENCE,
  HIT_ACTIONS,
  normaliseAt,
  isoOrNull,
  computeTerminalState,
  computeTrackingState,
  defaultVisibilityFor,
  redactDetailForPublic,
  normaliseAudience,
  redactTimelineForAudience,
  buildPublicTrackingSummary,
};
