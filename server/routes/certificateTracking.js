import express from 'express';
import jwt from 'jsonwebtoken';
import { requireAuth } from '../middleware/authorize.js';
import { rateLimit } from '../utils/rateLimit.js';
import { Certificate, User, UserRole } from '../models/index.js';
import { JWT_SECRET, tokenBlacklist } from './auth.js';
import {
  recordTrackingEvent,
  recordHit,
  listViewerActivity,
  listCertificateHits,
  buildTrackingAnalytics,
  buildTrackingPayload,
  buildPublicTrackingPayload,
  buildTrackingStateForCertificate,
  acknowledgeAlert,
  listGrantedCertificateIds,
  resolveTrackingAudience,
} from '../services/tracking.js';
import { publishTrackingEvent } from '../services/realtime.js';

const router = express.Router();

/*
 * Certificate tracking.
 *
 * Four audiences, each with a different view of the same trail:
 *
 *   insider   the owning student, the issuing provider, or an admin. Sees the
 *             whole timeline including actor identity.
 *   granted   an interviewer holding a `view`/`verify` grant. This is new
 *             access — the pre-existing /certificates/:id/events route
 *             deliberately excluded granted interviewers — and it is scoped
 *             twice: public events for the certificate as a whole, plus their
 *             own private events, and never anybody else's.
 *   public    an anonymous holder of the QR token. Summary only.
 *   anon      no token and no session. 401.
 */

const trackingRouteLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 120,
  keyFn: (req) => (req.authUser && req.authUser.id) || req.ip,
});
router.use(trackingRouteLimiter);

// The public tracking lookup is a capability check, so it gets a tighter
// budget than the authenticated reads — same reasoning as publicVerifyLimiter.
const publicTrackLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  keyFn: (req) => req.ip,
});

const parsePositiveInt = (value, fallback, max) => {
  const n = Number.parseInt(value, 10);
  if (!Number.isInteger(n) || n <= 0) return fallback;
  return Math.min(n, max);
};

const escapeRegExp = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// --- Per-certificate tracking -----------------------------------------------

/**
 * GET /api/certificates/:id/tracking
 *
 * The full tracker for one certificate: derived state, a redacted timeline,
 * and the access-hit log. This is the endpoint the stepper UI renders.
 */
router.get('/certificates/:id/tracking', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const cert = await Certificate.findOne({ id: req.params.id }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    const { allowed, audience, reason } = await resolveTrackingAudience(user, cert);
    if (!allowed) {
      return res.status(403).json({
        error:
          reason === 'no_grant'
            ? "You do not have access to this certificate. Ask the student to share it with you to see its tracking history."
            : 'You do not have access to this certificate',
      });
    }

    const isInsider = audience === 'insider';
    const payload = await buildTrackingPayload(cert, user, audience, {
      includeAllHits: isInsider,
      hitViewerId: isInsider ? null : user.id,
      // The QR token is a capability, so it is only ever echoed to someone who
      // already has full access to the certificate.
      includeQrToken: isInsider,
    });

    // Reading the tracker is itself a tracked action, so an owner can see that
    // a granted interviewer opened the record. Not recorded for the owner or
    // the provider looking at their own certificate — that would fill the feed
    // with the owner's own refreshes.
    if (!isInsider) {
      const evt = await recordHit(cert.id, 'view', user, { certificateHint: cert });
      publishTrackingEvent('certificate', cert.id, {
        action: 'viewed',
        at: evt?.at || new Date().toISOString(),
        actor_user_code: user.userCode || null,
      });
    }

    res.json({ data: { ...payload, audience } });
  } catch (err) {
    console.error('Certificate tracking error:', err);
    res.status(500).json({ error: 'Failed to load certificate tracking' });
  }
});

/**
 * GET /api/certificates/:id/tracking/hits
 *
 * Who has viewed, verified, or downloaded this certificate. No IP addresses and
 * no user agents are stored, so a row is an identity, an action, and a time.
 */
router.get('/certificates/:id/tracking/hits', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const cert = await Certificate.findOne({ id: req.params.id }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    const { allowed, audience, reason } = await resolveTrackingAudience(user, cert);
    if (!allowed) {
      return res.status(403).json({
        error:
          reason === 'no_grant'
            ? 'You do not have access to this certificate'
            : 'You do not have access to this certificate',
      });
    }

    const limit = parsePositiveInt(req.query.limit, 100, 500);
    const all = await listCertificateHits(cert.id, { limit: 500 });

    // A granted interviewer sees their own access history on this certificate,
    // which is how they confirm what they already looked at. They do not get
    // the owner's or the provider's activity.
    const hits = audience === 'insider'
      ? all.slice(0, limit)
      : all.filter((h) => h.actor_user_id === user.id).slice(0, limit);

    res.json({ data: { hits, audience, total: hits.length } });
  } catch (err) {
    console.error('Certificate hits error:', err);
    res.status(500).json({ error: 'Failed to load certificate access history' });
  }
});

/**
 * POST /api/certificates/:id/tracking/ack
 *
 * Acknowledges a tracking alert. The acknowledgement is itself recorded as an
 * event, so "who dismissed this" is auditable too.
 */
router.post('/certificates/:id/tracking/ack', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const eventId = typeof req.body?.eventId === 'string' ? req.body.eventId : null;
    if (!eventId) return res.status(400).json({ error: 'eventId is required' });

    const cert = await Certificate.findOne({ id: req.params.id }).lean();
    if (!cert) return res.status(404).json({ error: 'Certificate not found' });

    const { allowed, audience } = await resolveTrackingAudience(user, cert);
    if (!allowed) return res.status(403).json({ error: 'You do not have access to this certificate' });
    // A granted interviewer's alerts are their own to dismiss, not the owner's.
    if (audience === 'granted') {
      return res.status(403).json({ error: 'Only the certificate owner, issuing provider, or an admin can acknowledge alerts' });
    }

    const result = await acknowledgeAlert(cert.id, user, eventId);
    if (!result.acknowledged) return res.status(404).json({ error: 'Tracking event not found' });

    res.json({ data: { acknowledged: true } });
  } catch (err) {
    console.error('Tracking ack error:', err);
    res.status(500).json({ error: 'Failed to acknowledge the tracking alert' });
  }
});

// --- Public tracking by registration number ---------------------------------

/**
 * GET /api/verify/track/:registrationNumber
 *
 * A public tracker for someone who has the number printed on the certificate.
 *
 * The number alone is NOT enough. `registration_number` is sequential and
 * printed on the physical document, so treating it as a capability would let
 * anyone enumerate the registry; the QR token is 192 bits of CSPRNG and is the
 * project's existing capability model. The number therefore only *selects* the
 * certificate — the requester must also prove they hold the token (query
 * string) or present a session with access. This keeps the convenient lookup
 * without weakening what a number is worth.
 *
 * The response is a summary with no timeline, no actor identity and no detail
 * payloads; see buildPublicTrackingSummary.
 */
router.get('/verify/track/:registrationNumber', publicTrackLimiter, async (req, res) => {
  try {
    const registrationNumber = String(req.params.registrationNumber || '').trim();
    if (!registrationNumber || registrationNumber.length > 128) {
      return res.status(400).json({ data: { result: 'INVALID' } });
    }

    // Case-insensitive match: the number may have been transcribed by hand.
    const cert = await Certificate.findOne({
      registration_number: { $regex: `^${escapeRegExp(registrationNumber)}$`, $options: 'i' },
    }).lean();

    // Do not distinguish "no such certificate" from "wrong token" on a
    // capability endpoint — either way the caller learns nothing.
    const fail = () => res.status(404).json({ data: { result: 'NOT_FOUND' } });
    if (!cert) return fail();

    const presentedToken = typeof req.query.token === 'string' ? req.query.token : '';
    const tokenMatches = Boolean(presentedToken) && presentedToken.length <= 200
      && presentedToken === cert.qr_token;

    // A signed-in user does not need the token, but must still have access.
    let sessionAllows = false;
    if (!tokenMatches) {
      const header = req.headers.authorization || '';
      const bearer = header.startsWith('Bearer ') ? header.slice(7) : '';
      if (bearer) {
        const viewer = await tryResolveUser(bearer);
        if (viewer) {
          const { allowed } = await resolveTrackingAudience(viewer, cert);
          sessionAllows = allowed;
        }
      }
    }

    if (!tokenMatches && !sessionAllows) return fail();

    const payload = await buildPublicTrackingPayload(cert);
    await recordTrackingEvent(cert.id, 'tracking_viewed', null, { via: 'registration_number' }, {
      visibility: 'public',
      certificateHint: cert,
    });

    res.json({ data: { result: 'FOUND', ...payload } });
  } catch (err) {
    console.error('Public tracking error:', err);
    res.status(500).json({ data: { result: 'ERROR' } });
  }
});

/**
 * Resolves a bearer token to the same `req.authUser` shape requireAuth builds,
 * but without rejecting the request. Used by the public track route where an
 * absent or stale token is an expected outcome rather than an error.
 */
async function tryResolveUser(bearer) {
  try {
    if (tokenBlacklist.has(bearer)) return null;
    const decoded = jwt.verify(bearer, JWT_SECRET);
    const user = await User.findOne({ id: decoded.id }).lean();
    if (!user) return null;
    const roleRow = await UserRole.findOne({ user_id: decoded.id }).lean();
    return {
      id: user.id,
      email: user.email,
      userCode: user.user_code,
      role: roleRow?.role || null,
    };
  } catch {
    return null;
  }
}

// --- Viewer activity feed ---------------------------------------------------

/**
 * GET /api/tracking/feed
 *
 * The signed-in viewer's own tracking activity, newest first. For an
 * interviewer this is the primary surface: the certificates they hold grants
 * on, and what has happened to them.
 */
router.get('/tracking/feed', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const page = parsePositiveInt(req.query.page, 1, 100000);
    const perPage = parsePositiveInt(req.query.perPage, 25, 100);
    const before = typeof req.query.before === 'string' ? req.query.before : null;

    const limit = page * perPage;
    const rows = await listViewerActivity(user, { limit, before });

    // For an interviewer, annotate each row with whether they still hold a
    // grant on that certificate, so a revoked share is visible rather than
    // silently stale.
    let grantedIds = null;
    if (user.role === 'interviewer') {
      grantedIds = new Set(await listGrantedCertificateIds(user.id));
    }

    const data = rows.map((row) => ({
      ...row,
      hasActiveGrant: grantedIds ? grantedIds.has(row.certificateId) : null,
    }));

    res.json({
      data: data.slice((page - 1) * perPage, page * perPage),
      page,
      perPage,
      total: data.length,
      hasMore: data.length === limit,
    });
  } catch (err) {
    console.error('Tracking feed error:', err);
    res.status(500).json({ error: 'Failed to load your tracking activity' });
  }
});

/**
 * GET /api/tracking/certificates
 *
 * The certificates a granted interviewer currently has access to, each with its
 * derived tracking state. Drives the interviewer's tracking dashboard grid.
 */
router.get('/tracking/certificates', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const page = parsePositiveInt(req.query.page, 1, 100000);
    const perPage = parsePositiveInt(req.query.perPage, 25, 100);
    const q = typeof req.query.q === 'string' ? req.query.q.trim() : '';

    // The audience decides the set: an interviewer sees only what they were
    // granted, a student their own, a provider what they issued.
    let query;
    if (user.role === 'interviewer') {
      const ids = await listGrantedCertificateIds(user.id);
      if (ids.length === 0) {
        return res.json({ data: [], page, perPage, total: 0, hasMore: false });
      }
      query = { id: { $in: ids } };
    } else if (user.role === 'certificate_provider') {
      query = { provider_id: user.id };
    } else {
      query = { student_id: user.id };
    }

    if (q) {
      const rx = new RegExp(escapeRegExp(q), 'i');
      query.$or = [{ certificate_name: rx }, { student_uid: rx }, { registration_number: rx }];
    }

    const total = await Certificate.countDocuments(query);
    const certs = await Certificate.find(query)
      .sort({ created_at: -1 })
      .skip((page - 1) * perPage)
      .limit(perPage)
      .lean();

    // The derived state is computed per certificate from its own events. Bounded
    // by perPage so this stays a fixed number of queries per page.
    const data = [];
    for (const cert of certs) {
      const tracking = await buildTrackingStateForCertificate(cert);
      data.push({
        id: cert.id,
        certificateName: cert.certificate_name,
        studentUid: cert.student_uid,
        registrationNumber: cert.registration_number,
        status: cert.status,
        issuedAt: cert.issued_at ? new Date(cert.issued_at).toISOString() : null,
        trackingState: tracking.state,
        currentStep: tracking.currentStep,
        totalSteps: tracking.totalSteps,
        counts: tracking.counts,
        lastActivityAt: tracking.lastActivityAt,
      });
    }

    res.json({ data, page, perPage, total, hasMore: page * perPage < total });
  } catch (err) {
    console.error('Tracking certificates error:', err);
    res.status(500).json({ error: 'Failed to load your tracked certificates' });
  }
});

// --- Analytics --------------------------------------------------------------

/**
 * GET /api/tracking/analytics
 *
 * Aggregated tracking volume. A provider sees their own certificates; an admin
 * sees the whole system. Interviewers and students have no aggregate view —
 * they are looking at other people's certificates and have no business
 * counting them.
 */
router.get('/tracking/analytics', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    let providerUserId = null;
    if (user.role === 'certificate_provider') {
      providerUserId = user.id;
    } else if (user.role !== 'student_admin') {
      return res.status(403).json({
        error: 'Tracking analytics are available to certificate providers and admins only',
      });
    }

    const days = parsePositiveInt(req.query.days, 30, 365);
    const data = await buildTrackingAnalytics({ providerUserId, days });
    res.json({ data: { ...data, scope: providerUserId ? 'provider' : 'all' } });
  } catch (err) {
    console.error('Tracking analytics error:', err);
    res.status(500).json({ error: 'Failed to load tracking analytics' });
  }
});

export default router;
