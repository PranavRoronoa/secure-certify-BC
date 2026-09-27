// The chatbot's tool layer — the security boundary between the model and
// MongoDB.
//
// The model cannot reach the database. It can only name one of five actions
// from a fixed allowlist and supply at most one string argument. Everything a
// tool returns is built here, field by field, from data the backend has already
// authorized.
//
// The rules that make this safe, in the order they are applied:
//
//   1. Identity comes from `authUser`, which requireAuth (middleware/authorize.js)
//      derived from the verified JWT. There is no `userId` argument to pass and
//      none is read: the pure gate in services/chatToolContract.js drops any
//      identity-shaped key the model invents, so a model that hallucinates a
//      userId changes nothing.
//   2. The action must be in TOOL_ALLOWLIST. Anything else — including anything
//      resembling SQL, a Mongo filter, a shell command, a URL or code — is
//      refused by name lookup and never dispatched.
//   3. Arguments are whitelisted (only `certificateId`) and format-validated.
//      The pattern admits letters, digits, dash and underscore only, so a value
//      can never be a Mongo operator document such as `{"$ne": null}` or contain
//      a dot that would walk into a nested path.
//   4. Ownership is re-derived per call from the database, not from anything the
//      model said. A certificate the signed-in user cannot see is reported as
//      "not found", identically to a certificate that does not exist — the
//      response never reveals that another user's certificate exists.
//   5. Results are assembled field by field. No password, token, hash, QR token,
//      file URL, internal id or counterparty identity is ever included.
//
// The allowlist and argument-validation rules themselves live in
// services/chatToolContract.js so they can be read and tested without a
// database; this file is the half that actually reads application data.
//
// Reuse: rather than re-implementing certificate logic, this module composes the
// same primitives the REST routes use — `canVerifyCertificate` and `hasPermission`
// (services/grants.js), `computeIntegrityResult` (utils/fileAccess.js) and
// `computeValidity` (services/lifecycle.js). The verdict a user gets in chat is
// the same verdict they get on the page, because it is literally the same code.

import { Certificate, AccessRequest, CertificateAccessGrant } from '../models/index.js';
import { canVerifyCertificate, hasPermission, listGrantsForOwner } from './grants.js';
import { computeIntegrityResult } from '../utils/fileAccess.js';
import { computeValidity } from './lifecycle.js';
import {
  TOOL_ALLOWLIST,
  CERTIFICATE_ID_PATTERN,
  sanitiseArguments,
  isAllowedTool,
  toolNotAllowed,
} from './chatToolContract.js';

// The allowlist, pattern and argument rules are re-exported here so callers
// that already depend on this module (and only this module) do not need to know
// the contract lives in a separate file.

// Certificate statuses as the schema defines them, used to sanity-check nothing
// but to phrase results for the model.
const CERTIFICATE_STATUSES = new Set(['draft', 'issued', 'revoked', 'superseded']);

// Hard cap on rows handed to the model. The model needs enough to be useful
// ("you have three certificates, the newest is issued"); it does not need an
// unbounded dump of the table, which is the failure mode this limit exists to
// prevent. `total` still reports the true count so the model can say "and N more".
const MAX_ROWS = 20;

const iso = (value) => {
  if (!value) return null;
  const d = value instanceof Date ? value : new Date(value);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
};

// Result keys the model may see about a certificate. One function, so no tool can
// accidentally widen the projection.
function publicCertificate(cert) {
  return {
    certificateId: cert.id,
    certificateName: cert.certificate_name || null,
    fileType: cert.file_type || null,
    status: CERTIFICATE_STATUSES.has(cert.status) ? cert.status : 'unknown',
    issuedAt: iso(cert.issued_at),
    validUntil: iso(cert.valid_until),
  };
}

// The single argument any tool accepts. Everything else the model produced is
// discarded by the shared gate — including a userId, email, role, query or
// filter, which is what makes "the model cannot ask for someone else's data"
// true rather than aspirational.

// Does the signed-in user have an active grant on this certificate, and with
// which permissions? Uses the shared grant primitives, so it agrees exactly with
// the download and verify routes.
async function activeGrantsFor(authUser, certificateId) {
  if (authUser.role !== 'interviewer') return [];
  return CertificateAccessGrant.find({
    certificate_id: certificateId,
    interviewer_user_id: authUser.id,
    revoked_at: null,
    $or: [{ expires_at: null }, { expires_at: { $gt: new Date() } }],
  }).lean();
}

// The read-authorization rule, mirroring GET /api/certificates/:id/details and
// GET /api/certificates/:id/download: admin, the owning student, the issuing
// provider, or an interviewer holding a live grant.
async function canReadCertificate(authUser, cert) {
  if (authUser.role === 'student_admin') return true;
  if (cert.student_id === authUser.id) return true;
  if (cert.provider_id === authUser.id) return true;
  const grants = await activeGrantsFor(authUser, cert.id);
  return grants.some((g) => hasPermission(g, 'view') || hasPermission(g, 'download'));
}

// The not-found answer. Deliberately identical for "no such certificate" and
// "not yours", so the chatbot cannot be used to probe for the existence of other
// accounts' records.
function notFound(certificateId) {
  return {
    found: false,
    certificateId: certificateId || null,
    message:
      'No certificate with that id is available on your account. Check the id, or list your certificates to see the exact ids.',
  };
}

function notFoundResult(certificateId) {
  return { ok: true, data: notFound(certificateId) };
}

// --- Tool 1: get_my_certificates -------------------------------------------
//
// Certificates reachable by the signed-in user, by role. Each role sees a
// different set, and each set is derived from an ownership column — never from a
// value the model supplied.
async function getMyCertificates(authUser) {
  let query = null;

  if (authUser.role === 'certificate_provider') {
    query = { provider_id: authUser.id };
  } else if (authUser.role === 'student_admin') {
    // An administrator manages other people's records but holds none of their
    // own. Saying so is more useful than an empty list that looks like a bug.
    return {
      ok: true,
      data: {
        certificates: [],
        total: 0,
        note:
          'Your account is an administrator account. It does not hold certificates of its own, and the assistant cannot read other people\'s certificates on your behalf.',
      },
    };
  } else if (authUser.role === 'interviewer') {
    // An interviewer's certificates are the ones a student has explicitly shared
    // with them — the same set their "My Access" page shows.
    const grants = await CertificateAccessGrant.find({
      interviewer_user_id: authUser.id,
      revoked_at: null,
      $or: [{ expires_at: null }, { expires_at: { $gt: new Date() } }],
    })
      .select('certificate_id permissions')
      .lean();

    if (grants.length === 0) {
      return {
        ok: true,
        data: {
          certificates: [],
          total: 0,
          note:
            'No student has shared a certificate with you yet. You can request access from the Request Access page.',
        },
      };
    }

    const certs = await Certificate.find({ id: { $in: grants.map((g) => g.certificate_id) } })
      .select('id certificate_name file_type status issued_at valid_until')
      .lean();

    const permissionsByCertificate = new Map();
    for (const g of grants) {
      const current = permissionsByCertificate.get(g.certificate_id) || [];
      permissionsByCertificate.set(g.certificate_id, Array.from(new Set([...current, ...(Array.isArray(g.permissions) ? g.permissions : [])])));
    }

    const total = certs.length;
    const certificates = await Promise.all(
      certs
        .sort((a, b) => (iso(b.issued_at) || '').localeCompare(iso(a.issued_at) || ''))
        .slice(0, MAX_ROWS)
        .map(async (cert) => ({
          ...publicCertificate(cert),
          permissions: permissionsByCertificate.get(cert.id) || [],
        })),
    );

    return { ok: true, data: { certificates, total } };
  } else {
    // Students, and any account with no role row: the certificates issued to them.
    query = { student_id: authUser.id };
  }

  const total = await Certificate.countDocuments(query);
  const certs = await Certificate.find(query)
    .select('id certificate_name file_type status issued_at valid_until')
    .sort({ issued_at: -1, created_at: -1 })
    .limit(MAX_ROWS)
    .lean();

  if (total === 0) {
    return {
      ok: true,
      data: {
        certificates: [],
        total: 0,
        note:
          authUser.role === 'certificate_provider'
            ? 'You have not issued any certificates yet.'
            : 'You do not have any certificates on this account yet.',
      },
    };
  }

  return { ok: true, data: { certificates: certs.map(publicCertificate), total } };
}

// --- Tool 2: get_certificate_status -----------------------------------------
async function getCertificateStatus(args, authUser) {
  const { certificateId } = args;
  if (!certificateId) return notFoundResult(null);

  const cert = await Certificate.findOne({ id: certificateId }).lean();
  if (!cert) return notFoundResult(certificateId);
  if (!(await canReadCertificate(authUser, cert))) return notFoundResult(certificateId);

  const validity = await computeValidity(cert);

  return {
    ok: true,
    data: {
      found: true,
      ...publicCertificate(cert),
      lifecycle: validity.validity,
      readyForDownload: cert.status === 'issued',
    },
  };
}

// --- Tool 3: verify_certificate ---------------------------------------------
//
// The verdict is computed by the same authorities the verification page uses:
// the SHA-256 fingerprint recomputed from the file on disk, and the shared
// lifecycle precedence. The model only narrates the result.
//
// Note the hashes themselves are NOT returned. The user does not need them, and
// the fingerprint is an internal integrity artefact.
async function verifyCertificate(args, authUser) {
  const { certificateId } = args;
  if (!certificateId) return notFoundResult(null);

  const cert = await Certificate.findOne({ id: certificateId }).lean();
  if (!cert) return notFoundResult(certificateId);

  // Reuse the app's single verify authority rather than a second rule set.
  if (!(await canVerifyCertificate(authUser, cert))) return notFoundResult(certificateId);

  const integrity = await computeIntegrityResult(cert);
  const validity = await computeValidity(cert);
  const lifecycleValid = validity.validity === 'VALID';
  const fileIntact = integrity.result === 'MATCH' || integrity.result === 'NO_FINGERPRINT';

  return {
    ok: true,
    data: {
      found: true,
      valid: lifecycleValid && fileIntact,
      certificateId: cert.id,
      certificateName: cert.certificate_name || null,
      status: CERTIFICATE_STATUSES.has(cert.status) ? cert.status : 'unknown',
      lifecycle: validity.validity,
      // Reported as a verdict word, not a raw internal enum, so the model cannot
      // mis-describe "the file is gone" as "the certificate is fake".
      fileCheck: {
        result: fileIntact ? 'INTACT' : 'ALTERED_OR_MISSING',
        detail: integrity.result,
      },
      issuedAt: iso(cert.issued_at),
      validUntil: iso(cert.valid_until),
      supersededBy: validity.supersededBy
        ? { certificateName: validity.supersededBy.certificateName || null }
        : null,
    },
  };
}

// --- Tool 4: get_application_status -----------------------------------------
//
// There is no "Application" model in this schema. The application-like record a
// user asks about is an AccessRequest — a student asking an interviewer for
// access to a certificate, or an interviewer asking a student — so this tool
// reports the signed-in user's own requests from both sides.
//
// Deliberately minimal: a request id, its status and its dates. No counterparty
// name, email or user code, and no certificate ids beyond a count, so the
// assistant cannot be used to enumerate other users.
async function getApplicationStatus(authUser) {
  if (authUser.role === 'student_admin') {
    const pending = await AccessRequest.countDocuments({ status: 'pending' });
    return {
      ok: true,
      data: {
        role: authUser.role,
        requests: [],
        total: 0,
        summary: `There ${pending === 1 ? 'is' : 'are'} ${pending} access request${pending === 1 ? '' : 's'} awaiting a response.`,
        note: 'An administrator account does not make certificate access requests of its own.',
      },
    };
  }

  if (authUser.role === 'certificate_provider') {
    // Providers issue certificates rather than requesting access to them, so the
    // meaningful "application status" is what they have issued.
    const [issued, draft, revoked] = await Promise.all([
      Certificate.countDocuments({ provider_id: authUser.id, status: 'issued' }),
      Certificate.countDocuments({ provider_id: authUser.id, status: 'draft' }),
      Certificate.countDocuments({ provider_id: authUser.id, status: 'revoked' }),
    ]);
    return {
      ok: true,
      data: {
        role: authUser.role,
        requests: [],
        total: 0,
        summary: `You have issued ${issued} certificate${issued === 1 ? '' : 's'}, with ${draft} still in draft and ${revoked} revoked.`,
        note: 'Your Provider Panel shows the full list and each certificate\'s history.',
      },
    };
  }

  const filter = authUser.role === 'interviewer'
    ? { interviewer_id: authUser.id }
    : { student_id: authUser.id };

  // `total` and `pending` are both counted in the database rather than derived
  // from the returned rows: the row list is capped at MAX_ROWS, so counting it
  // would silently under-report a busy queue and the model would tell the user
  // the wrong number.
  const [total, pending, requests] = await Promise.all([
    AccessRequest.countDocuments(filter),
    AccessRequest.countDocuments({ ...filter, status: 'pending' }),
    AccessRequest.find(filter)
      .select('id status requested_at responded_at approved_certificate_ids')
      .sort({ requested_at: -1 })
      .limit(MAX_ROWS)
      .lean(),
  ]);

  const rows = requests.map((r) => {
    let approvedCount = 0;
    const ids = r.approved_certificate_ids;
    if (Array.isArray(ids)) approvedCount = ids.length;
    else if (typeof ids === 'string') {
      try {
        const parsed = JSON.parse(ids || '[]');
        if (Array.isArray(parsed)) approvedCount = parsed.length;
      } catch (_err) {
        approvedCount = 0;
      }
    }

    return {
      requestId: r.id,
      status: r.status,
      requestedAt: iso(r.requested_at),
      respondedAt: iso(r.responded_at),
      approvedCertificateCount: approvedCount,
    };
  });

  const shareNote = authUser.role === 'student' && pending === 0 && total > 0
    ? ' None are waiting on you.'
    : '';

  let note = 'Requests to a certificate holder are answered in the app; the assistant cannot approve, deny or create one.';
  if (authUser.role === 'student') {
    const grants = await listGrantsForOwner(authUser.id);
    const active = grants.filter((g) => !g.revoked_at && (!g.expires_at || new Date(g.expires_at).getTime() > Date.now()));
    note = active.length === 0
      ? 'You have not shared any certificates with an interviewer yet.'
      : `You currently share ${active.length} certificate${active.length === 1 ? '' : 's'} with an interviewer.`;
  }

  return {
    ok: true,
    data: {
      role: authUser.role,
      requests: rows,
      total,
      summary: `${total} access request${total === 1 ? '' : 's'} in total, ${pending} still pending.${shareNote}`,
      note,
    },
  };
}

// --- Tool 5: get_certificate_download_information ---------------------------
//
// Answers "where do I download my certificate" without ever handing out a
// storage URL. `cert.file_url` is an internal uploads path; the only correct
// answer is the app's own authenticated download endpoint plus the page it lives
// on, and that endpoint re-checks authorization on every request anyway.
async function getCertificateDownloadInformation(args, authUser) {
  const { certificateId } = args;
  if (!certificateId) return notFoundResult(null);

  const cert = await Certificate.findOne({ id: certificateId }).lean();
  if (!cert) return notFoundResult(certificateId);

  // Same rule as GET /api/certificates/:id/download: admin, owner, provider, or an
  // interviewer with a live 'download' grant — and a revoked certificate is not
  // downloadable even for someone who otherwise could.
  let permitted = false;
  let viewable = false;
  let blockedByRevocation = false;

  if (authUser.role === 'student_admin' || cert.student_id === authUser.id || cert.provider_id === authUser.id) {
    permitted = true;
    viewable = true;
  } else {
    const grants = await activeGrantsFor(authUser, cert.id);
    viewable = grants.some((g) => hasPermission(g, 'view') || hasPermission(g, 'download'));
    const canDownload = grants.some((g) => hasPermission(g, 'download'));
    const isRevoked = cert.status === 'revoked';
    permitted = canDownload && !isRevoked;
    blockedByRevocation = canDownload && isRevoked;
  }

  if (!viewable) return notFoundResult(certificateId);

  return {
    ok: true,
    data: {
      found: true,
      certificateId: cert.id,
      certificateName: cert.certificate_name || null,
      downloadable: permitted,
      // The app's own route, not a file path. The frontend prefixes its API base
      // URL, and the route re-authorizes on access.
      downloadEndpoint: `/api/certificates/${cert.id}/download`,
      page: '/dashboard/certificates',
      fileType: cert.file_type || null,
      reason: permitted
        ? null
        : blockedByRevocation
          ? 'This certificate has been revoked, so it can no longer be downloaded. It can still be opened to view, and verification reports it as revoked.'
          : 'You do not currently have permission to download this certificate.',
    },
  };
}

const IMPLEMENTATIONS = {
  get_my_certificates: (args, authUser) => getMyCertificates(authUser),
  get_certificate_status: (args, authUser) => getCertificateStatus(args, authUser),
  verify_certificate: (args, authUser) => verifyCertificate(args, authUser),
  get_application_status: (args, authUser) => getApplicationStatus(authUser),
  get_certificate_download_information: (args, authUser) =>
    getCertificateDownloadInformation(args, authUser),
};

/**
 * The only entry point into application data for the chatbot.
 *
 * @param {string} name        Action name proposed by the model.
 * @param {object} rawArgs     Arguments proposed by the model. Untrusted; only
 *                             `certificateId` is read, and only after validation.
 * @param {object} authUser    `req.authUser` from requireAuth. Never model-supplied.
 * @returns {Promise<{ok: boolean, data?: object, error?: {code, message}}>}
 *          Resolves rather than rejects: a failing tool is a normal outcome that
 *          the model should be told about, not a crash.
 */
async function runChatTool(name, rawArgs, authUser) {
  if (!authUser || !authUser.id) {
    return { ok: false, error: { code: 'TOOL_UNAUTHENTICATED', message: 'This tool requires a signed-in user.' } };
  }

  // Allowlist by identity check, never by dynamic property access. A name that
  // is not in TOOL_ALLOWLIST never reaches IMPLEMENTATIONS.
  if (!isAllowedTool(name)) return toolNotAllowed();

  const args = sanitiseArguments(rawArgs);
  const impl = IMPLEMENTATIONS[name];

  try {
    return await impl(args, authUser);
  } catch (err) {
    // A database failure surfaces to the model as "the data could not be read",
    // never as a stack trace, a query, or a hint about the schema.
    console.error('Chat tool error:', { tool: name, userId: authUser.id, message: err && err.message });
    return {
      ok: false,
      error: { code: 'TOOL_FAILED', message: 'The application data could not be read just now.' },
    };
  }
}

export {
  runChatTool,
  sanitiseArguments,
  TOOL_ALLOWLIST,
  CERTIFICATE_ID_PATTERN,
  publicCertificate,
  MAX_ROWS,
};
