import { Certificate } from '../models/index.js';

/*
 * Certificate lifecycle 2.0.
 *
 * Shared helpers for the state every verification surface must agree on:
 * whether a certificate is currently VALID, and — if not — why not. The
 * precedence is deliberate and stable, and every public/authenticated verdict
 * is computed here rather than re-derived in each route:
 *
 *   SUPERSEDED  a replacement has been named for this certificate
 *     > REVOKED it was withdrawn
 *     > EXPIRED its valid_until has passed
 *     > VALID   nothing above applies
 *
 * SUPERSEDED outranks REVOKED on purpose. Once a certificate has been
 * superseded it is a locked historical record: the replacement is the
 * authoritative document, and a later revocation of the original is an
 * incidental action that does not change what the ledger/record says it is.
 */

const VALIDITY_ORDER = ['SUPERSEDED', 'REVOKED', 'EXPIRED', 'VALID'];

function normaliseDate(value) {
  if (!value) return null;
  if (value instanceof Date && Number.isNaN(value.getTime())) return null;
  const asDate = value instanceof Date ? value : new Date(value);
  return Number.isNaN(asDate.getTime()) ? null : asDate;
}

// Reports the certificate's current lifecycle state. `supersededBy` carries
// only the replacement's public-facing identity (name + issue date) — never
// its qr_token or internal id, so a public verifier learns a replacement
// exists without being handed an unguessable capability.
export async function computeValidity(cert) {
  if (!cert) return { validity: 'UNKNOWN', supersededBy: null, validUntil: null };

  const validUntil = normaliseDate(cert.valid_until);

  // Supersession is detected from the linkage field OR the status flag so a
  // record written via either path reads identically.
  const superseded =
    Boolean(cert.superseded_by_certificate_id) || cert.status === 'superseded';

  if (superseded) {
    const replacement = cert.superseded_by_certificate_id
      ? await Certificate.findOne({ id: cert.superseded_by_certificate_id })
          .select('id certificate_name issued_at')
          .lean()
      : null;
    return {
      validity: 'SUPERSEDED',
      validUntil,
      supersededBy: replacement
        ? {
            certificateId: replacement.id,
            certificateName: replacement.certificate_name || null,
            issuedAt: replacement.issued_at ? normaliseDate(replacement.issued_at).toISOString() : null,
          }
        : null,
    };
  }

  // `revoked_at` is as authoritative as `status === 'revoked'`: both are set by
  // the revoke route, and a record carrying either signal must read REVOKED.
  if (cert.status === 'revoked' || cert.revoked_at) {
    return { validity: 'REVOKED', validUntil: validUntil ? validUntil.toISOString() : null, supersededBy: null };
  }

  // A draft has not been issued yet — it must never read as VALID.
  if (cert.status === 'draft') {
    return { validity: 'DRAFT', validUntil: validUntil ? validUntil.toISOString() : null, supersededBy: null };
  }

  if (validUntil && validUntil.getTime() < Date.now()) {
    return { validity: 'EXPIRED', validUntil: validUntil.toISOString(), supersededBy: null };
  }

  return { validity: 'VALID', validUntil: validUntil ? validUntil.toISOString() : null, supersededBy: null };
}

// Appends an audit event to a certificate. Events are append-only: the
// `events` array is pushed to and never mutated in place, so the order in
// which actions happened is the order a verifier reads them back.
export async function recordEvent(certificateId, action, by = null, detail = null) {
  if (!certificateId) return;
  await Certificate.updateOne(
    { id: certificateId },
    {
      $push: {
        events: {
          action,
          at: new Date().toISOString(),
          by,
          detail: detail ?? null,
        },
      },
    }
  );
}

// Replaces `oldCert` with `newCert` on the local backend. Always writes the
// database linkage + audit trail; the on-chain mirror (if any) is the caller's
// concern. Returns the identity the routes respond with.
export async function supersedeLocal({ oldCertificate, newCertificate, actor = null }) {
  const now = new Date().toISOString();

  // Guards against re-supersession and cycles. The route validates ownership
  // and the same-student rule; these checks protect the linkage integrity.
  const [oldState, newState] = await Promise.all([
    Certificate.findOne({ id: oldCertificate.id }).lean(),
    Certificate.findOne({ id: newCertificate.id }).lean(),
  ]);
  if (!oldState || !newState) {
    throw new Error('Both the old and replaced certificate must exist to supersede');
  }
  if (oldState.id === newState.id) {
    throw new Error('A certificate cannot supersede itself');
  }
  if (oldState.superseded_by_certificate_id) {
    throw new Error('The old certificate has already been superseded by another certificate');
  }
  if (newState.supersedes_certificate_id) {
    throw new Error('The replacement certificate already replaces another certificate');
  }
  if (newState.superseded_by_certificate_id) {
    throw new Error('The replacement certificate is itself superseded and cannot be a replacement');
  }
  if (oldState.student_id && newState.student_id && oldState.student_id !== newState.student_id) {
    throw new Error('A certificate can only supersede another certificate issued to the same student');
  }

  await Certificate.updateOne(
    { id: oldCertificate.id },
    {
      $set: {
        status: 'superseded',
        superseded_by_certificate_id: newCertificate.id,
      },
      $push: {
        events: {
          action: 'superseded',
          at: now,
          by: actor,
          detail: { replacementCertificateId: newCertificate.id },
        },
      },
    }
  );

  await Certificate.updateOne(
    { id: newCertificate.id },
    {
      $set: {
        supersedes_certificate_id: oldCertificate.id,
      },
      $push: {
        events: {
          action: 'replaced_certificate',
          at: now,
          by: actor,
          detail: { replacedCertificateId: oldCertificate.id },
        },
      },
    }
  );

  return {
    superseded: true,
    // Same field names the supersession endpoint's client has always
    // validated against (the on-chain path spread these same keys), so a
    // local supersession reads identically to an anchored one.
    oldCertificateId: oldCertificate.id,
    newCertificateId: newCertificate.id,
    backend: 'local',
  };
}

export { VALIDITY_ORDER };