import jwt from 'jsonwebtoken';
import fs from 'fs';
import { User, UserRole, Profile, Certificate, AccessRequest, CertificateAccessGrant } from '../models/index.js';
import { generateUniqueQrToken, generateUniqueRegistrationNumber } from '../db.js';
import { JWT_SECRET, tokenBlacklist } from '../routes/auth.js';
import { userExists, getUserRole } from '../services/grants.js';
import { resolveSafeFilePath, computeFileHash } from '../utils/fileAccess.js';

const SELF_SERVE_ROLES = ['student', 'interviewer', 'certificate_provider'];
const ADMIN_ROLE = 'student_admin';

const ASSIGNABLE_ROLES = [...SELF_SERVE_ROLES, ADMIN_ROLE];

const CERTIFICATE_STATUSES = ['issued', 'draft', 'revoked'];

const TABLE_COLUMNS = {
  profiles: ['id', 'email', 'full_name', 'avatar_url', 'student_uid', 'created_at', 'updated_at'],
  user_roles: ['id', 'user_id', 'role', 'created_at'],
  certificates: [
    'id', 'provider_id', 'student_id', 'student_uid', 'certificate_name',
    'registration_number', 'file_url', 'file_type', 'status', 'issued_at', 'valid_until',
    'created_at', 'updated_at',
  ],
  access_requests: [
    'id', 'interviewer_id', 'student_id', 'student_uid', 'status',
    'requested_at', 'responded_at', 'approved_certificate_ids', 'allow_download', 'created_at', 'updated_at',
  ],
};

const TABLE_READ_COLUMNS = {
  profiles: TABLE_COLUMNS.profiles,
  user_roles: TABLE_COLUMNS.user_roles,
  certificates: [...TABLE_COLUMNS.certificates, 'qr_token', 'blockchain_status'],
  access_requests: TABLE_COLUMNS.access_requests,
};

const INTERVIEWER_CERTIFICATE_COLUMNS =
  'id, certificate_name, student_uid, status, issued_at, valid_until, file_type, blockchain_status';

const PROFILE_LOOKUP_COLUMNS = 'id';

async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Missing or invalid authorization token' });

  if (tokenBlacklist.has(token)) return res.status(401).json({ error: 'Token has been revoked' });

  let decoded;
  try {
    decoded = jwt.verify(token, JWT_SECRET);
  } catch (err) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }

  try {
    const user = await User.findOne({ id: decoded.id }).lean();
    if (!user) return res.status(401).json({ error: 'User not found' });

    const roleRow = await UserRole.findOne({ user_id: decoded.id }).lean();
    req.authUser = {
      id: user.id,
      email: user.email,
      userCode: user.user_code,
      role: roleRow?.role || null,
    };
    next();
  } catch (err) {
    res.status(500).json({ error: 'Authentication check failed' });
  }
}

function deny(res, status, message) {
  res.status(status).json({ error: message });
  return null;
}

function findFilter(filters, column, type) {
  return (filters || []).find(f => f.column === column && (!type || f.type === type));
}

async function authorizeProfiles(req, res, next, { method, filters, data, user }) {
  if (method === 'select') {
    if (user.role === ADMIN_ROLE) return next();

    const idFilter = findFilter(filters, 'id', 'eq');
    if (idFilter && idFilter.value === user.id) return next();

    const uidFilter = findFilter(filters, 'student_uid', 'eq');
    if (uidFilter && typeof uidFilter.value === 'string' && uidFilter.value.trim() !== '') {
      req.body.columns = PROFILE_LOOKUP_COLUMNS;
      return next();
    }

    return deny(res, 403, 'You can only read your own profile or resolve a Student UID');
  }

  if (method === 'update') {
    const idFilter = findFilter(filters, 'id', 'eq');
    if (!idFilter || idFilter.value !== user.id) {
      return deny(res, 403, 'You can only update your own profile');
    }
    for (const key of Object.keys(data || {})) {
      if (key === 'id' || key === 'email') {
        return deny(res, 403, `Field "${key}" cannot be modified`);
      }
      // The Student UID is minted once, by the server, at registration
      // (routes/auth.js) and is immutable thereafter. It is the identifier a
      // certificate is issued against and the value a verifier reads off paper,
      // so a UID that could be changed after issuance would silently detach
      // every certificate already printed from the account that owns it.
      //
      // This is rejected for every caller, admin included: there is no
      // "administrative override", because an override is indistinguishable
      // from a bug at the point of use and nothing in the product needs one. A
      // UID-less legacy account is repaired by the backfill in
      // services/studentUids.js, which is additive and never rewrites a value
      // that is already valid.
      if (key === 'student_uid') {
        return deny(
          res,
          403,
          'A Student UID is issued automatically and cannot be changed'
        );
      }
    }

    return next();
  }

  return deny(res, 403, `Operation "${method}" is not permitted on profiles`);
}

async function authorizeUserRoles(req, res, next, { method, filters, data, user }) {
  if (method === 'select') {
    if (user.role === ADMIN_ROLE) return next();

    const userIdFilter = findFilter(filters, 'user_id', 'eq');
    if (userIdFilter && userIdFilter.value === user.id) return next();

    return deny(res, 403, 'You can only read your own role');
  }

  if (method === 'insert') {
    const items = Array.isArray(data) ? data : [data];

    for (const item of items) {
      if (!ASSIGNABLE_ROLES.includes(item.role)) {
        return deny(res, 400, 'Invalid role');
      }

      const existing = await UserRole.findOne({ user_id: item.user_id }).lean();
      if (existing) {
        return deny(res, 403, 'A role has already been assigned to this account');
      }

      if (user.role === ADMIN_ROLE) continue;

      if (item.user_id !== user.id) {
        return deny(res, 403, 'You can only assign a role to your own account');
      }

      if (item.role === ADMIN_ROLE) {
        const admins = await UserRole.countDocuments({ role: ADMIN_ROLE });
        if (admins > 0) {
          return deny(res, 403, 'The admin role cannot be self-assigned');
        }
      } else if (!SELF_SERVE_ROLES.includes(item.role)) {
        return deny(res, 400, 'Invalid role');
      }
    }
    return next();
  }

  if (method === 'update') {
    if (user.role !== ADMIN_ROLE) {
      return deny(res, 403, 'Only administrators can change user roles');
    }

    const scope = findFilter(filters, 'id', 'eq') || findFilter(filters, 'user_id', 'eq');
    if (!scope || typeof scope.value !== 'string' || scope.value.trim() === '') {
      return deny(res, 400, 'A role update must target a single account by id or user_id');
    }

    const payload = data || {};
    for (const key of Object.keys(payload)) {
      if (key !== 'role') {
        return deny(res, 403, `Field "${key}" cannot be modified`);
      }
    }

    if (!ASSIGNABLE_ROLES.includes(payload.role)) {
      return deny(res, 400, 'Invalid role');
    }

    return next();
  }

  return deny(res, 403, `Operation "${method}" is not permitted on user_roles`);
}

async function authorizeCertificates(req, res, next, { method, filters, data, user }) {
  if (method === 'select') {
    if (user.role === ADMIN_ROLE) return next();

    // A Student UID narrows what a caller may already see; it never widens it.
    // Students see their own certificates and providers the ones they issued.
    // The scope filter is appended even when the caller sent a matching one, so
    // the query is always constrained by a value this server chose.
    if (user.role === 'student' || user.role === 'certificate_provider') {
      const ownerColumn = user.role === 'student' ? 'student_id' : 'provider_id';
      const ownerFilter = findFilter(filters, ownerColumn, 'eq');
      const isUidLookup = Boolean(findFilter(filters, 'student_uid', 'eq'));
      // A UID lookup may omit the owner filter; it is scoped below.
      if (ownerFilter ? ownerFilter.value !== user.id : !isUidLookup) {
        return deny(res, 403, user.role === 'student'
          ? 'You can only view your own certificates'
          : 'You can only view certificates you issued');
      }
      req.body.filters = [...filters, { type: 'eq', column: ownerColumn, value: user.id }];
      return next();
    }

    if (user.role === 'interviewer') {
      const grants = await CertificateAccessGrant.find({
        interviewer_user_id: user.id,
        revoked_at: null,
        $or: [
          { expires_at: null },
          { expires_at: { $gt: new Date() } },
        ],
        permissions: { $in: ['view', 'verify'] },
      }).select('certificate_id').lean();

      const certIds = new Set(grants.map(g => g.certificate_id));

      if (certIds.size === 0) {
        req.__forceEmpty = true;
        return next();
      }
      // Scope the query to the grants the interviewer actually holds WITHOUT
      // discarding any filters the caller supplied — status, name search and
      // date filters must combine with the grant scope, not be silently dropped.
      req.body.filters = [...filters, { type: 'in', column: 'id', value: Array.from(certIds) }];
      if (req.body.columns !== 'exact') {
        req.body.columns = INTERVIEWER_CERTIFICATE_COLUMNS;
      }
      return next();
    }

    return deny(res, 403, 'Not permitted to view certificates');
  }

  if (method === 'insert') {
    if (user.role !== 'certificate_provider') {
      return deny(res, 403, 'Only certificate providers can issue certificates');
    }
    const items = Array.isArray(data) ? data : [data];
    for (const item of items) {
      item.provider_id = user.id;

      if (item.status !== undefined && !CERTIFICATE_STATUSES.includes(item.status)) {
        return deny(res, 400, 'Invalid certificate status');
      }

      if (!item.student_id || !(await userExists(item.student_id))) {
        return deny(res, 400, 'A valid student_id is required to issue a certificate');
      }

      const ownerProfile = await Profile.findOne({ id: item.student_id }).lean();
      const canonicalUid = ownerProfile?.student_uid;
      if (!canonicalUid) {
        return deny(res, 400, 'That student has no Student UID set, so a certificate cannot be issued to them');
      }
      if (typeof item.student_uid !== 'string' || item.student_uid !== canonicalUid) {
        return deny(res, 400, 'The Student UID does not match the student this certificate is being issued to');
      }
      item.student_uid = canonicalUid;

      if (typeof item.file_url !== 'string' || !item.file_url.startsWith('http://localhost:3001/uploads/') || item.file_url.includes('..')) {
        return deny(res, 400, 'Invalid certificate file reference');
      }

      const filePath = resolveSafeFilePath(item.file_url);
      if (!filePath || !fs.existsSync(filePath)) {
        return deny(res, 400, 'Certificate file could not be found for fingerprinting');
      }
      try {
        item.sha256_hash = await computeFileHash(filePath);
      } catch (err) {
        return deny(res, 400, 'Failed to read certificate file for fingerprinting');
      }

      item.qr_token = await generateUniqueQrToken();

      // The printed reference. Assigned server-side on every insert — including
      // drafts — so the number on a document cannot change between being
      // reserved and being issued. An issuer or the AI extraction pass may
      // supply their own (a certificate that already exists on paper carries a
      // number that has to be honoured, not replaced), so only fill the gap.
      if (!item.registration_number) {
        item.registration_number = await generateUniqueRegistrationNumber();
      }
    }
    return next();
  }

  return deny(res, 403, `Operation "${method}" is not permitted on certificates`);
}

async function authorizeAccessRequests(req, res, next, { method, filters, data, user }) {
  if (method === 'select') {
    if (user.role === ADMIN_ROLE) return next();

    if (user.role === 'student') {
      const studentIdFilter = findFilter(filters, 'student_id', 'eq');
      if (studentIdFilter && studentIdFilter.value !== user.id) {
        return deny(res, 403, 'Not permitted to view these access requests');
      }
      if (!studentIdFilter) {
        req.body.filters = [...filters, { type: 'eq', column: 'student_id', value: user.id }];
      }
      return next();
    }

    if (user.role === 'interviewer') {
      const interviewerIdFilter = findFilter(filters, 'interviewer_id', 'eq');
      if (interviewerIdFilter && interviewerIdFilter.value !== user.id) {
        return deny(res, 403, 'Not permitted to view these access requests');
      }
      if (!interviewerIdFilter) {
        req.body.filters = [...filters, { type: 'eq', column: 'interviewer_id', value: user.id }];
      }
      return next();
    }

    return deny(res, 403, 'Not permitted to view access requests');
  }

  if (method === 'insert') {
    if (user.role !== 'interviewer') {
      return deny(res, 403, 'Only interviewers can request access');
    }
    const items = Array.isArray(data) ? data : [data];
    const seenTargets = new Set();

    for (const item of items) {
      item.interviewer_id = user.id;
      item.status = 'pending';
      // Only the student can allow downloads, when they approve.
      item.allow_download = false;

      if (!item.student_id || !(await userExists(item.student_id))) {
        return deny(res, 400, 'A valid student_id is required to request access');
      }

      if (item.student_id === user.id) {
        return deny(res, 400, 'You cannot request access from yourself');
      }

      const targetRole = await getUserRole(item.student_id);
      if (targetRole !== 'student') {
        return deny(res, 400, 'Access can only be requested from a student account');
      }

      if (seenTargets.has(item.student_id)) {
        return deny(res, 409, 'That student is named more than once in this request');
      }
      seenTargets.add(item.student_id);

      const existing = await AccessRequest.findOne({
        interviewer_id: user.id,
        student_id: item.student_id,
        status: 'pending',
      }).sort({ requested_at: -1 }).lean();
      if (existing) {
        return deny(
          res,
          409,
          `You already have a ${existing.status} request for this student`
        );
      }
    }
    return next();
  }

  if (method === 'update') {
    const idFilter = findFilter(filters, 'id', 'eq');
    if (!idFilter) return deny(res, 400, 'A request id filter is required');

    const target = await AccessRequest.findOne({ id: idFilter.value }).lean();
    if (!target) return deny(res, 404, 'Access request not found');

    if (user.role !== 'student' || target.student_id !== user.id) {
      return deny(res, 403, 'You can only respond to requests addressed to you');
    }

    const payload = data || {};
    const allowedKeys = ['status', 'approved_certificate_ids', 'allow_download'];
    for (const key of Object.keys(payload)) {
      if (!allowedKeys.includes(key)) {
        return deny(res, 403, `Field "${key}" cannot be modified`);
      }
    }
    // The response timestamp is server-authoritative — never an attacker-chosen
    // value, so a "responded_at" in the past/future cannot be forged.
    payload.responded_at = new Date().toISOString();
    if (payload.status || 'allow_download' in payload) {
      payload.allow_download = payload.allow_download === true;
    }
    if (payload.status && !['approved', 'denied'].includes(payload.status)) {
      return deny(res, 400, 'Invalid status value');
    }

    if (Array.isArray(payload.approved_certificate_ids) && payload.approved_certificate_ids.length > 0) {
      const ids = payload.approved_certificate_ids;
      const owned = await Certificate.countDocuments({
        id: { $in: ids },
        student_id: user.id,
      });
      if (owned !== ids.length) {
        return deny(res, 403, 'You can only share certificates that belong to you');
      }
    }

    return next();
  }

  return deny(res, 403, `Operation "${method}" is not permitted on access_requests`);
}

function isAllowedColumnList(columns, allowedColumns) {
  if (columns === '*' || columns === 'exact') return true;
  if (typeof columns !== 'string') return false;
  const parts = columns.split(',').map((c) => c.trim());
  return parts.length > 0 && parts.every((c) => allowedColumns.includes(c));
}

async function authorizeDataRequest(req, res, next) {
  const { table, method, columns = '*', filters = [], data, order, search } = req.body || {};
  const user = req.authUser;

  if (!table || !TABLE_COLUMNS[table]) {
    return deny(res, 400, `Access to table "${table}" is not permitted`);
  }

  const allowedColumns = TABLE_COLUMNS[table];
  const readableColumns = TABLE_READ_COLUMNS[table];

  if (!isAllowedColumnList(columns, readableColumns)) {
    return deny(res, 400, 'Invalid column selection');
  }
  for (const f of filters) {
    if (!allowedColumns.includes(f.column)) {
      return deny(res, 400, `Invalid filter column "${f.column}"`);
    }
  }

  // Sort and search columns are attacker-influenced too: constrain them to the
  // same per-table allowlist as filters, so a query can never order or search
  // by a column the caller is not permitted to reference.
  if (order !== undefined && order !== null) {
    const specs = Array.isArray(order) ? order : [order];
    for (const spec of specs) {
      if (!spec || typeof spec.column !== 'string' || !allowedColumns.includes(spec.column)) {
        return deny(res, 400, `Invalid sort column "${spec && spec.column}"`);
      }
    }
  }
  if (search !== undefined && search !== null) {
    const cols = Array.isArray(search.columns) ? search.columns : [];
    for (const col of cols) {
      if (!allowedColumns.includes(col)) {
        return deny(res, 400, `Invalid search column "${col}"`);
      }
    }
  }
  if (data) {
    const items = Array.isArray(data) ? data : [data];
    for (const item of items) {
      for (const key of Object.keys(item)) {
        if (!allowedColumns.includes(key)) {
          return deny(res, 400, `Invalid field "${key}" for table "${table}"`);
        }
      }
    }
  }

  if (method === 'select' && columns === '*') {
    req.body.columns = readableColumns.join(', ');
  }

  try {
    switch (table) {
      case 'profiles':
        return await authorizeProfiles(req, res, next, { method, filters, data, user });
      case 'user_roles':
        return await authorizeUserRoles(req, res, next, { method, filters, data, user });
      case 'certificates':
        return await authorizeCertificates(req, res, next, { method, filters, data, user });
      case 'access_requests':
        return await authorizeAccessRequests(req, res, next, { method, filters, data, user });
      default:
        return deny(res, 403, 'Not permitted');
    }
  } catch (err) {
    console.error('Authorization error:', err);
    return res.status(500).json({ error: 'Authorization check failed' });
  }
}

export { requireAuth, authorizeDataRequest, SELF_SERVE_ROLES, ADMIN_ROLE };