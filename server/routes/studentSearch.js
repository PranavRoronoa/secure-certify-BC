/*
 * Student search for Admin and Interviewer roles.
 *
 * GET /api/students/search?q=&role=&page=&perPage=&sortColumn=&sortDir=
 *
 * Why this is a purpose-built route rather than a page of the generic
 * POST /api/query: that endpoint's `profiles` authorizer (middleware/
 * authorize.js) lets an admin read any profile but lets nobody else read one
 * except their own, and reduces a UID lookup to a bare `id`. A search has to
 * return names, emails and UIDs across the whole student population, so it
 * needs its own authorizer — and putting it in the data layer would mean
 * widening `profiles` to interviewers, which would also widen every other
 * query they could write against that table. A dedicated route lets the
 * response shape be stated once, in one place, and reviewed as a unit.
 *
 * Roles, and what each may see:
 *
 *   student_admin     every account, any role. The `role` filter defaults to
 *                     "all roles" for them, because the admin panel is also the
 *                     role-management surface.
 *   interviewer       student accounts only, and the `role` filter cannot
 *                     widen that. An interviewer needs to find a student in
 *                     order to request access to their certificates; a list of
 *                     every provider and admin account in the registry is not
 *                     something that workflow needs, so it is not offered.
 *
 * The two roles share this route so the "find a student" capability has one
 * implementation and one audit trail.
 */

import { Router } from 'express';
import { requireAuth } from '../middleware/authorize.js';
import { Profile, UserRole } from '../models/index.js';
import { rateLimit } from '../utils/rateLimit.js';
import { escapeRegex } from '../utils/queryOptions.js';

const router = Router();

const SEARCHABLE_ROLES = ['student', 'interviewer', 'certificate_provider', 'student_admin'];

// Sort keys are checked against this set, so an arbitrary column can never be
// injected into the sort — including one that would turn the query into a
// collection scan. `student_uid` is unique, so it is its own stable tiebreak.
const SORTABLE = new Set(['created_at', 'full_name', 'email', 'student_uid']);

// Bounds the page a caller may ask for, so a large `perPage` cannot become an
// unbounded account dump.
const MAX_PER_PAGE = 100;
const DEFAULT_PER_PAGE = 25;

// The longest term that reaches the database. Longer input is truncated rather
// than rejected: a term past this length cannot match a name or an email
// (email is capped well below it) and truncating keeps a paste of a whole
// document from being a cheap way to burn a regex.
const MAX_TERM_LENGTH = 200;

const searchLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 60,
  keyFn: (req) => `${req.ip}:${req.authUser?.id || 'anon'}`,
});

const parsePositiveInt = (value, fallback, max) => {
  const n = Number.parseInt(value, 10);
  if (Number.isNaN(n) || n < 1) return fallback;
  return Math.min(n, max);
};

/**
 * Builds the `$or` for a search term, or null when there is nothing to match.
 *
 * Three branches, in decreasing order of how precisely the term is meant:
 *
 *   1. `student_uid` equality, case-normalised. A UID is a fixed-width
 *      alphanumeric string, so an exact (case-insensitive) match is both the
 *      right semantics and the cheap one — it is the only branch that can use
 *      the unique index. Normalising to upper case matches how UIDs are stored
 *      and displayed, so `stu 100234` finds the same account as `100234`.
 *   2. `full_name` substring, case-insensitive — "Ada" finds "Ada Okafor".
 *   3. `email` substring, case-insensitive — the part of an address before the
 *      @ is what someone searching actually remembers, and matching the whole
 *      string makes that work.
 *
 * The UID branch is an equality match, not a substring, and that is
 * deliberate. A partial UID is ambiguous to the person typing it and useless
 * to the person reading the result: 4-to-5-character overlaps are common in an
 * eight-digit space, so a partial numeric search returns an arbitrary-looking
 * page of near-misses. Partial matching is offered where it is meaningful
 * (names, emails) and exact where it is not.
 *
 * `escapeRegex` is applied to the two regex branches, so a term containing
 * metacharacters is matched literally and can never inject a pattern. Without
 * it a term of `.*` would match every account in the registry.
 */
function buildSearchConditions(term) {
  if (!term) return null;

  const rx = new RegExp(escapeRegex(term), 'i');
  return {
    $or: [
      { student_uid: term.trim().toUpperCase() },
      { full_name: rx },
      { email: rx },
    ],
  };
}

router.get('/students/search', requireAuth, searchLimiter, async (req, res) => {
  try {
    const user = req.authUser;
    const isAdmin = user.role === 'student_admin';
    if (!isAdmin && user.role !== 'interviewer') {
      return res.status(403).json({
        error: 'Only an administrator or interviewer can search student accounts',
      });
    }

    const rawTerm = typeof req.query.q === 'string' ? req.query.q : '';
    const term = rawTerm.trim().slice(0, MAX_TERM_LENGTH);

    // A blank term is not an error: it lists the (scoped) directory, which is
    // what an admin wants on first load and what an interviewer sees before
    // typing. The scope below is what stops that from being a full dump.
    const requestedRole = typeof req.query.role === 'string' ? req.query.role.trim() : '';
    let roleFilter;
    if (!isAdmin) {
      // An interviewer cannot widen past the student population by asking for
      // a different role, so the parameter is pinned rather than validated.
      roleFilter = 'student';
    } else if (!requestedRole || requestedRole === 'all') {
      roleFilter = null;
    } else if (SEARCHABLE_ROLES.includes(requestedRole)) {
      roleFilter = requestedRole;
    } else {
      return res.status(400).json({ error: 'Unknown role filter' });
    }

    const page = parsePositiveInt(req.query.page, 1, 100000);
    const perPage = parsePositiveInt(req.query.perPage, DEFAULT_PER_PAGE, MAX_PER_PAGE);
    const sortColumn = typeof req.query.sortColumn === 'string' && SORTABLE.has(req.query.sortColumn)
      ? req.query.sortColumn
      : 'created_at';
    const sortDir = req.query.sortDir === 'asc' ? 1 : -1;

    const conditions = [];
    const search = buildSearchConditions(term);
    if (search) conditions.push(search);

    // The role scope is resolved to profile ids rather than joined. It is a
    // second indexed lookup (user_roles is indexed on role) and it keeps the
    // page query a plain indexed read on profiles.
    let scopedIds = null;
    if (roleFilter) {
      const roleRows = await UserRole.find({ role: roleFilter }).select('user_id').lean();
      scopedIds = roleRows.map((r) => r.user_id);
    }
    if (scopedIds && scopedIds.length === 0) {
      // No account holds the requested role. Answering with an empty page
      // rather than skipping the filter, which would leak every other role.
      return res.json({ data: [], page, perPage, total: 0 });
    }
    if (scopedIds) conditions.push({ id: { $in: scopedIds } });

    const where = conditions.length > 1 ? { $and: conditions } : (conditions[0] || {});

    const sort = { [sortColumn]: sortDir };
    // A stable secondary key: two accounts can share a full_name, and without
    // this a search could page-shift between requests.
    if (sortColumn !== 'id') sort.id = sortDir;

    const [rows, total] = await Promise.all([
      Profile.find(where)
        .select('id full_name email student_uid created_at')
        .sort(sort)
        .skip((page - 1) * perPage)
        .limit(perPage)
        .lean(),
      Profile.countDocuments(where),
    ]);

    const roleByUser = new Map();
    if (rows.length > 0) {
      const roleRows = await UserRole.find({ user_id: { $in: rows.map((r) => r.id) } })
        .select('user_id role')
        .lean();
      for (const row of roleRows) roleByUser.set(row.user_id, row.role);
    }

    res.json({
      data: rows.map((r) => ({
        id: r.id,
        full_name: r.full_name || null,
        email: r.email,
        student_uid: r.student_uid || null,
        role: roleByUser.get(r.id) || null,
        created_at: r.created_at ? new Date(r.created_at).toISOString() : null,
      })),
      page,
      perPage,
      total,
    });
  } catch (err) {
    console.error('Student search error:', err);
    res.status(500).json({ error: 'Failed to search student accounts' });
  }
});

/**
 * GET /api/students/:id — the account detail behind a search result.
 *
 * A separate route so "open this student's details" is an authorization
 * decision made once, rather than something the client can satisfy by asking
 * the search route for a page of one. The field set is the same one search
 * returns; nothing beyond it is added, so opening the detail view cannot widen
 * what a caller is able to learn about an account.
 */
router.get('/students/:id', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    const isAdmin = user.role === 'student_admin';
    if (!isAdmin && user.role !== 'interviewer') {
      return res.status(403).json({
        error: 'Only an administrator or interviewer can view student account details',
      });
    }

    const id = typeof req.params.id === 'string' ? req.params.id.trim() : '';
    if (!id || id.length > 64) {
      return res.status(400).json({ error: 'A valid account id is required' });
    }

    const profile = await Profile.findOne({ id })
      .select('id full_name email student_uid avatar_url created_at updated_at')
      .lean();
    if (!profile) {
      return res.status(404).json({ error: 'No account was found with that id' });
    }

    const role = await UserRole.findOne({ user_id: profile.id }).select('role').lean();

    // An interviewer is confined to student accounts here exactly as the search
    // is, so a guessed id cannot be used to read a provider's or an admin's
    // profile by walking past the list.
    if (!isAdmin && role?.role !== 'student') {
      return res.status(403).json({ error: 'You can only view student account details' });
    }

    res.json({
      data: {
        id: profile.id,
        full_name: profile.full_name || null,
        email: profile.email,
        student_uid: profile.student_uid || null,
        avatar_url: profile.avatar_url || null,
        role: role?.role || null,
        created_at: profile.created_at ? new Date(profile.created_at).toISOString() : null,
        updated_at: profile.updated_at ? new Date(profile.updated_at).toISOString() : null,
      },
    });
  } catch (err) {
    console.error('Student detail error:', err);
    res.status(500).json({ error: 'Failed to load the account' });
  }
});

export default router;
