import { Router } from 'express';
import { requireAuth } from '../middleware/authorize.js';
import Profile from '../models/Profile.js';
import UserRole from '../models/UserRole.js';

const router = Router();

const escapeRegExp = (value) => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const parsePositiveInt = (value, fallback, max) => {
  const n = Number.parseInt(value, 10);
  if (Number.isNaN(n) || n < 1) return fallback;
  return Math.min(n, max);
};

const SORTABLE = new Set(['created_at', 'full_name', 'email', 'student_uid']);

// GET /api/admin/users — full user directory for the admin panel.
//
// The profiles collection drives the list (display name, email, Student UID),
// and roles are joined per page. Search, role filtering, sorting and
// pagination all run server-side so the client grid stays stateless.
router.get('/admin/users', requireAuth, async (req, res) => {
  try {
    const user = req.authUser;
    if (user.role !== 'student_admin') {
      return res.status(403).json({ error: 'Only an administrator can list users' });
    }

    const page = parsePositiveInt(req.query.page, 1, 100000);
    const perPage = parsePositiveInt(req.query.perPage, 25, 100);
    const q = typeof req.query.q === 'string' ? req.query.q.trim().slice(0, 200) : '';
    const role = typeof req.query.role === 'string' && req.query.role ? req.query.role : null;
    const sortColumn = typeof req.query.sortColumn === 'string' && SORTABLE.has(req.query.sortColumn)
      ? req.query.sortColumn
      : 'created_at';
    const sortDir = req.query.sortDir === 'asc' ? 1 : -1;

    const filter = {};
    const promises = [];

    if (q) {
      const rx = new RegExp(escapeRegExp(q), 'i');
      filter.$or = [
        { full_name: rx },
        { email: rx },
        { student_uid: rx },
      ];
    }

    if (role) {
      promises.push(
        UserRole.find({ role }).select('user_id').lean().then((rows) => {
          const ids = rows.map((r) => r.user_id);
          if (ids.length === 0) {
            filter.id = { $in: [] };
          } else {
            filter.id = { $in: ids };
          }
        })
      );
    }

    await Promise.all(promises);

    const sort = {};
    if (sortColumn === 'created_at' || sortColumn === 'student_uid') {
      sort[sortColumn] = sortDir;
    } else {
      sort[sortColumn] = sortDir;
      sort.created_at = sortDir;
    }

    const [rows, total] = await Promise.all([
      Profile.find(filter).select('id email full_name student_uid created_at').sort(sort).skip((page - 1) * perPage).limit(perPage).lean(),
      Profile.countDocuments(filter),
    ]);

    let roleMap = new Map();
    if (rows.length > 0) {
      const roleRows = await UserRole.find({ user_id: { $in: rows.map((r) => r.id) } })
        .select('user_id role')
        .lean();
      roleMap = new Map(roleRows.map((r) => [r.user_id, r.role]));
    }

    res.json({
      data: rows.map((r) => ({
        id: r.id,
        full_name: r.full_name || null,
        email: r.email,
        student_uid: r.student_uid || null,
        role: roleMap.get(r.id) || null,
        created_at: r.created_at ? new Date(r.created_at).toISOString() : null,
      })),
      page,
      perPage,
      total,
    });
  } catch (err) {
    console.error('Admin users error:', err);
    res.status(500).json({ error: 'Failed to list users' });
  }
});

export default router;