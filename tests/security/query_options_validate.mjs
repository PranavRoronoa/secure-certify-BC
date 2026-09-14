// Unit tests for the pure query-translation helpers (server/utils/queryOptions.js).
// No database needed — these are pure functions.

let passed = 0;
let failed = 0;
function check(name, cond, extra) {
  if (cond) { passed += 1; console.log(`  PASS  ${name}`); }
  else { failed += 1; console.log(`  FAIL  ${name}${extra !== undefined ? ` (${JSON.stringify(extra)})` : ''}`); }
}
function throws(fn) {
  try { fn(); return false; } catch (_) { return true; }
}

const {
  buildFilterConditions, buildSearchConditions, mergeConditions,
  buildSort, resolvePagination, escapeRegex, QueryError,
  MAX_PAGE_SIZE, SAFETY_CAP,
} = await import('../../server/utils/queryOptions.js');

// --- Operators --------------------------------------------------------------
check('eq', JSON.stringify(buildFilterConditions([{ type: 'eq', column: 'status', value: 'issued' }])) === '{"status":"issued"}');
check('ne', buildFilterConditions([{ type: 'ne', column: 'status', value: 'draft' }]).status.$ne === 'draft');
check('lt/gt range merges', (() => { const c = buildFilterConditions([{ type: 'gte', column: 'n', value: 1 }, { type: 'lte', column: 'n', value: 9 }]); return c.n.$gte === 1 && c.n.$lte === 9; })());
check('in', JSON.stringify(buildFilterConditions([{ type: 'in', column: 'id', value: ['a', 'b'] }])) === '{"id":{"$in":["a","b"]}}');
check('not_in', JSON.stringify(buildFilterConditions([{ type: 'not_in', column: 'id', value: ['a'] }])) === '{"id":{"$nin":["a"]}}');
check('between', (() => { const c = buildFilterConditions([{ type: 'between', column: 'd', value: [1, 5] }]); return c.d.$gte === 1 && c.d.$lte === 5; })());
check('between requires [min,max]', throws(() => buildFilterConditions([{ type: 'between', column: 'd', value: [1] }])));

// --- Unknown operator is rejected, never silently dropped -------------------
check('unknown operator throws QueryError', (() => { try { buildFilterConditions([{ type: 'like', column: 'x', value: 'y' }]); return false; } catch (e) { return e instanceof QueryError; } })());

// --- Regex safety -----------------------------------------------------------
check('escapeRegex neutralises metacharacters', escapeRegex('a.*b(c)') === 'a\\.\\*b\\(c\\)');
check('contains escapes the term', (() => { const c = buildFilterConditions([{ type: 'contains', column: 'name', value: 'a.b' }]); return c.name.$regex === 'a\\.b' && c.name.$options === 'i'; })());
check('starts_with anchors + escapes', buildFilterConditions([{ type: 'starts_with', column: 'name', value: 'A+' }]).name.$regex === '^A\\+');

// --- Search -----------------------------------------------------------------
check('search builds $or across columns', (() => { const s = buildSearchConditions({ term: 'foo', columns: ['a', 'b'] }); return s.$or.length === 2 && s.$or[0].a.$regex === 'foo'; })());
check('empty search term → null', buildSearchConditions({ term: '  ', columns: ['a'] }) === null);
check('search rejects column outside allowlist', throws(() => buildSearchConditions({ term: 'x', columns: ['secret'] }, ['a', 'b'])));

// --- Merge ------------------------------------------------------------------
check('merge combines filters + search', (() => { const m = mergeConditions({ status: 'issued' }, { $or: [{ a: 1 }] }); return m.status === 'issued' && m.$or.length === 1; })());
check('merge uses $and when base already has $or', (() => { const m = mergeConditions({ $or: [{ a: 1 }] }, { $or: [{ b: 2 }] }); return Array.isArray(m.$and) && m.$and.length === 2; })());
check('merge with no search returns base unchanged', (() => { const b = { x: 1 }; return mergeConditions(b, null) === b; })());

// --- Sort -------------------------------------------------------------------
check('sort ascending/descending', (() => { const s = buildSort([{ column: 'issued_at', ascending: false }]); return s.issued_at === -1; })());
check('sort defaults to ascending', buildSort([{ column: 'a' }]).a === 1);
check('sort rejects column outside allowlist', throws(() => buildSort([{ column: 'evil' }], ['a'])));
check('no order → null', buildSort(undefined) === null);

// --- Pagination -------------------------------------------------------------
check('limit clamped to MAX_PAGE_SIZE', resolvePagination({ limit: 99999 }).limit === MAX_PAGE_SIZE);
check('limit floored to 1', resolvePagination({ limit: 0 }).limit === 1);
check('no limit → SAFETY_CAP, hasLimit false', (() => { const p = resolvePagination({}); return p.limit === SAFETY_CAP && p.hasLimit === false; })());
check('negative offset → 0', resolvePagination({ limit: 10, offset: -5 }).offset === 0);
check('offset passes through', resolvePagination({ limit: 10, offset: 20 }).offset === 20);

console.log(`\n  ${passed} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
