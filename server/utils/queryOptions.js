// Pure query-translation helpers for the /query data API.
//
// These convert the Supabase-style request shape ({ type, column, value }
// filters, an `order` spec, a `search` fragment, and limit/offset) into
// Mongoose query pieces. They are deliberately free of any database or model
// import so they can be unit-tested in isolation (see
// tests/security/query_options_validate.mjs) and reused by the route.
//
// Column allowlisting is enforced by the authorize layer against each table's
// TABLE_COLUMNS; these helpers additionally accept an `allowedColumns` list for
// defence-in-depth so a sort/search column can never escape the allowlist.

// Pagination bounds. `limit` is clamped to [1, MAX_PAGE_SIZE]; a request with no
// explicit limit is still capped at SAFETY_CAP so a list can never become an
// unbounded full-collection fetch.
const DEFAULT_PAGE_SIZE = 25;
const MAX_PAGE_SIZE = 100;
const SAFETY_CAP = 1000;

// A caller-facing 400 (bad request), distinct from a 500. The route maps this
// to a 400 response rather than a generic server error.
class QueryError extends Error {
  constructor(message) {
    super(message);
    this.name = 'QueryError';
    this.status = 400;
  }
}

// Escapes a user-supplied string for safe use inside a RegExp, so a search term
// like "a.b*c" is matched literally and can never inject regex metacharacters.
function escapeRegex(str) {
  return String(str).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// Operators the query API accepts. Anything not listed is rejected (a 400),
// never silently ignored — a filter the caller believes was applied must never
// quietly return the full set.
const FILTER_OPERATORS = new Set([
  'eq', 'neq', 'ne', 'gt', 'gte', 'lt', 'lte',
  'in', 'not_in', 'contains', 'starts_with', 'ends_with', 'between',
]);

const isPrimitive = (v) =>
  v === null ||
  typeof v === 'string' ||
  typeof v === 'number' ||
  typeof v === 'boolean';

// Filter values are inserted into Mongo query conditions verbatim, so they must
// be plain values — never objects (a `$regex` / `$where` injection) and never
// arrays except where an operator explicitly accepts them.
function assertPrimitive(column, value, label = 'value') {
  if (!isPrimitive(value) || value instanceof Date) {
    throw new QueryError(
      `Filter on "${column}" has an invalid ${label}: only strings, numbers, booleans and null are allowed`
    );
  }
}

function assertPrimitiveArray(column, value, label = 'value') {
  if (!Array.isArray(value) || !value.every(isPrimitive)) {
    throw new QueryError(
      `Filter on "${column}" has an invalid ${label}: expected a list of plain values`
    );
  }
  if (value.some((v) => v instanceof Date)) {
    throw new QueryError(`Filter on "${column}" has an invalid ${label}`);
  }
}

const isOperatorObject = (v) => v !== null && typeof v === 'object';

// Every filter narrows the result. A second filter on a column must never
// replace the first: the authorizer checks ownership against the first filter,
// so an overwrite would let a later duplicate reach someone else's rows.
function addCondition(conditions, column, condition) {
  if (!Object.hasOwn(conditions, column)) {
    conditions[column] = condition;
    return;
  }
  const current = conditions[column];
  // Different operators (a gte/lte range) combine on the one column.
  if (
    isOperatorObject(current) &&
    isOperatorObject(condition) &&
    Object.keys(condition).every((key) => !Object.hasOwn(current, key))
  ) {
    conditions[column] = { ...current, ...condition };
    return;
  }
  (conditions.$and ||= []).push({ [column]: condition });
}

function buildFilterConditions(filters = []) {
  const conditions = {};
  for (const f of filters) {
    if (!f || !f.column) continue;
    const type = f.type;
    if (!FILTER_OPERATORS.has(type)) {
      throw new QueryError(`Unsupported filter operator "${type}"`);
    }
    if (f.column.startsWith('$') || f.column.includes('.')) {
      throw new QueryError(`Invalid filter column "${f.column}"`);
    }
    switch (type) {
      case 'eq':
        assertPrimitive(f.column, f.value);
        addCondition(conditions, f.column, f.value === null ? null : f.value);
        break;
      case 'neq':
      case 'ne':
        assertPrimitive(f.column, f.value);
        addCondition(conditions, f.column, f.value === null ? { $ne: null } : { $ne: f.value });
        break;
      case 'gt':
        assertPrimitive(f.column, f.value);
        addCondition(conditions, f.column, { $gt: f.value });
        break;
      case 'gte':
        assertPrimitive(f.column, f.value);
        addCondition(conditions, f.column, { $gte: f.value });
        break;
      case 'lt':
        assertPrimitive(f.column, f.value);
        addCondition(conditions, f.column, { $lt: f.value });
        break;
      case 'lte':
        assertPrimitive(f.column, f.value);
        addCondition(conditions, f.column, { $lte: f.value });
        break;
      case 'in':
        if (!Array.isArray(f.value)) {
          throw new QueryError(`Filter on "${f.column}" has an invalid value: expected a list`);
        }
        assertPrimitiveArray(f.column, f.value);
        addCondition(conditions, f.column, { $in: f.value });
        break;
      case 'not_in':
        if (!Array.isArray(f.value)) {
          throw new QueryError(`Filter on "${f.column}" has an invalid value: expected a list`);
        }
        assertPrimitiveArray(f.column, f.value);
        addCondition(conditions, f.column, { $nin: f.value });
        break;
      case 'contains':
        assertPrimitive(f.column, f.value);
        addCondition(conditions, f.column, { $regex: escapeRegex(f.value), $options: 'i' });
        break;
      case 'starts_with':
        assertPrimitive(f.column, f.value);
        addCondition(conditions, f.column, { $regex: `^${escapeRegex(f.value)}`, $options: 'i' });
        break;
      case 'ends_with':
        assertPrimitive(f.column, f.value);
        addCondition(conditions, f.column, { $regex: `${escapeRegex(f.value)}$`, $options: 'i' });
        break;
      case 'between': {
        if (!Array.isArray(f.value) || f.value.length !== 2) {
          throw new QueryError('A "between" filter needs a [min, max] value');
        }
        assertPrimitiveArray(f.column, f.value);
        addCondition(conditions, f.column, { $gte: f.value[0], $lte: f.value[1] });
        break;
      }
      default:
        break;
    }
  }
  return conditions;
}

// Builds a case-insensitive OR-across-columns text search. `search` is
// { term, columns }; every column must be in `allowedColumns` when supplied.
// Returns a condition fragment or null when inapplicable.
function buildSearchConditions(search, allowedColumns = null) {
  if (!search || typeof search !== 'object') return null;
  const term = typeof search.term === 'string' ? search.term.trim() : '';
  const columns = Array.isArray(search.columns) ? search.columns : [];
  if (!term || columns.length === 0) return null;
  for (const col of columns) {
    if (col.startsWith('$') || col.includes('.')) {
      throw new QueryError(`Invalid search column "${col}"`);
    }
    if (allowedColumns && !allowedColumns.includes(col)) {
      throw new QueryError(`Invalid search column "${col}"`);
    }
  }
  const rx = { $regex: escapeRegex(term), $options: 'i' };
  return { $or: columns.map((col) => ({ [col]: rx })) };
}

// Merges filter conditions with an optional search fragment, combining with
// $and only when both introduce a top-level $or so neither is clobbered.
function mergeConditions(base, search) {
  if (!search) return base;
  if (base && base.$or) {
    return { $and: [base, search] };
  }
  return { ...base, ...search };
}

// Translates [{ column, ascending }] into a Mongoose sort object. Every column
// must be in `allowedColumns` when supplied. Returns null when nothing to sort.
function buildSort(order, allowedColumns = null) {
  if (!order) return null;
  const specs = Array.isArray(order) ? order : [order];
  const sort = {};
  for (const spec of specs) {
    if (!spec || typeof spec.column !== 'string') continue;
    if (spec.column.startsWith('$') || spec.column.includes('.')) {
      throw new QueryError(`Invalid sort column "${spec.column}"`);
    }
    if (allowedColumns && !allowedColumns.includes(spec.column)) {
      throw new QueryError(`Invalid sort column "${spec.column}"`);
    }
    sort[spec.column] = spec.ascending === false ? -1 : 1;
  }
  return Object.keys(sort).length ? sort : null;
}

// Clamps limit/offset into safe bounds. `hasLimit` false → SAFETY_CAP so an
// un-paginated list still cannot fetch an unbounded collection.
function resolvePagination({ limit, offset } = {}) {
  const hasLimit = limit !== undefined && limit !== null;
  let lim;
  if (hasLimit) {
    const n = Number(limit);
    lim = Number.isFinite(n) ? Math.min(Math.max(Math.trunc(n), 1), MAX_PAGE_SIZE) : DEFAULT_PAGE_SIZE;
  } else {
    lim = SAFETY_CAP;
  }
  const o = Number(offset);
  const off = Number.isFinite(o) && o > 0 ? Math.trunc(o) : 0;
  return { limit: lim, offset: off, hasLimit };
}

export {
  buildFilterConditions,
  buildSearchConditions,
  mergeConditions,
  buildSort,
  resolvePagination,
  escapeRegex,
  QueryError,
  FILTER_OPERATORS,
  DEFAULT_PAGE_SIZE,
  MAX_PAGE_SIZE,
  SAFETY_CAP,
};
