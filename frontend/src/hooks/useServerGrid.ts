import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";

// URL-synced, server-driven grid state.
//
// Extends the `useServerTable` contract (search / sort / pagination run on the
// backend) with:
//   * persistence of q/sort/dir/page/pageSize in the URL, so a reload, a shared
//     link, or the browser back button restores the exact view (saved views);
//   * a page-size selector;
//   * arbitrary extra filters supplied by the page (validity, role, status ...).
//
// The page supplies `buildQuery()`, which returns a role-scoped QueryBuilder;
// this hook only layers search/order/range/filters onto it.
//
// A page whose data comes from a purpose-built REST endpoint instead of the
// generic /api/query surface supplies `fetchPage` and leaves `buildQuery`
// unset. Everything above still applies — debounce, URL persistence, paging,
// request-race guarding — so the search grid and the table grids share one
// state machine rather than each reimplementing it.

export interface SortSpec {
  column: string;
  ascending: boolean;
}

export interface ServerGridRequest {
  /** Debounced, trimmed search term. */
  search: string;
  sort: SortSpec;
  /** 0-based. */
  page: number;
  pageSize: number;
  /** JSON-stable signature of the page-supplied filters, for cache keying. */
  filterSignature: string;
}

export interface ServerGridResponse<Row> {
  rows: Row[];
  count: number;
  hasMore?: boolean;
}

export type GridFilterOperator =
  | "eq"
  | "neq"
  | "in"
  | "gte"
  | "gt"
  | "lte"
  | "lt"
  | "contains";

export interface GridFilter {
  column: string;
  operator: GridFilterOperator;
  value: unknown;
}

export interface UseServerGridOptions<Row> {
  /** Returns a fresh, role-scoped QueryBuilder each call. */
  buildQuery?: () => any;
  /**
   * Replaces the QueryBuilder path entirely: given the resolved grid state,
   * fetch one page from a custom endpoint. Used by pages whose data comes from
   * a purpose-built REST route rather than the generic table query.
   */
  fetchPage?: (req: ServerGridRequest) => Promise<ServerGridResponse<Row>>;
  /** Columns the search box matches against (OR). */
  searchColumns?: string[];
  initialSort?: SortSpec;
  initialPageSize?: number;
  pageSizeOptions?: number[];
  debounceMs?: number;
  deps?: ReadonlyArray<unknown>;
  enabled?: boolean;
  mapRow?: (row: any) => Row;
  /** Filters applied at fetch time (not URL-persisted; the page owns them). */
  filters?: GridFilter[];
  /** Persist q/sort/dir/page/ps in the URL. Default true. */
  urlState?: boolean;
  /** Prefix for URL params when several grids share a page. */
  urlKeyPrefix?: string;
}

export interface UseServerGridResult<Row> {
  rows: Row[];
  count: number;
  loading: boolean;
  error: string | null;
  search: string;
  setSearch: (v: string) => void;
  sort: SortSpec;
  setSort: (s: SortSpec) => void;
  toggleSort: (column: string) => void;
  page: number;
  setPage: (p: number) => void;
  pageSize: number;
  setPageSize: (n: number) => void;
  pageCount: number;
  hasMore: boolean;
  refetch: () => void;
  reset: () => void;
}

const DEFAULT_PAGE_SIZES = [10, 25, 50, 100];

function applyFilter(q: any, filter: GridFilter) {
  switch (filter.operator) {
    case "eq":
      return q.eq(filter.column, filter.value);
    case "neq":
      return q.neq(filter.column, filter.value);
    case "in":
      return q.in(filter.column, filter.value);
    case "gte":
      return q.gte(filter.column, filter.value);
    case "gt":
      return q.gt(filter.column, filter.value);
    case "lte":
      return q.lte(filter.column, filter.value);
    case "lt":
      return q.lt(filter.column, filter.value);
    case "contains":
      return q.contains(filter.column, filter.value);
    default:
      return q;
  }
}

export function useServerGrid<Row = any>(
  opts: UseServerGridOptions<Row>,
): UseServerGridResult<Row> {
  const {
    buildQuery,
    fetchPage: customFetchPage,
    searchColumns = [],
    initialSort = { column: "created_at", ascending: false },
    initialPageSize = 25,
    pageSizeOptions = DEFAULT_PAGE_SIZES,
    debounceMs = 300,
    deps = [],
    enabled = true,
    mapRow,
    filters = [],
    urlState = true,
    urlKeyPrefix = "",
  } = opts;

  const [searchParams, setSearchParams] = useSearchParams();

  const readUrl = useCallback(() => {
    if (!urlState) return null;
    const q = searchParams.get(`${urlKeyPrefix}q`);
    const sort = searchParams.get(`${urlKeyPrefix}sort`);
    const dir = searchParams.get(`${urlKeyPrefix}dir`);
    const page = searchParams.get(`${urlKeyPrefix}page`);
    const ps = searchParams.get(`${urlKeyPrefix}ps`);
    return {
      search: q ?? "",
      sort: sort ? { column: sort, ascending: dir !== "desc" } : null,
      page: page ? Math.max(0, Number.parseInt(page, 10) || 0) : null,
      pageSize: ps
        ? Math.min(100, Math.max(1, Number.parseInt(ps, 10) || initialPageSize))
        : null,
    };
  }, [searchParams, urlState, urlKeyPrefix, initialPageSize]);

  const initial = readUrl();

  const [search, setSearchRaw] = useState(initial?.search ?? "");
  const [debouncedSearch, setDebouncedSearch] = useState(initial?.search ?? "");
  const [sort, setSortState] = useState<SortSpec>(initial?.sort ?? initialSort);
  const [page, setPageState] = useState(initial?.page ?? 0);
  const [pageSize, setPageSizeState] = useState(initial?.pageSize ?? initialPageSize);

  const [rows, setRows] = useState<Row[]>([]);
  const [count, setCount] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const reqRef = useRef(0);

  // Mirror grid state into the URL (replace, so we don't spam history).
  const writeUrl = useCallback(
    (next: {
      search: string;
      sort: SortSpec;
      page: number;
      pageSize: number;
    }) => {
      if (!urlState) return;
      setSearchParams(
        (prev) => {
          const params = new URLSearchParams(prev);
          const setOrDelete = (name: string, value: string | null) => {
            if (value === null || value === "") params.delete(`${urlKeyPrefix}${name}`);
            else params.set(`${urlKeyPrefix}${name}`, value);
          };
          setOrDelete("q", next.search.trim());
          setOrDelete("sort", next.sort.column);
          setOrDelete("dir", next.sort.ascending ? "asc" : "desc");
          setOrDelete("page", next.page > 0 ? String(next.page) : null);
          setOrDelete("ps", String(next.pageSize));
          return params;
        },
        { replace: true },
      );
    },
    [setSearchParams, urlState, urlKeyPrefix],
  );

  // React to back/forward navigation or an external link: adopt URL values
  // when they differ from current state.
  useEffect(() => {
    if (!urlState) return;
    const u = readUrl();
    if (!u) return;
    setSearchRaw((cur) => (cur === u.search ? cur : u.search));
    setDebouncedSearch(u.search);
    if (u.sort) {
      setSortState((cur) =>
        cur.column === u.sort!.column && cur.ascending === u.sort!.ascending ? cur : u.sort!,
      );
    }
    if (u.page !== null) setPageState((cur) => (cur === u.page ? cur : u.page));
    if (u.pageSize !== null) setPageSizeState((cur) => (cur === u.pageSize ? cur : u.pageSize));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams, urlState]);

  const setSearch = useCallback(
    (v: string) => {
      setSearchRaw(v);
      setPageState(0);
      writeUrl({ search: v, sort, page: 0, pageSize });
    },
    [sort, pageSize, writeUrl],
  );

  const setSort = useCallback(
    (s: SortSpec) => {
      setSortState(s);
      setPageState(0);
      writeUrl({ search, sort: s, page: 0, pageSize });
    },
    [search, pageSize, writeUrl],
  );

  const toggleSort = useCallback(
    (column: string) => {
      setSortState((prev) => {
        const next =
          prev.column === column
            ? { column, ascending: !prev.ascending }
            : { column, ascending: true };
        writeUrl({ search, sort: next, page: 0, pageSize });
        return next;
      });
      setPageState(0);
    },
    [search, pageSize, writeUrl],
  );

  const setPage = useCallback(
    (p: number) => {
      const clamped = Math.max(0, p);
      setPageState(clamped);
      writeUrl({ search, sort, page: clamped, pageSize });
    },
    [search, sort, pageSize, writeUrl],
  );

  const setPageSize = useCallback(
    (n: number) => {
      setPageSizeState(n);
      setPageState(0);
      writeUrl({ search, sort, page: 0, pageSize: n });
    },
    [search, sort, writeUrl],
  );

  const reset = useCallback(() => {
    setSearchRaw("");
    setDebouncedSearch("");
    setSortState(initialSort);
    setPageState(0);
    writeUrl({ search: "", sort: initialSort, page: 0, pageSize });
  }, [initialSort, pageSize, writeUrl]);

  // Debounce the search box into the fetch term.
  useEffect(() => {
    const t = setTimeout(() => setDebouncedSearch(search), debounceMs);
    return () => clearTimeout(t);
  }, [search, debounceMs]);

  const filterSignature = useMemo(() => JSON.stringify(filters), [filters]);

  const fetchPage = useCallback(async () => {
    if (!enabled) return;
    if (!buildQuery && !customFetchPage) {
      setError("useServerGrid requires either buildQuery or fetchPage");
      return;
    }
    const myReq = ++reqRef.current;
    setLoading(true);
    setError(null);
    try {
      let result: ServerGridResponse<Row>;

      if (customFetchPage) {
        result = await customFetchPage({
          search: debouncedSearch.trim(),
          sort,
          page,
          pageSize,
          filterSignature,
        });
      } else {
        let q = buildQuery!();
        for (const filter of filters) q = applyFilter(q, filter);
        if (debouncedSearch.trim() && searchColumns.length > 0) {
          q = q.search(debouncedSearch.trim(), searchColumns);
        }
        q = q.order(sort.column, { ascending: sort.ascending });
        const from = page * pageSize;
        q = q.range(from, from + pageSize - 1);

        const { data, count: total, hasMore: more, error: err } = await q;
        if (err) throw err;
        const mapped = (data || []).map((r) => (mapRow ? mapRow(r) : r));
        result = {
          rows: mapped,
          count: typeof total === "number" ? total : mapped.length,
          hasMore: Boolean(more),
        };
      }

      // Discard a response that a newer request has already superseded, so a
      // slow page 1 cannot overwrite a fast page 2.
      if (myReq !== reqRef.current) return;
      setRows(result.rows);
      setCount(result.count);
      setHasMore(Boolean(result.hasMore));
    } catch (e: unknown) {
      if (myReq !== reqRef.current) return;
      setError(e instanceof Error ? e.message : "Failed to load data");
      setRows([]);
      setCount(0);
      setHasMore(false);
    } finally {
      if (myReq === reqRef.current) setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, debouncedSearch, sort, page, pageSize, filterSignature, ...deps]);

  useEffect(() => {
    fetchPage();
  }, [fetchPage]);

  const pageCount = useMemo(
    () => (count > 0 ? Math.ceil(count / pageSize) : 0),
    [count, pageSize],
  );

  return {
    rows,
    count,
    loading,
    error,
    search,
    setSearch,
    sort,
    setSort,
    toggleSort,
    page,
    setPage,
    pageSize,
    setPageSize,
    pageCount,
    hasMore,
    refetch: fetchPage,
    reset,
  };
}

export { DEFAULT_PAGE_SIZES };
