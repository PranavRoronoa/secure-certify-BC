import { useCallback, useEffect, useMemo, useRef, useState } from "react";

// Server-driven table state: debounced search, sort, and pagination that run on
// the backend (Phase 1 query engine) instead of filtering an already-fetched
// list in the browser. The page supplies `buildQuery`, which returns a
// role-scoped QueryBuilder (from the local supabase client); this hook layers
// search / order / range onto it and executes it.
//
// Usage:
//   const table = useServerTable({
//     buildQuery: () => supabase.from("certificates").select("*").eq("provider_id", uid),
//     searchColumns: ["certificate_name", "status"],
//     initialSort: { column: "issued_at", ascending: false },
//     pageSize: 12,
//     deps: [uid, userRole],
//   });
//   table.rows, table.count, table.page, table.setPage, table.search, table.setSearch, ...

export interface SortSpec {
  column: string;
  ascending: boolean;
}

export interface UseServerTableOptions<Row> {
  /** Returns a fresh, role-scoped QueryBuilder each call (before search/sort/page). */
  buildQuery: () => any;
  /** Columns the search box matches against (OR). */
  searchColumns?: string[];
  /** Initial sort column/direction. */
  initialSort?: SortSpec;
  /** Rows per page. */
  pageSize?: number;
  /** Debounce for the search box, ms. */
  debounceMs?: number;
  /** Re-run when any of these change (e.g. the current user id / role). */
  deps?: ReadonlyArray<unknown>;
  /** Skip fetching until true (e.g. auth still loading). */
  enabled?: boolean;
  /** Map/normalise a raw row before it reaches the UI. */
  mapRow?: (row: any) => Row;
}

export interface UseServerTableResult<Row> {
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
  pageCount: number;
  hasMore: boolean;
  refetch: () => void;
}

export function useServerTable<Row = any>(
  opts: UseServerTableOptions<Row>,
): UseServerTableResult<Row> {
  const {
    buildQuery,
    searchColumns = [],
    initialSort = { column: "created_at", ascending: false },
    pageSize = 12,
    debounceMs = 300,
    deps = [],
    enabled = true,
    mapRow,
  } = opts;

  const [rows, setRows] = useState<Row[]>([]);
  const [count, setCount] = useState(0);
  const [hasMore, setHasMore] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [search, setSearchRaw] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [sort, setSort] = useState<SortSpec>(initialSort);
  const [page, setPage] = useState(0);

  // A monotonically increasing token so a slow response can never overwrite a
  // newer one (race guard when the user types quickly or pages fast).
  const reqRef = useRef(0);

  // Debounce the search term; reset to the first page when it changes.
  useEffect(() => {
    const t = setTimeout(() => {
      setDebouncedSearch(search);
      setPage(0);
    }, debounceMs);
    return () => clearTimeout(t);
  }, [search, debounceMs]);

  const setSearch = useCallback((v: string) => setSearchRaw(v), []);

  const toggleSort = useCallback((column: string) => {
    setSort((prev) =>
      prev.column === column
        ? { column, ascending: !prev.ascending }
        : { column, ascending: true },
    );
    setPage(0);
  }, []);

  const fetchPage = useCallback(async () => {
    if (!enabled) return;
    const myReq = ++reqRef.current;
    setLoading(true);
    setError(null);
    try {
      let q = buildQuery();
      if (debouncedSearch.trim() && searchColumns.length > 0) {
        q = q.search(debouncedSearch.trim(), searchColumns);
      }
      q = q.order(sort.column, { ascending: sort.ascending });
      const from = page * pageSize;
      q = q.range(from, from + pageSize - 1);

      const { data, count: total, hasMore: more, error: err } = await q;
      if (myReq !== reqRef.current) return; // superseded
      if (err) throw err;
      const mapped = (data || []).map((r: any) => (mapRow ? mapRow(r) : r));
      setRows(mapped);
      setCount(typeof total === "number" ? total : mapped.length);
      setHasMore(Boolean(more));
    } catch (e: any) {
      if (myReq !== reqRef.current) return;
      setError(e?.message || "Failed to load data");
      setRows([]);
      setCount(0);
      setHasMore(false);
    } finally {
      if (myReq === reqRef.current) setLoading(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [enabled, debouncedSearch, sort, page, pageSize, ...deps]);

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
    pageCount,
    hasMore,
    refetch: fetchPage,
  };
}
