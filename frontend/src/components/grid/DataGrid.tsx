import { useEffect, useMemo, useState } from "react";
import {
  type ColumnDef,
  type SortingState,
  type RowSelectionState,
  flexRender,
  getCoreRowModel,
  useReactTable,
} from "@tanstack/react-table";
import { ArrowUpDown, ArrowUp, ArrowDown, Search, RotateCw } from "lucide-react";
import { cn } from "@/lib/utils";
import {
  Table,
  TableHeader,
  TableBody,
  TableHead,
  TableRow,
  TableCell,
} from "@/components/ui/table";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Select,
  SelectTrigger,
  SelectValue,
  SelectContent,
  SelectItem,
} from "@/components/ui/select";
import { Card } from "@/components/ui/card";
import { LoadingState, EmptyState } from "@/components/PageParts";
import { TablePagination } from "@/components/TablePagination";
import type { SortSpec } from "@/hooks/useServerGrid";
import { LucideIcon, AlertTriangle } from "lucide-react";

// ── Column definition ──────────────────────────────────────────────────────

export interface DataGridColumn<T> {
  /** Unique column ID. */
  id: string;
  /** Header label. */
  header: string;
  /** Simple accessor: column accessor key on the row object. */
  accessorKey?: string;
  /** Complex accessor: function the table can call to get the cell value. */
  accessorFn?: (row: T) => unknown;
  /** Custom cell renderer. If omitted the raw value is rendered. */
  cell?: (value: unknown, row: T) => React.ReactNode;
  /** Sortable? Default false. */
  sortable?: boolean;
  /** Alignment for the header and cells. */
  align?: "left" | "center" | "right";
  /** Extra classes for the header <TableHead>. */
  headerClassName?: string;
  /** Extra classes for every <TableCell> in this column. */
  cellClassName?: string;
  /** Width hint (CSS: auto | number | string). */
  width?: string | number;
}

// ── Bulk action ────────────────────────────────────────────────────────────

export interface BulkAction<T> {
  label: string;
  icon?: LucideIcon;
  variant?: "default" | "destructive" | "outline" | "secondary";
  onClick: (rows: T[]) => void;
}

// ── DataGrid props ─────────────────────────────────────────────────────────

export interface DataGridProps<T> {
  columns: DataGridColumn<T>[];
  rows: T[];
  loading?: boolean;
  error?: string | null;
  /** Unique key for each row (used by selection). */
  rowKey: (row: T) => string;

  // Search & sort
  searchValue?: string;
  onSearchChange?: (v: string) => void;
  searchPlaceholder?: string;
  sort?: SortSpec;
  onSortChange?: (s: SortSpec) => void;

  // Pagination
  page?: number;
  setPage?: (p: number) => void;
  pageCount?: number;
  count?: number;
  pageSize?: number;
  pageSizeOptions?: number[];
  onPageSizeChange?: (n: number) => void;

  // Selection & bulk actions
  selectable?: boolean;
  /** Caller manages selection externally (e.g. for cross-page selection). */
  selectedKeys?: Set<string>;
  onSelectionChange?: (keys: Set<string>) => void;
  bulkActions?: BulkAction<T>[];

  // Extras
  toolbarExtras?: React.ReactNode;
  /** Icon + title for the empty state. */
  emptyIcon?: LucideIcon;
  emptyTitle?: string;
  emptyDescription?: string;
  /** Page-level loading state label (shown when `loading && rows.length === 0`). */
  loadingLabel?: string;

  // Card wrapper
  cardClassName?: string;
}

// ── Internal sort button ───────────────────────────────────────────────────

function SortButton({
  column,
  label,
  currentSort,
  onToggle,
  align = "left",
}: {
  column: string;
  label: string;
  currentSort?: SortSpec;
  onToggle: (col: string) => void;
  align?: "left" | "center" | "right";
}) {
  const active = currentSort?.column === column;
  const asc = currentSort?.ascending ?? true;

  return (
    <button
      type="button"
      onClick={() => onToggle(column)}
      className={cn(
        "inline-flex items-center gap-1 text-xs font-medium select-none",
        "hover:text-foreground transition-colors",
        align === "right" && "flex-row-reverse",
      )}
    >
      {label}
      <span className="text-muted-foreground">
        {active ? (asc ? <ArrowUp className="h-3 w-3" /> : <ArrowDown className="h-3 w-3" />) : <ArrowUpDown className="h-3 w-3" />}
      </span>
    </button>
  );
}

// ── DataGrid ───────────────────────────────────────────────────────────────

export function DataGrid<T>({
  columns,
  rows,
  loading = false,
  error = null,
  rowKey,
  searchValue,
  onSearchChange,
  searchPlaceholder = "Search…",
  sort,
  onSortChange,
  page = 0,
  setPage,
  pageCount = 0,
  count = 0,
  pageSize = 25,
  pageSizeOptions = [10, 25, 50, 100],
  onPageSizeChange,
  selectable = false,
  selectedKeys: externalSelected,
  onSelectionChange,
  bulkActions,
  toolbarExtras,
  emptyIcon,
  emptyTitle = "No results",
  emptyDescription,
  loadingLabel = "Loading…",
  cardClassName,
}: DataGridProps<T>) {
  // ── Selection ──────────────────────────────────────────────────────────

  const [internalSelected, setInternalSelected] = useState<RowSelectionState>({});

  // Keep internal selection in sync with the caller's external state.
  // Without this, after a bulk action clears the external set the checkboxes
  // and "select all" header stay stale because TanStack's rowSelection state
  // is never reset.
  useEffect(() => {
    if (!externalSelected) return;
    const next: RowSelectionState = {};
    if (externalSelected.size > 0) {
      rows.forEach((row, idx) => {
        if (externalSelected.has(rowKey(row))) next[String(idx)] = true;
      });
    }
    setInternalSelected(next);
  }, [externalSelected, rows, rowKey]);

  // Derive the canonical set of selected row keys. Prefer the external
  // selection state when provided.
  const selectedKeys = useMemo(() => {
    if (externalSelected) return externalSelected;
    const keys = new Set<string>();
    for (const idx in internalSelected) {
      const row = rows[Number(idx)];
      if (row) keys.add(rowKey(row));
    }
    return keys;
  }, [externalSelected, internalSelected, rows, rowKey]);

  const selectedRows = useMemo(
    () => rows.filter((r) => selectedKeys.has(rowKey(r))),
    [rows, selectedKeys, rowKey],
  );

  const handleRowSelectionChange = (rowSel: RowSelectionState) => {
    setInternalSelected(rowSel);
    if (onSelectionChange) {
      const keys = new Set<string>();
      for (const idx in rowSel) {
        const row = rows[Number(idx)];
        if (row) keys.add(rowKey(row));
      }
      onSelectionChange(keys);
    }
  };

  // ── Build TanStack columns ─────────────────────────────────────────────

  const tableColumns = useMemo<ColumnDef<T>[]>(() => {
    const cols: ColumnDef<T>[] = [];

    if (selectable) {
      cols.push({
        id: "select",
        header: ({ table }) => (
          <Checkbox
            checked={table.getIsAllPageRowsSelected()}
            onCheckedChange={(v) => table.toggleAllPageRowsSelected(!!v)}
            aria-label="Select all"
          />
        ),
        cell: ({ row }) => (
          <Checkbox
            checked={row.getIsSelected()}
            onCheckedChange={(v) => row.toggleSelected(!!v)}
            aria-label="Select row"
          />
        ),
        size: 40,
        enableSorting: false,
        enableHiding: false,
      });
    }

    for (const col of columns) {
      const id: ColumnDef<T>["id"] = col.id;

      const columnDef: ColumnDef<T> = {
        id,
        header: col.header,
        accessorKey: col.accessorKey,
        accessorFn: col.accessorFn as ColumnDef<T>["accessorFn"],
        enableSorting: false,
        size: typeof col.width === "number" ? col.width : undefined,
        meta: { cellClassName: col.cellClassName, align: col.align },
        cell: ({ getValue, row }) => {
          const value = getValue();
          return col.cell ? col.cell(value, row.original) : (String(value ?? ""));
        },
      };

      cols.push(columnDef);
    }

    return cols;
  }, [columns, selectable]);

  // ── Table instance ─────────────────────────────────────────────────────

  const tableState = useMemo<SortingState>(
    () => (sort ? [{ id: sort.column, desc: !sort.ascending }] : []),
    [sort],
  );

  const table = useReactTable({
    data: rows as T[],
    columns: tableColumns,
    getCoreRowModel: getCoreRowModel(),
    enableRowSelection: selectable,
    onRowSelectionChange: handleRowSelectionChange,
    state: {
      sorting: tableState,
      rowSelection: internalSelected,
    },
    columnResizeMode: "onChange",
  });

  const headerGroups = table.getHeaderGroups();
  const isEmpty = !loading && rows.length === 0;
  const showError = !loading && !!error;

  return (
    <Card className={cn("overflow-hidden", cardClassName)}>
      {/* ── Toolbar ───────────────────────────────────────────────────── */}
      <div className="flex flex-col gap-3 border-b bg-muted/30 p-3 sm:flex-row sm:items-center sm:justify-between">
        <div className="relative w-full sm:max-w-sm">
          {onSearchChange && (
            <>
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                type="text"
                placeholder={searchPlaceholder}
                value={searchValue ?? ""}
                onChange={(e) => onSearchChange(e.target.value)}
                className="pl-8"
                autoComplete="off"
                aria-label={searchPlaceholder}
              />
            </>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {toolbarExtras}

          {onPageSizeChange && (
            <Select value={String(pageSize)} onValueChange={(v) => onPageSizeChange(Number(v))}>
              <SelectTrigger className="w-[72px] h-8 text-xs" aria-label="Rows per page">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {pageSizeOptions.map((n) => (
                  <SelectItem key={n} value={String(n)}>
                    {n}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}

          {(searchValue ?? "") !== "" && (
            <Button variant="ghost" size="sm" onClick={() => onSearchChange?.("")} className="h-8 px-2 text-xs">
              <RotateCw className="mr-1 h-3 w-3" /> Clear
            </Button>
          )}
        </div>
      </div>

      {/* ── Bulk action bar ───────────────────────────────────────────── */}
      {selectable && selectedKeys.size > 0 && bulkActions && bulkActions.length > 0 && (
        <div className="flex items-center gap-3 border-b bg-primary/5 px-4 py-2 text-sm">
          <span className="font-medium text-primary">{selectedKeys.size} selected</span>
          <span className="h-4 w-px bg-border" />
          {bulkActions.map((action, i) => {
            const Icon = action.icon;
            return (
              <Button
                key={i}
                variant={action.variant ?? "outline"}
                size="sm"
                className="h-7 text-xs"
                onClick={() => action.onClick(selectedRows)}
              >
                {Icon && <Icon className="mr-1.5 h-3 w-3" />}
                {action.label}
              </Button>
            );
          })}
        </div>
      )}

      {/* ── Loading / Error ───────────────────────────────────────────── */}
      {loading && rows.length === 0 && <LoadingState label={loadingLabel} />}

      {showError && (
        <EmptyState
          icon={AlertTriangle}
          title={emptyTitle}
          description={error}
        />
      )}

      {!loading && !showError && isEmpty && (
        <EmptyState
          icon={emptyIcon}
          title={emptyTitle}
          description={emptyDescription}
        />
      )}

      {/* ── Table ─────────────────────────────────────────────────────── */}
      {(!isEmpty || loading) && (
        <div className="overflow-x-auto">
          <Table className="text-sm">
            <TableHeader>
              {headerGroups.map((hg) => (
                <TableRow key={hg.id}>
                  {hg.headers.map((header) => {
                    // Find original DataGridColumn to determine sortability/align
                    const colId = header.id;
                    const originalCol = colId === "select" ? undefined : columns.find((c) => c.id === colId);
                    const align = originalCol?.align ?? "left";

                    return (
                      <TableHead
                        key={header.id}
                        className={cn(
                          originalCol?.headerClassName,
                          header.isPlaceholder && "sr-only",
                          align === "right" && "text-right",
                          align === "center" && "text-center",
                        )}
                        style={header.column.getSize() !== 150 ? { width: header.column.getSize() } : undefined}
                      >
                        {header.isPlaceholder ? null : originalCol?.sortable && onSortChange ? (
                          <SortButton
                            column={header.id}
                            label={flexRender(header.column.columnDef.header, header.getContext()) as string}
                            currentSort={sort}
                            onToggle={onSortChange ? (col) => {
                              const next: SortSpec = sort?.column === col
                                ? { column: col, ascending: !sort.ascending }
                                : { column: col, ascending: true };
                              onSortChange(next);
                            } : undefined}
                            align={align}
                          />
                        ) : (
                          flexRender(header.column.columnDef.header, header.getContext())
                        )}
                      </TableHead>
                    );
                  })}
                </TableRow>
              ))}
            </TableHeader>
            <TableBody>
              {table.getRowModel().rows.map((row) => (
                <TableRow key={row.id}>
                  {row.getVisibleCells().map((cell) => {
                    const colId = cell.column.id;
                    const originalCol = colId === "select" ? undefined : columns.find((c) => c.id === colId);
                    const align = originalCol?.align ?? "left";

                    return (
                      <TableCell
                        key={cell.id}
                        className={cn(originalCol?.cellClassName, align === "right" && "text-right", align === "center" && "text-center")}
                      >
                        {flexRender(cell.column.columnDef.cell, cell.getContext())}
                      </TableCell>
                    );
                  })}
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      {/* ── Pagination ────────────────────────────────────────────────── */}
      {setPage && count > 0 && (
        <TablePagination
          page={page}
          pageCount={pageCount}
          count={count}
          pageSize={pageSize}
          onPageChange={setPage}
          loading={loading}
        />
      )}
    </Card>
  );
}
