import { ChevronLeft, ChevronRight } from "lucide-react";
import { Button } from "@/components/ui/button";

// A small, self-contained pager for server-driven lists. Pairs with
// useServerTable: pass its page/pageCount/count/pageSize and the setter.
interface TablePaginationProps {
  page: number;
  pageCount: number;
  count: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  loading?: boolean;
  className?: string;
  noun?: string; // e.g. "certificate"
}

export function TablePagination({
  page,
  pageCount,
  count,
  pageSize,
  onPageChange,
  loading = false,
  className = "",
  noun = "result",
}: TablePaginationProps) {
  if (count === 0) return null;

  const from = page * pageSize + 1;
  const to = Math.min((page + 1) * pageSize, count);
  const canPrev = page > 0;
  const canNext = page + 1 < pageCount;

  return (
    <div
      className={`mt-6 flex flex-col items-center justify-between gap-3 sm:flex-row ${className}`}
    >
      <p className="text-sm text-muted-foreground" aria-live="polite">
        Showing {from}–{to} of {count} {noun}
        {count === 1 ? "" : "s"}
      </p>
      <div className="flex items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          onClick={() => onPageChange(page - 1)}
          disabled={!canPrev || loading}
          aria-label="Previous page"
        >
          <ChevronLeft className="mr-1 h-4 w-4" />
          Previous
        </Button>
        <span className="text-sm text-muted-foreground tabular-nums">
          Page {page + 1} of {Math.max(pageCount, 1)}
        </span>
        <Button
          variant="outline"
          size="sm"
          onClick={() => onPageChange(page + 1)}
          disabled={!canNext || loading}
          aria-label="Next page"
        >
          Next
          <ChevronRight className="ml-1 h-4 w-4" />
        </Button>
      </div>
    </div>
  );
}
