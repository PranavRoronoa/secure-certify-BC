import { useState } from "react";
import { Link } from "react-router-dom";
import { useProviderAudit } from "@/hooks/useProviderAudit";
import { AuditEvent } from "@/lib/providerApi";
import ProviderLayout from "@/components/provider/ProviderLayout";
import { PageContainer, PageHeader, LoadingState, EmptyState, TermHint } from "@/components/PageParts";
import { EventActionBadge } from "@/components/provider/ActivityRow";
import { formatDateTime } from "@/utils/certificateFormatters";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent } from "@/components/ui/card";
import { DataGrid, type DataGridColumn } from "@/components/grid/DataGrid";
import { History, Filter, X } from "lucide-react";
import { getErrorMessage } from "@/lib/errors";

const KNOWN_ACTIONS = ["issued", "metadata_updated", "integrity_verified", "public_verified", "anchored", "revoked", "superseded", "granted_access", "revoked_access"];

const columns: DataGridColumn<AuditEvent>[] = [
  {
    id: "event",
    header: "Event",
    cell: (_v, row) => (
      <div className="flex flex-wrap items-center gap-2">
        <EventActionBadge action={row.action} />
        <Link to={`/provider/certificates/${row.certificateId}`} className="max-w-[24ch] truncate text-sm font-medium text-primary hover:underline">
          {row.certificateName}
        </Link>
        <span className="text-xs text-muted-foreground">Student {row.studentUid}</span>
      </div>
    ),
    width: 320,
  },
  {
    id: "actor",
    header: "Actor",
    cell: (_v, row) => (
      <div className="text-xs text-muted-foreground">
        <span className="font-medium text-foreground">{row.by || "system"}</span>
        <div>
          cert id <span className="font-mono">{row.certificateId}</span>
        </div>
      </div>
    ),
  },
  {
    id: "status",
    header: "Status",
    cell: (_v, row) => <span className="text-xs text-muted-foreground">{row.certificateStatus}</span>,
  },
  {
    id: "at",
    header: "When",
    accessorKey: "at",
    sortable: true,
    align: "right",
    cell: (v) => <span className="shrink-0 text-xs text-muted-foreground">{formatDateTime(String(v))}</span>,
  },
];

const ProviderAuditHistory = () => {
  const [page, setPage] = useState(1);
  const [certificateId, setCertificateId] = useState("");
  const [action, setAction] = useState("");
  const [actor, setActor] = useState("");
  const [showFilters, setShowFilters] = useState(false);

  const { data, isLoading, error, isFetching } = useProviderAudit({
    page,
    perPage: 25,
    certificateId: certificateId || undefined,
    action: action || undefined,
    actor: actor || undefined,
  });

  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.perPage)) : 1;

  const clearFilters = () => {
    setCertificateId("");
    setAction("");
    setActor("");
    setPage(1);
  };

  const isFiltered = Boolean(certificateId || action || actor);

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title="Audit History"
          description="A provider-scoped feed of every recorded event across your certificates. The server resolves the actor from stored user codes."
          actions={
            <Button variant="outline" onClick={() => setShowFilters((s) => !s)}>
              <Filter className="mr-2 h-4 w-4" /> {showFilters ? "Hide filters" : "Filters"}
            </Button>
          }
        />

        {showFilters && (
          <Card className="mb-6">
            <CardContent className="grid gap-4 p-4 sm:grid-cols-3">
              <div>
                <Label className="text-xs text-muted-foreground">Certificate ID</Label>
                <Input placeholder="Exact certificate id" value={certificateId} onChange={(e) => { setCertificateId(e.target.value); setPage(1); }} />
              </div>
              <div>
                <Label className="text-xs text-muted-foreground">Action</Label>
                <select value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }} className="mt-1 block w-full rounded-md border border-border bg-background px-2 py-1.5 text-sm">
                  <option value="">All actions</option>
                  {KNOWN_ACTIONS.map((a) => <option key={a} value={a}>{a.replace(/_/g, " ")}</option>)}
                </select>
              </div>
              <div>
                <Label className="text-xs text-muted-foreground">Actor (user code)</Label>
                <Input placeholder="e.g. USR-…" value={actor} onChange={(e) => { setActor(e.target.value); setPage(1); }} />
              </div>
            </CardContent>
          </Card>
        )}

        {isFiltered && (
          <div className="mb-4">
            <Button size="sm" variant="ghost" onClick={clearFilters}>
              <X className="mr-1 h-4 w-4" /> Clear filters
            </Button>
          </div>
        )}

        {isLoading && !data ? (
          <LoadingState label="Loading audit events..." />
        ) : error ? (
          <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-4 text-sm text-destructive">{getErrorMessage(error, "Failed to load audit history")}</div>
        ) : (
          <DataGrid<AuditEvent>
            columns={columns}
            rows={data?.events ?? []}
            loading={isLoading}
            rowKey={(r) => `${r.certificateId}-${r.action}-${r.at}-${r.by}`}
            sort={{ column: "at", ascending: false }}
            page={page - 1}
            setPage={(p) => setPage(p + 1)}
            pageCount={totalPages}
            count={data?.total ?? 0}
            pageSize={data?.perPage ?? 25}
            emptyIcon={History}
            emptyTitle={isFiltered ? "No events match" : "No events recorded"}
            emptyDescription={isFiltered ? "No events match the current filters." : "Events will appear once certificates are issued, verified, anchored, superseded or revoked."}
          />
        )}

        {(isFetching || (data && data.events.length > 0)) && (
          <TermHint className="mt-3">
            This feed is append-only. Events cannot be edited or deleted from this panel — history
            is preserved across revocation and supersession.
          </TermHint>
        )}
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderAuditHistory;