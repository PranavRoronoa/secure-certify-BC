import { useState } from "react";
import { Link } from "react-router-dom";
import { useProviderAudit } from "@/hooks/useProviderAudit";
import { AuditEvent } from "@/lib/providerApi";
import ProviderLayout from "@/components/shell/ProviderLayout";
import { PageContainer, PageHeader, TermHint } from "@/components/PageParts";
import { formatDateTime } from "@/utils/certificateFormatters";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { DataGrid, type DataGridColumn } from "@/components/grid/DataGrid";
import { History, Filter, X } from "lucide-react";
import { formatEventAction } from "@/components/provider/ActivityRow";
import { getErrorMessage } from "@/lib/errors";

const KNOWN_ACTIONS = ["issued", "metadata_updated", "integrity_verified", "public_verified", "anchored", "revoked", "superseded", "granted_access", "revoked_access"];

const columns: DataGridColumn<AuditEvent>[] = [
  {
    id: "event",
    header: "Event",
    cell: (_v, row) => (
      <div>
        <span className="block font-bold">{formatEventAction(row.action)}</span>
        <Link to={`/provider/certificates/${row.certificateId}`} className="break-words font-semibold text-primary underline-offset-4 hover:underline">
          {row.certificateName}
        </Link>
        <span className="field-label block">Student {row.studentUid}</span>
      </div>
    ),
    width: 320,
  },
  {
    id: "actor",
    header: "Actor",
    cell: (_v, row) => (
      <div>
        <span className="block font-semibold">{row.by || "system"}</span>
        <span className="hash block break-all">{row.certificateId}</span>
      </div>
    ),
  },
  {
    id: "status",
    header: "Status",
    cell: (_v, row) => <span className="capitalize">{row.certificateStatus}</span>,
  },
  {
    id: "at",
    header: "When",
    accessorKey: "at",
    align: "right",
    cell: (v) => <span className="field-label">{formatDateTime(String(v))}</span>,
  },
];

const ProviderAuditHistory = () => {
  const [page, setPage] = useState(1);
  const [certificateId, setCertificateId] = useState("");
  const [action, setAction] = useState("");
  const [actor, setActor] = useState("");
  const [showFilters, setShowFilters] = useState(false);

  const { data, isLoading, error } = useProviderAudit({
    page,
    perPage: 25,
    certificateId: certificateId || undefined,
    action: action || undefined,
    actor: actor || undefined,
  });

  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.perPage)) : 1;

  const clearFilters = () => {
    setCertificateId(""); setAction(""); setActor(""); setPage(1);
  };

  const isFiltered = Boolean(certificateId || action || actor);

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title="Audit history"
          description="Every recorded event across your certificates. The server resolves the actor from stored user codes."
          actions={
            <Button variant="outline" aria-expanded={showFilters} aria-controls="audit-filters" onClick={() => setShowFilters((s) => !s)}>
              <Filter className="h-4 w-4" /> {showFilters ? "Hide filters" : "Filters"}
            </Button>
          }
        />

        {showFilters && (
          <div id="audit-filters" className="mb-4 grid gap-3 sm:grid-cols-3">
            <div className="space-y-1">
              <Label htmlFor="audit-cert" className="field-label">Certificate ID</Label>
              <Input id="audit-cert" placeholder="Exact certificate ID" value={certificateId} onChange={(e) => { setCertificateId(e.target.value); setPage(1); }} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="audit-action" className="field-label">Action</Label>
              <select id="audit-action" value={action} onChange={(e) => { setAction(e.target.value); setPage(1); }} className="h-11 w-full rounded-lg border border-input bg-card px-3 text-sm">
                <option value="">All actions</option>
                {KNOWN_ACTIONS.map((a) => <option key={a} value={a}>{formatEventAction(a)}</option>)}
              </select>
            </div>
            <div className="space-y-1">
              <Label htmlFor="audit-actor" className="field-label">Actor (user code)</Label>
              <Input id="audit-actor" placeholder="USR-XXXXXXXX" value={actor} onChange={(e) => { setActor(e.target.value); setPage(1); }} />
            </div>
          </div>
        )}

        {isFiltered && (
          <Button size="sm" variant="ghost" className="mb-3" onClick={clearFilters}>
            <X className="h-4 w-4" /> Clear filters
          </Button>
        )}

        <DataGrid<AuditEvent>
          columns={columns}
          rows={data?.events ?? []}
          loading={isLoading}
          loadingLabel="Loading audit events…"
          error={error ? getErrorMessage(error, "Failed to load audit history") : null}
          rowKey={(r) => `${r.certificateId}-${r.action}-${r.at}-${r.by}`}
          page={page - 1}
          setPage={(p) => setPage(p + 1)}
          pageCount={totalPages}
          count={data?.total ?? 0}
          pageSize={data?.perPage ?? 25}
          emptyIcon={History}
          emptyTitle={isFiltered ? "No events match" : "No events recorded"}
          emptyDescription={isFiltered ? "No events match the current filters." : "Events will appear once certificates are issued, verified, anchored, superseded or revoked."}
        />

        <TermHint className="mt-3">This feed is append-only. Events cannot be edited or deleted here, and history is preserved across revocation and supersession.</TermHint>
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderAuditHistory;
