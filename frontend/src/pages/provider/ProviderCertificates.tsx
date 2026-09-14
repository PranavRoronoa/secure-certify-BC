import { Link, useSearchParams } from "react-router-dom";
import { useState } from "react";
import { useProviderCertificates } from "@/hooks/useProviderCertificates";
import { CertificateListParams } from "@/lib/providerApi";
import { revokeCertificate } from "@/lib/certificateAccess";
import { useToast } from "@/hooks/use-toast";
import ProviderLayout from "@/components/provider/ProviderLayout";
import { PageContainer, PageHeader, LoadingState, EmptyState } from "@/components/PageParts";
import { ValidityStatusBadge, IntegrityStatusBadge, LedgerStatusBadge, VALIDITY_LABELS, INTEGRITY_LABELS, LEDGER_LABELS } from "@/utils/certificateStatus";
import { formatAge } from "@/utils/certificateFormatters";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Card, CardContent } from "@/components/ui/card";
import { getErrorMessage } from "@/lib/errors";
import { DataGrid, type DataGridColumn } from "@/components/grid/DataGrid";
import type { SortSpec } from "@/hooks/useServerGrid";
import { PlusCircle, FileText } from "lucide-react";

interface ProviderRow {
  id: string;
  certificateName: string;
  studentUid: string;
  fileType: string;
  issuedAt: string;
  validity: { result: string };
  integrity: { result: string };
  ledger: { result: string };
}

const columns: DataGridColumn<ProviderRow>[] = [
  {
    id: "certificateName",
    header: "Certificate",
    accessorKey: "certificateName",
    sortable: true,
    cell: (value, row) => (
      <Link to={`/provider/certificates/${row.id}`} className="font-medium text-primary hover:underline">
        {String(value)}
      </Link>
    ),
  },
  { id: "studentUid", header: "Student UID", accessorKey: "studentUid", sortable: true },
  { id: "fileType", header: "Type", accessorKey: "fileType", cell: (v) => String(v).toUpperCase() },
  { id: "issuedAt", header: "Issued", accessorKey: "issuedAt", sortable: true, cell: (v) => formatAge(String(v)) },
  {
    id: "validity",
    header: "Validity",
    accessorFn: (row) => row.validity.result,
    cell: (v) => <ValidityStatusBadge result={String(v)} />,
  },
  {
    id: "integrity",
    header: "Integrity",
    accessorFn: (row) => row.integrity.result,
    cell: (v) => <IntegrityStatusBadge result={String(v)} />,
  },
  {
    id: "ledger",
    header: "Ledger",
    accessorFn: (row) => row.ledger.result,
    sortable: true,
    cell: (v) => <LedgerStatusBadge result={String(v)} />,
  },
  {
    id: "actions",
    header: "",
    align: "right",
    cell: (_v, row) => (
      <Button variant="outline" size="sm" asChild>
        <Link to={`/provider/certificates/${row.id}`}>Details</Link>
      </Button>
    ),
  },
];

const ProviderCertificates = () => {
  const [searchParams, setSearchParams] = useSearchParams();
  const { toast } = useToast();
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set());
  const [revoking, setRevoking] = useState(false);

  const currentPage = Number(searchParams.get("page") || "1");
  const q = searchParams.get("q") || "";
  const validity = searchParams.get("validity") || "";
  const integrity = searchParams.get("integrity") || "";
  const ledger = searchParams.get("ledger") || "";
  const sort = (searchParams.get("sort") as "newest" | "oldest") || "newest";
  const from = searchParams.get("from") || "";
  const to = searchParams.get("to") || "";

  const set = (updates: Record<string, string>) => {
    setSearchParams((prev) => {
      const next = new URLSearchParams(prev);
      Object.entries(updates).forEach(([k, v]) => {
        if (v) next.set(k, v);
        else next.delete(k);
      });
      return next;
    });
  };

  const params: CertificateListParams = { page: currentPage, perPage: 25, sort };
  if (q) params.q = q;
  if (validity) params.validity = validity;
  if (integrity) params.integrity = integrity;
  if (ledger) params.ledger = ledger;
  if (from) params.from = from;
  if (to) params.to = to;

  const { data, isLoading, error, refetch } = useProviderCertificates(params);
  const rows: ProviderRow[] = data?.rows ?? [];
  const totalPages = data ? Math.max(1, Math.ceil(data.total / data.perPage)) : 1;

  const bulkRevoke = async (targets: ProviderRow[]) => {
    if (
      targets.length === 0 ||
      !window.confirm(`Revoke ${targets.length} certificate${targets.length === 1 ? "" : "s"}? This is a stored, audited action.`)
    ) {
      return;
    }
    setRevoking(true);
    let ok = 0;
    let failed = 0;
    try {
      for (const row of targets) {
        try {
          await revokeCertificate(row.id);
          ok += 1;
        } catch {
          failed += 1;
        }
      }
      if (ok > 0) toast({ title: "Revoked", description: `${ok} certificate${ok === 1 ? "" : "s"} revoked.` });
      if (failed > 0) toast({ title: "Partial failure", description: `${failed} certificate${failed === 1 ? "" : "s"} could not be revoked.`, variant: "destructive" });
      setSelectedKeys(new Set());
      refetch();
    } catch (e: unknown) {
      toast({ title: "Could not revoke", description: getErrorMessage(e, "Failed to revoke certificates"), variant: "destructive" });
    } finally {
      setRevoking(false);
    }
  };

  const gridSort: SortSpec = sort === "oldest"
    ? { column: "issuedAt", ascending: true }
    : { column: "issuedAt", ascending: false };

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title="Your Certificates"
          description="A provider-scoped, server-computed view of every certificate you have issued. Validity, integrity and ledger statuses are never trusted from the browser."
          actions={
            <Button asChild>
              <Link to="/provider/issue">
                <PlusCircle className="mr-2 h-4 w-4" />
                Issue New
              </Link>
            </Button>
          }
        />

        <Card className="mb-6">
          <CardContent className="flex flex-wrap gap-4 p-4">
            <div>
              <Label className="text-xs text-muted-foreground">Validity</Label>
              <select
                value={validity}
                onChange={(e) => set({ validity: e.target.value, page: "1" })}
                className="mt-1 block w-full rounded-md border border-border bg-background px-2 py-1.5 text-sm"
              >
                <option value="">All</option>
                {Object.entries(VALIDITY_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </div>
            <div>
              <Label className="text-xs text-muted-foreground">File integrity</Label>
              <select
                value={integrity}
                onChange={(e) => set({ integrity: e.target.value, page: "1" })}
                className="mt-1 block w-full rounded-md border border-border bg-background px-2 py-1.5 text-sm"
              >
                <option value="">All</option>
                {Object.entries(INTEGRITY_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </div>
            <div>
              <Label className="text-xs text-muted-foreground">Ledger</Label>
              <select
                value={ledger}
                onChange={(e) => set({ ledger: e.target.value, page: "1" })}
                className="mt-1 block w-full rounded-md border border-border bg-background px-2 py-1.5 text-sm"
              >
                <option value="">All</option>
                {Object.entries(LEDGER_LABELS).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </div>
            <div>
              <Label className="text-xs text-muted-foreground">Issued from</Label>
              <Input
                type="date"
                value={from}
                onChange={(e) => set({ from: e.target.value, page: "1" })}
                className="mt-1"
              />
            </div>
            <div>
              <Label className="text-xs text-muted-foreground">Issued to</Label>
              <Input
                type="date"
                value={to}
                onChange={(e) => set({ to: e.target.value, page: "1" })}
                className="mt-1"
              />
            </div>
          </CardContent>
        </Card>

        {isLoading && rows.length === 0 ? (
          <LoadingState label="Loading certificates..." />
        ) : error ? (
          <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-4 text-sm text-destructive">
            {getErrorMessage(error, "Failed to load certificates")}
          </div>
        ) : (
          <DataGrid<ProviderRow>
            columns={columns}
            rows={rows}
            loading={isLoading}
            rowKey={(r) => r.id}
            searchValue={q}
            onSearchChange={(v) => set({ q: v, page: "1" })}
            searchPlaceholder="Search name or Student UID…"
            sort={gridSort}
            onSortChange={(s) =>
              set({ sort: s.ascending ? "oldest" : "newest", page: "1" })
            }
            page={currentPage - 1}
            setPage={(p) => set({ page: String(p + 1) })}
            pageCount={totalPages}
            count={data?.total ?? 0}
            pageSize={data?.perPage ?? 25}
            emptyIcon={FileText}
            emptyTitle={q || validity || integrity || ledger || from || to ? "No certificates match" : "No certificates yet"}
            emptyDescription="Try broadening your filters."
            selectable
            selectedKeys={selectedKeys}
            onSelectionChange={setSelectedKeys}
            bulkActions={[
              {
                label: revoking ? "Revoking…" : `Revoke selected (${selectedKeys.size})`,
                variant: "destructive",
                onClick: bulkRevoke,
              },
            ]}
          />
        )}
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderCertificates;