import { Link, useSearchParams } from "react-router-dom";
import { useState } from "react";
import { useProviderCertificates } from "@/hooks/useProviderCertificates";
import { CertificateListParams } from "@/lib/providerApi";
import { revokeCertificate } from "@/lib/certificateAccess";
import { useToast } from "@/hooks/use-toast";
import ProviderLayout from "@/components/shell/ProviderLayout";
import { PageContainer, PageHeader } from "@/components/PageParts";
import { ValidityStatusBadge, IntegrityStatusBadge, LedgerStatusBadge, VALIDITY_LABELS, INTEGRITY_LABELS, LEDGER_LABELS } from "@/utils/certificateStatus";
import { formatAge } from "@/utils/certificateFormatters";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { getErrorMessage } from "@/lib/errors";
import { DataGrid, type DataGridColumn } from "@/components/grid/DataGrid";
import type { SortSpec } from "@/hooks/useServerGrid";
import { PlusCircle, FileText, RotateCw } from "lucide-react";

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
    cell: (value, row) => (
      <Link to={`/provider/certificates/${row.id}`} className="font-bold text-primary underline-offset-4 hover:underline">
        {String(value)}
      </Link>
    ),
  },
  { id: "studentUid", header: "Student UID", accessorKey: "studentUid", cell: (v) => <span className="hash">{String(v)}</span> },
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
  const [confirmTargets, setConfirmTargets] = useState<ProviderRow[] | null>(null);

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
    if (targets.length === 0) return;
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

  const filtered = Boolean(q || validity || integrity || ledger || from || to);
  const gridSort: SortSpec = sort === "oldest" ? { column: "issuedAt", ascending: true } : { column: "issuedAt", ascending: false };

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title="Your certificates"
          description="A provider-scoped, server-computed view of every certificate you have issued. Validity, integrity and ledger statuses are never trusted from the browser."
          actions={
            <Button asChild>
              <Link to="/provider/issue">
                <PlusCircle className="mr-2 h-3.5 w-3.5" />
                Issue new
              </Link>
            </Button>
          }
        />

        <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
          {(
            [
              ["validity", "Validity", validity, VALIDITY_LABELS],
              ["integrity", "File integrity", integrity, INTEGRITY_LABELS],
              ["ledger", "Ledger", ledger, LEDGER_LABELS],
            ] as const
          ).map(([key, label, value, options]) => (
            <div key={key} className="space-y-1">
              <Label htmlFor={`filter-${key}`} className="field-label">{label}</Label>
              <select
                id={`filter-${key}`}
                value={value}
                onChange={(e) => set({ [key]: e.target.value, page: "1" })}
                className="h-11 w-full rounded-lg border border-input bg-card px-3 text-sm"
              >
                <option value="">All</option>
                {Object.entries(options).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </div>
          ))}
          <div className="space-y-1">
            <Label htmlFor="filter-from" className="field-label">Issued from</Label>
            <Input id="filter-from" type="date" value={from} onChange={(e) => set({ from: e.target.value, page: "1" })} />
          </div>
          <div className="space-y-1">
            <Label htmlFor="filter-to" className="field-label">Issued to</Label>
            <Input id="filter-to" type="date" value={to} onChange={(e) => set({ to: e.target.value, page: "1" })} />
          </div>
        </div>
        {filtered && (
          <Button variant="ghost" size="sm" className="-mt-1 mb-3" onClick={() => set({ q: "", validity: "", integrity: "", ledger: "", from: "", to: "", page: "1" })}>
            <RotateCw className="h-4 w-4" /> Clear all filters
          </Button>
        )}

        {/* Stays mounted while loading so the search box keeps focus. */}
        <DataGrid<ProviderRow>
          columns={columns}
          rows={rows}
          loading={isLoading}
          loadingLabel="Loading certificates…"
          error={error ? getErrorMessage(error, "Failed to load certificates") : null}
          rowKey={(r) => r.id}
          searchValue={q}
          onSearchChange={(v) => set({ q: v, page: "1" })}
          searchPlaceholder="Search name or student UID"
          sort={gridSort}
          onSortChange={(s) => set({ sort: s.ascending ? "oldest" : "newest", page: "1" })}
          page={currentPage - 1}
          setPage={(p) => set({ page: String(p + 1) })}
          pageCount={totalPages}
          count={data?.total ?? 0}
          pageSize={data?.perPage ?? 25}
          emptyIcon={FileText}
          emptyTitle={filtered ? "No certificates match" : "No certificates yet"}
          emptyDescription={filtered ? "Try broadening your filters." : "Issue your first certificate to see it here."}
          selectable
          selectedKeys={selectedKeys}
          onSelectionChange={setSelectedKeys}
          bulkActions={[
            {
              label: revoking ? "Revoking…" : `Revoke selected (${selectedKeys.size})`,
              variant: "destructive",
              onClick: (targets) => !revoking && setConfirmTargets(targets),
            },
          ]}
        />

        <AlertDialog open={!!confirmTargets} onOpenChange={(open) => !open && setConfirmTargets(null)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                Revoke {confirmTargets?.length} certificate{confirmTargets?.length === 1 ? "" : "s"}?
              </AlertDialogTitle>
              <AlertDialogDescription>They will stop verifying as valid. This is a stored, audited action.</AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Keep them</AlertDialogCancel>
              <AlertDialogAction
                className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
                onClick={() => confirmTargets && bulkRevoke(confirmTargets)}
              >
                Revoke
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderCertificates;
