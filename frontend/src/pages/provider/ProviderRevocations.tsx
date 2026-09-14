import { Link } from "react-router-dom";
import { useProviderCertificates } from "@/hooks/useProviderCertificates";
import ProviderLayout from "@/components/provider/ProviderLayout";
import { PageContainer, PageHeader, TermHint, LoadingState } from "@/components/PageParts";
import { ValidityStatusBadge, IntegrityStatusBadge, LedgerStatusBadge } from "@/utils/certificateStatus";
import { formatDateTime } from "@/utils/certificateFormatters";
import { Button } from "@/components/ui/button";
import { DataGrid, type DataGridColumn } from "@/components/grid/DataGrid";
import { FileText } from "lucide-react";

interface RevocationRow {
  id: string;
  certificateName: string;
  studentUid: string;
  fileType: string;
  issuedAt: string;
  validity: { result: string };
  integrity: { result: string };
  ledger: { result: string };
}

const columns: DataGridColumn<RevocationRow>[] = [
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
  { id: "issuedAt", header: "Issued", accessorKey: "issuedAt", sortable: true, cell: (v) => formatDateTime(String(v)) },
  {
    id: "validity",
    header: "Validity",
    accessorFn: (r) => r.validity.result,
    cell: (v) => <ValidityStatusBadge result={String(v)} />,
  },
  {
    id: "integrity",
    header: "Integrity",
    accessorFn: (r) => r.integrity.result,
    cell: (v) => <IntegrityStatusBadge result={String(v)} />,
  },
  {
    id: "ledger",
    header: "Ledger",
    accessorFn: (r) => r.ledger.result,
    sortable: true,
    cell: (v) => <LedgerStatusBadge result={String(v)} />,
  },
  {
    id: "actions",
    header: "",
    align: "right",
    cell: (_v, row) => (
      <Button size="sm" variant="outline" asChild>
        <Link to={`/provider/certificates/${row.id}`}>Details</Link>
      </Button>
    ),
  },
];

const ProviderRevocations = () => {
  const { data, isLoading, error } = useProviderCertificates({ perPage: 50, validity: "REVOKED" });

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title="Revocations"
          description="Certificates you have revoked. A revoke decision is final for verification, but the historical record and its file stay preserved."
          actions={
            <Button asChild>
              <Link to="/provider/issue">
                <FileText className="mr-2 h-4 w-4" />
                Issue Certificate
              </Link>
            </Button>
          }
        />

        {isLoading && !data ? (
          <LoadingState label="Loading revoked certificates..." />
        ) : error ? (
          <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-4 text-sm text-destructive">{String(error)}</div>
        ) : (
          <DataGrid<RevocationRow>
            columns={columns}
            rows={(data?.rows ?? []) as RevocationRow[]}
            loading={isLoading}
            rowKey={(r) => r.id}
            sort={{ column: "issuedAt", ascending: false }}
            pageCount={Math.max(1, Math.ceil((data?.total ?? 0) / 50))}
            count={data?.total ?? 0}
            pageSize={data?.perPage ?? 50}
            emptyIcon={FileText}
            emptyTitle="No revoked certificates"
            emptyDescription="Everything you have issued is either active or expired/superseded. Revocations will appear here once you revoke a certificate."
          />
        )}

        {data && data.rows.length > 0 && (
          <TermHint className="mt-3">
            Revoking a certificate is a stored, audited action. Verifiers will see "Revoked";
            the certificate never reappears on this list when re-inspected.
          </TermHint>
        )}
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderRevocations;