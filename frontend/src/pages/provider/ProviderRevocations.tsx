import { useState } from "react";
import { Link } from "react-router-dom";
import { getErrorMessage } from "@/lib/errors";
import { useProviderCertificates } from "@/hooks/useProviderCertificates";
import ProviderLayout from "@/components/shell/ProviderLayout";
import { PageContainer, PageHeader, TermHint } from "@/components/PageParts";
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
    cell: (value, row) => (
      <Link to={`/provider/certificates/${row.id}`} className="font-bold text-primary underline-offset-4 hover:underline">
        {String(value)}
      </Link>
    ),
  },
  { id: "studentUid", header: "Student UID", accessorKey: "studentUid", cell: (v) => <span className="hash">{String(v)}</span> },
  { id: "issuedAt", header: "Issued", accessorKey: "issuedAt", cell: (v) => formatDateTime(String(v)) },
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
  const [page, setPage] = useState(0);
  const { data, isLoading, error } = useProviderCertificates({ page: page + 1, perPage: 50, validity: "REVOKED" });

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title="Revocations"
          description="Certificates you have revoked. A revoke decision is final for verification, but the historical record and its file stay preserved."
          actions={
            <Button asChild>
              <Link to="/provider/issue">
                <FileText className="h-4 w-4" />
                Issue certificate
              </Link>
            </Button>
          }
        />

        <DataGrid<RevocationRow>
          columns={columns}
          rows={(data?.rows ?? []) as RevocationRow[]}
          loading={isLoading}
          loadingLabel="Loading revoked certificates…"
          error={error ? getErrorMessage(error, "Failed to load revoked certificates") : null}
          rowKey={(r) => r.id}
          page={page}
          setPage={setPage}
          pageCount={Math.max(1, Math.ceil((data?.total ?? 0) / 50))}
          count={data?.total ?? 0}
          pageSize={data?.perPage ?? 50}
          emptyIcon={FileText}
          emptyTitle="No revoked certificates"
          emptyDescription="Everything you have issued is either active or expired/superseded. Revocations will appear here once you revoke a certificate."
        />

        {data && data.rows.length > 0 && (
          <TermHint className="mt-3">Revoking a certificate is a stored, audited action. Verifiers will see "Revoked"; the certificate never reappears on this list when re-inspected.</TermHint>
        )}
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderRevocations;
