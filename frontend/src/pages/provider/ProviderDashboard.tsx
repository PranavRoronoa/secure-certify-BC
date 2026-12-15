import { Link } from "react-router-dom";
import { CheckCircle2, FilePlus2 } from "lucide-react";
import { useProviderDashboard } from "@/hooks/useProviderDashboard";
import ProviderLayout from "@/components/shell/ProviderLayout";
import {
  EmptyState,
  LoadingState,
  MetricStrip,
  PageContainer,
  PageHeader,
  Panel,
  PanelHeader,
  RecordStub,
  StatCard,
  TermHint,
  type RecordTone,
} from "@/components/PageParts";
import { Button } from "@/components/ui/button";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { formatEventAction } from "@/components/provider/ActivityRow";
import { attentionLabel, attentionRank, IntegrityStatusBadge, LedgerStatusBadge, ValidityStatusBadge } from "@/utils/certificateStatus";
import { formatAge, formatDateTime } from "@/utils/certificateFormatters";
import { getErrorMessage } from "@/lib/errors";

const LIFECYCLE = [
  { key: "valid", label: "Valid", bar: "bg-success" },
  { key: "expired", label: "Expired", bar: "bg-warning" },
  { key: "revoked", label: "Revoked", bar: "bg-destructive" },
  { key: "superseded", label: "Superseded", bar: "bg-muted-foreground" },
] as const;

const toneOfAttention = (reason: string): RecordTone =>
  reason === "integrity_mismatch" || reason === "file_missing" ? "altered" : reason === "expired" || reason === "revoke_pending" ? "expired" : "pending";

const ViewAll = ({ to }: { to: string }) => (
  <Link to={to} className="text-sm font-semibold text-primary underline-offset-4 hover:underline">
    View all
  </Link>
);

const ProviderDashboard = () => {
  const { data, isLoading, error, isFetching } = useProviderDashboard();
  const attention = data ? [...data.attention].sort((a, b) => attentionRank(a.reason) - attentionRank(b.reason)) : [];
  const lifecycleTotal = data ? LIFECYCLE.reduce((sum, l) => sum + data.counts[l.key], 0) : 0;

  return (
    <ProviderLayout>
      <PageContainer className="space-y-8">
        <div>
          <PageHeader
            title={
              !data
                ? "Your register"
                : attention.length === 0
                  ? "Nothing needs your attention"
                  : `${attention.length} certificate${attention.length === 1 ? " needs" : "s need"} your attention`
            }
            description="Validity, file integrity and ledger coverage of everything you have issued."
            actions={
              <Button asChild size="lg">
                <Link to="/provider/issue">
                  <FilePlus2 className="h-4 w-4" aria-hidden="true" />
                  Issue certificate
                </Link>
              </Button>
            }
          />

          {isLoading && <LoadingState label="Loading your overview…" />}

          {error && (
            <div role="alert" className="rounded-2xl border border-destructive/40 bg-destructive/10 p-4 text-sm text-destructive">
              {getErrorMessage(error, "Failed to load the provider dashboard")}
            </div>
          )}

          {data && (
            <p className="field-label" role="status">
              {data.counts.integrityCheckComplete ? (
                <>Integrity scan complete: {data.counts.integrityChecked} file(s) hashed.</>
              ) : (
                <span className="font-semibold text-warning">
                  Integrity scan covered {data.counts.integrityChecked} of {data.counts.total} (cap reached for this view).
                </span>
              )}
              {isFetching && " Refreshing…"}
            </p>
          )}
        </div>

        {data && (
          <>
            {attention.length > 0 && (
              <section aria-label="Needs your attention">
                <ul className="grid gap-2 lg:grid-cols-2">
                  {attention.map((a) => (
                    <li key={`${a.id}-${a.reason}`} className="sheet-surface overflow-hidden transition-colors hover:border-primary">
                      <Link to={`/provider/certificates/${a.id}`} className="flex">
                        <RecordStub seed={a.id} tone={toneOfAttention(a.reason)} className="w-16" />
                        <span className="min-w-0 px-4 py-3">
                          <span className="block truncate font-semibold">{a.certificateName}</span>
                          <span className="field-label block">Student {a.studentUid}</span>
                          <span className="mt-1 block text-sm">{attentionLabel(a.reason)}</span>
                        </span>
                      </Link>
                    </li>
                  ))}
                </ul>
              </section>
            )}

            <MetricStrip>
              <StatCard title="Total issued" value={data.counts.total} />
              <StatCard title="Currently valid" value={data.counts.valid} />
              <StatCard title="Expired" value={data.counts.expired} tone={data.counts.expired ? "warning" : "primary"} />
              <StatCard title="Revoked" value={data.counts.revoked} />
              <StatCard title="Superseded" value={data.counts.superseded} />
              <StatCard title="Not on ledger" value={data.counts.notAnchored} description="No ledger anchor yet" />
              <StatCard
                title="Integrity mismatches"
                value={data.counts.integrityMismatches}
                tone={data.counts.integrityMismatches ? "warning" : "primary"}
              />
            </MetricStrip>

            {lifecycleTotal > 0 && (
              <Panel>
                <PanelHeader title="Where your certificates stand" description="Server-computed validity verdicts." />
                <div className="space-y-4 p-5">
                  <div className="flex h-5 gap-0.5 overflow-hidden rounded-full" aria-hidden="true">
                    {LIFECYCLE.map((l) =>
                      data.counts[l.key] ? <span key={l.key} className={l.bar} style={{ width: `${(data.counts[l.key] / lifecycleTotal) * 100}%` }} /> : null,
                    )}
                  </div>
                  <dl className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                    {LIFECYCLE.map((l) => (
                      <div key={l.key} className="flex items-center gap-2">
                        <span aria-hidden="true" className={`h-3 w-3 shrink-0 rounded-full ${l.bar}`} />
                        <dt className="text-sm">{l.label}</dt>
                        <dd className="text-sm font-bold tabular-nums">
                          {data.counts[l.key]} ({Math.round((data.counts[l.key] / lifecycleTotal) * 100)}%)
                        </dd>
                      </div>
                    ))}
                  </dl>
                </div>
              </Panel>
            )}

            <div className="grid gap-8 lg:grid-cols-[1.7fr_1fr]">
              <Panel className="min-w-0">
                <PanelHeader title="Recently issued" actions={<ViewAll to="/provider/certificates" />} />
                {data.recentCertificates.length === 0 ? (
                  <EmptyState
                    className="border-0"
                    icon={FilePlus2}
                    title="No certificates yet"
                    description="Issue your first certificate to get started."
                    action={
                      <Button asChild size="sm">
                        <Link to="/provider/issue">Issue certificate</Link>
                      </Button>
                    }
                  />
                ) : (
                  <Table>
                    <TableHeader>
                      <TableRow>
                        {["Certificate", "Student", "Issued", "Validity", "Integrity", "Ledger"].map((h) => (
                          <TableHead key={h}>{h}</TableHead>
                        ))}
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {data.recentCertificates.map((c) => (
                        <TableRow key={c.id}>
                          <TableCell className="min-w-[12rem]">
                            <Link to={`/provider/certificates/${c.id}`} className="font-semibold text-primary hover:underline">
                              {c.certificateName}
                            </Link>
                          </TableCell>
                          <TableCell className="hash">{c.studentUid}</TableCell>
                          <TableCell className="whitespace-nowrap">{formatAge(c.issuedAt)}</TableCell>
                          <TableCell>
                            <ValidityStatusBadge result={c.validity.result} />
                          </TableCell>
                          <TableCell>{c.integrity ? <IntegrityStatusBadge result={c.integrity.result} /> : "—"}</TableCell>
                          <TableCell>{c.ledger ? <LedgerStatusBadge result={c.ledger.result} /> : "—"}</TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                )}
                <TermHint className="border-t border-border p-4">
                  Validity, integrity and ledger verdicts are computed by the server for this view. Anchoring uses the platform’s local integrity ledger.
                </TermHint>
              </Panel>

              <Panel className="min-w-0 self-start">
                <PanelHeader title="Recent activity" actions={<ViewAll to="/provider/audit" />} />
                {data.activity.length === 0 ? (
                  <EmptyState className="border-0" icon={CheckCircle2} title="No activity yet" description="Events appear here after your first certificate." />
                ) : (
                  <ul className="divide-y divide-border">
                    {data.activity.slice(0, 8).map((e, i) => (
                      <li key={`${e.certificateId}-${e.action}-${e.at}-${i}`}>
                        <Link to={`/provider/certificates/${e.certificateId}`} className="block px-5 py-3 hover:bg-muted/60">
                          <span className="block text-sm font-semibold">{formatEventAction(e.action)}</span>
                          <span className="block truncate text-sm">{e.certificateName}</span>
                          <span className="field-label block">{formatDateTime(e.at)}</span>
                        </Link>
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>
            </div>
          </>
        )}
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderDashboard;
