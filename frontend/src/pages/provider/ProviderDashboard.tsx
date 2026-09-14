import { Link } from "react-router-dom";
import { useProviderDashboard } from "@/hooks/useProviderDashboard";
import ProviderLayout from "@/components/provider/ProviderLayout";
import { PageContainer, PageHeader, StatCard, LoadingState, EmptyState, SoftSection, TermHint } from "@/components/PageParts";
import { AttentionBadge } from "@/components/provider/AttentionBadge";
import { ActivityRow } from "@/components/provider/ActivityRow";
import { ValidityStatusBadge, IntegrityStatusBadge, LedgerStatusBadge, IssuedStatusBadge } from "@/utils/certificateStatus";
import { formatAge } from "@/utils/certificateFormatters";
import {
  Shield,
  FileText,
  CheckCircle2,
  Clock,
  Ban,
  Replace,
  Link2,
  AlertTriangle,
  Fingerprint,
  PlusCircle,
  Bell,
  Activity,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ChartContainer, ChartTooltip, ChartTooltipContent, ChartLegend, ChartLegendContent } from "@/components/ui/chart";
import { Pie, PieChart, Cell } from "recharts";
import type { ChartConfig } from "@/components/ui/chart";
import { getErrorMessage } from "@/lib/errors";

const lifecycleConfig: ChartConfig = {
  valid: { label: "Valid", color: "hsl(var(--success))" },
  expired: { label: "Expired", color: "hsl(var(--warning))" },
  revoked: { label: "Revoked", color: "hsl(var(--destructive))" },
  superseded: { label: "Superseded", color: "hsl(var(--muted-foreground))" },
};

const ProviderDashboard = () => {
  const { data, isLoading, error, isFetching } = useProviderDashboard();

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title="Provider Dashboard"
          description="Your issued certificates at a glance — validity, file integrity, ledger coverage and anything that needs your attention."
          actions={
            <Button asChild>
              <Link to="/provider/issue">
                <PlusCircle className="mr-2 h-4 w-4" />
                Issue Certificate
              </Link>
            </Button>
          }
        />

        {isLoading && <LoadingState label="Loading provider overview..." />}

        {error && (
          <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-4 text-sm text-destructive">
            {getErrorMessage(error, "Failed to load the provider dashboard")}
          </div>
        )}

        {data && (
          <>
            <div className="mb-6 flex items-center gap-2 text-xs text-muted-foreground">
              <span>Integrity scan:</span>
              {data.counts.integrityCheckComplete ? (
                <span className="font-medium text-success">complete — {data.counts.integrityChecked} file(s) hashed</span>
              ) : (
                <span className="font-medium text-warning">
                  scanned {data.counts.integrityChecked} of {data.counts.total} (cap reached for this view)
                </span>
              )}
              {isFetching && <span>· refreshing…</span>}
            </div>

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
              <StatCard title="Total Issued" value={data.counts.total} icon={FileText} description="All certificates you have issued" />
              <StatCard title="Currently Valid" value={data.counts.valid} icon={CheckCircle2} tone="success" description="Lifecycle verdict from the server" />
              <StatCard title="Expired" value={data.counts.expired} icon={Clock} tone="warning" description="Past their valid_until date" />
              <StatCard title="Revoked" value={data.counts.revoked} icon={Ban} tone="warning" />
              <StatCard title="Superseded" value={data.counts.superseded} icon={Replace} description="Replaced by a later certificate" />
              <StatCard title="Not Anchored" value={data.counts.notAnchored} icon={Link2} tone="secondary" description="Not yet protected on the ledger" />
              <StatCard title="Integrity Mismatches" value={data.counts.integrityMismatches} icon={Fingerprint} tone={data.counts.integrityMismatches > 0 ? "warning" : "success"} description="Files that no longer match their fingerprint" />
              <StatCard title="Issued" value={data.counts.issued} icon={Shield} description="Unrevoked certificates with status issued" />
            </div>

            {(data.counts.valid + data.counts.expired + data.counts.revoked + data.counts.superseded) > 0 && (
              <SoftSection className="mt-8">
                <div className="mb-3 flex items-center justify-between">
                  <h2 className="font-semibold">Lifecycle breakdown</h2>
                  <span className="text-xs text-muted-foreground">Server-computed validity verdicts</span>
                </div>
                <div className="grid gap-4 lg:grid-cols-3">
                  <ChartContainer config={lifecycleConfig} className="aspect-square max-h-56 lg:col-span-2">
                    <PieChart>
                      <Pie
                        data={[
                          { name: "valid", value: data.counts.valid },
                          { name: "expired", value: data.counts.expired },
                          { name: "revoked", value: data.counts.revoked },
                          { name: "superseded", value: data.counts.superseded },
                        ]}
                        dataKey="value"
                        nameKey="name"
                        innerRadius={56}
                        outerRadius={88}
                        paddingAngle={2}
                      >
                        {(["valid", "expired", "revoked", "superseded"] as const).map((key) => (
                          <Cell key={key} fill={lifecycleConfig[key].color} />
                        ))}
                      </Pie>
                      <ChartTooltip content={<ChartTooltipContent hideLabel />} />
                      <ChartLegend content={<ChartLegendContent nameKey="name" />} className="flex-wrap" />
                    </PieChart>
                  </ChartContainer>

                  <div className="flex flex-col justify-center gap-2 text-sm">
                    <p className="text-xs text-muted-foreground">
                      {data.counts.valid} of {data.counts.total} issued certificates are currently valid ({Math.round(data.counts.total ? (data.counts.valid / data.counts.total) * 100 : 0)}%).
                    </p>
                    <p className="text-xs text-muted-foreground">
                      "{data.counts.integrityMismatches > 0 ? "attention" : "clear"}" — {data.counts.integrityMismatches} integrity mismatch{data.counts.integrityMismatches === 1 ? "" : "es"}, {data.counts.notAnchored} not anchored.
                    </p>
                  </div>
                </div>
              </SoftSection>
            )}

            <div className="mt-8 grid gap-6 lg:grid-cols-2">
              <SoftSection>
                <div className="mb-3 flex items-center justify-between">
                  <div className="flex items-center gap-2">
                    <Bell className="h-4 w-4 text-warning" />
                    <h2 className="font-semibold">Needs your attention</h2>
                  </div>
                  <Link to="/provider/certificates" className="text-xs text-primary hover:underline">View all</Link>
                </div>
                {data.attention.length === 0 ? (
                  <EmptyState icon={CheckCircle2} title="Nothing needs attention" description="Every certificate is protected, current, and matches its fingerprint." />
                ) : (
                  <ul className="divide-y divide-border/40">
                    {data.attention.map((a) => (
                      <li key={a.id} className="flex items-center justify-between gap-3 py-2">
                        <Link to={`/provider/certificates/${a.id}`} className="min-w-0 hover:underline">
                          <p className="truncate text-sm font-medium">{a.certificateName}</p>
                          <p className="text-xs text-muted-foreground">Student {a.studentUid}</p>
                        </Link>
                        <AttentionBadge reason={a.reason} />
                      </li>
                    ))}
                  </ul>
                )}
              </SoftSection>

              <SoftSection>
                <div className="mb-3 flex items-center gap-2">
                  <Activity className="h-4 w-4 text-primary" />
                  <h2 className="font-semibold">Recent activity</h2>
                </div>
                {data.activity.length === 0 ? (
                  <EmptyState icon={Activity} title="No activity yet" description="Issue your first certificate to see its events here." />
                ) : (
                  <ul>
                    {data.activity.slice(0, 8).map((e) => (
                      <ActivityRow
                        key={`${e.certificateId}-${e.action}-${e.at}`}
                        event={{ ...e, certificateStatus: "issued" }}
                      />
                    ))}
                  </ul>
                )}
              </SoftSection>
            </div>

            <SoftSection className="mt-6">
              <div className="mb-3 flex items-center justify-between">
                <h2 className="font-semibold">Recently issued</h2>
                <Link to="/provider/certificates" className="text-xs text-primary hover:underline">View all</Link>
              </div>
              {data.recentCertificates.length === 0 ? (
                <EmptyState icon={FileText} title="No certificates yet" description="Issue your first certificate to get started." action={<Button asChild size="sm"><Link to="/provider/issue">Issue Certificate</Link></Button>} />
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-sm">
                    <thead>
                      <tr className="border-b border-border/40 text-left text-xs text-muted-foreground">
                        <th className="py-2 pr-4">Certificate</th>
                        <th className="py-2 pr-4">Student</th>
                        <th className="py-2 pr-4">Issued</th>
                        <th className="py-2 pr-4">Validity</th>
                        <th className="py-2 pr-4">Integrity</th>
                        <th className="py-2 pr-4">Ledger</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.recentCertificates.map((c) => (
                        <tr key={c.id} className="border-b border-border/40 last:border-0">
                          <td className="py-2 pr-4">
                            <Link to={`/provider/certificates/${c.id}`} className="font-medium text-primary hover:underline">
                              {c.certificateName}
                            </Link>
                          </td>
                          <td className="py-2 pr-4 text-muted-foreground">{c.studentUid}</td>
                          <td className="py-2 pr-4 text-muted-foreground">{formatAge(c.issuedAt)}</td>
                          <td className="py-2 pr-4"><ValidityStatusBadge result={c.validity.result} /></td>
                          <td className="py-2 pr-4">{c.integrity ? <IntegrityStatusBadge result={c.integrity.result} /> : <IssuedStatusBadge status={c.status} />}</td>
                          <td className="py-2 pr-4">{c.ledger ? <LedgerStatusBadge result={c.ledger.result} /> : null}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              <TermHint className="mt-3">
                Validity, integrity and ledger verdicts are computed by the server for this view. Anchoring uses the platform&apos;s Local Integrity Ledger.
              </TermHint>
            </SoftSection>
          </>
        )}
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderDashboard;