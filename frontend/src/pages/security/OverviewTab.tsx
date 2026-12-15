import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle, BadgeCheck, Blocks, Clock, FileSignature, FileWarning, ShieldCheck, ShieldX,
} from "lucide-react";
import { securityApi } from "@/lib/securityApi";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { EmptyState, KV, KVList, MetricStrip, Panel, PanelHeader, StatCard } from "@/components/PageParts";
import { EventTimeline, QueryState, formatWhen } from "./shared";

export default function OverviewTab({ includeDemo, onOpen }: { includeDemo: boolean; onOpen: (tab: string) => void }) {
  const client = useQueryClient();
  const query = useQuery({
    queryKey: ["security", "overview", includeDemo],
    queryFn: () => securityApi.overview(includeDemo),
    refetchInterval: 15000,
  });
  const acknowledge = useMutation({
    mutationFn: securityApi.acknowledgeAlert,
    onSettled: () => client.invalidateQueries({ queryKey: ["security"] }),
  });

  return (
    <QueryState query={query}>
      {({ stats, alerts, recentEvents, network, keyVault }) => (
        <div className="space-y-6">
          <MetricStrip columns="grid-cols-2 md:grid-cols-4 [&>*:last-child]:col-span-2 md:[&>*:last-child]:col-span-2">
            <StatCard title="Digitally signed" value={stats.signed} icon={FileSignature} description="Documents with an ML-DSA signature" />
            <StatCard title="On blockchain" value={stats.registered} icon={Blocks} tone="success" description="Registrations the network confirmed" />
            <StatCard title="Verified" value={stats.verified} icon={BadgeCheck} tone="success" description="Documents that have passed every check" />
            <StatCard title="Signature failures" value={stats.signatureFailures} icon={ShieldX} tone={stats.signatureFailures ? "warning" : "secondary"} description="Checks where a signature did not verify" />
            <StatCard title="Integrity mismatches" value={stats.integrityMismatches} icon={FileWarning} tone={stats.integrityMismatches ? "warning" : "secondary"} description="Modified documents detected" />
            <StatCard title="Pending" value={stats.pending} icon={Clock} tone={stats.pending ? "warning" : "secondary"} description="Transactions awaiting confirmation" />
            <StatCard title="Open alerts" value={stats.openAlerts} icon={AlertTriangle} tone={stats.openAlerts ? "warning" : "secondary"} description="Waiting for your review" />
          </MetricStrip>

          <div className="grid gap-6 lg:grid-cols-2">
            <Panel>
              <PanelHeader title="System readiness" description="Both must be ready before new documents can be protected." />
              <KVList className="px-5">
                <KV label="Blockchain">
                  <Badge variant={network.ready ? "success" : "destructive"}>{network.ready ? "Connected" : "Not ready"}</Badge>
                  <p className="mt-1 text-muted-foreground">
                    {network.ready
                      ? `${network.developmentChain ? "Local development network" : network.network} , block ${network.latestBlock}`
                      : network.message}
                  </p>
                </KV>
                <KV label="Signing keys">
                  <Badge variant={keyVault.masterKey === "ok" ? "success" : "destructive"}>
                    {keyVault.masterKey === "ok" ? "Protected and usable" : "Master key problem"}
                  </Badge>
                  {keyVault.masterKey !== "ok" && <p className="mt-1 text-muted-foreground">Run npm run security:init on the server.</p>}
                </KV>
                <KV label="Not yet signed">
                  {stats.issuedUnsigned} issued certificate{stats.issuedUnsigned === 1 ? "" : "s"}
                  {stats.issuedUnsigned > 0 && (
                    <Button variant="link" size="sm" className="ml-2 h-auto p-0" onClick={() => onOpen("verify")}>Review</Button>
                  )}
                </KV>
                {stats.failedSubmissions > 0 && (
                  <KV label="Failed registrations">
                    {stats.failedSubmissions}
                    <Button variant="link" size="sm" className="ml-2 h-auto p-0" onClick={() => onOpen("blockchain")}>Review</Button>
                  </KV>
                )}
              </KVList>
            </Panel>

            <Panel>
              <PanelHeader title="Security alerts" description="Problems found by verification." />
              <div className="space-y-3 p-5">
                {alerts.length === 0 && <p className="text-sm text-muted-foreground">No open alerts.</p>}
                {alerts.map((alert) => (
                  <div key={alert.id} className="flex items-start justify-between gap-3 rounded-lg border border-destructive/30 bg-destructive/[0.05] p-3">
                    <div className="min-w-0">
                      <p className="text-sm font-medium">{alert.message}</p>
                      <p className="mt-0.5 text-xs text-muted-foreground">
                        {formatWhen(alert.lastSeen)}, seen {alert.occurrences} time{alert.occurrences === 1 ? "" : "s"}
                        {alert.isDemo ? ", demonstration" : ""}
                      </p>
                    </div>
                    <Button variant="outline" size="sm" disabled={acknowledge.isPending} onClick={() => acknowledge.mutate(alert.id)}>
                      Acknowledge
                    </Button>
                  </div>
                ))}
              </div>
            </Panel>
          </div>

          <Panel>
            <PanelHeader title="Latest security activity" actions={<Button variant="outline" size="sm" onClick={() => onOpen("audit")}>Full audit trail</Button>} />
            <div className="p-5">
              {recentEvents.length ? (
                <EventTimeline events={recentEvents} />
              ) : (
                <EmptyState icon={ShieldCheck} title="Nothing recorded yet" description="Approve an issuer, or run the live demonstration to see the system work." action={<Button onClick={() => onOpen("demo")}>Open the demonstration</Button>} />
              )}
            </div>
          </Panel>
        </div>
      )}
    </QueryState>
  );
}
