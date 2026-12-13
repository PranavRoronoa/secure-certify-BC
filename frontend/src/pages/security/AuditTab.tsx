import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { securityApi } from "@/lib/securityApi";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useToast } from "@/hooks/use-toast";
import { Panel, PanelHeader } from "@/components/PageParts";
import { ACTION_LABELS, EventTimeline, Pager, QueryState } from "./shared";

export default function AuditTab({ includeDemo }: { includeDemo: boolean }) {
  const { toast } = useToast();
  const [page, setPage] = useState(1);
  const [q, setQ] = useState("");
  const [action, setAction] = useState("");
  const [failedOnly, setFailedOnly] = useState(false);
  const query = useQuery({
    queryKey: ["security", "audit", page, q, action, failedOnly, includeDemo],
    queryFn: () => securityApi.audit({ page, q, action, failedOnly, includeDemo }),
  });
  const integrity = useMutation({
    mutationFn: securityApi.auditIntegrity,
    onError: (error: Error) => toast({ variant: "destructive", title: "Could not check the trail", description: error.message }),
  });
  const filtered = <T,>(set: (value: T) => void) => (value: T) => { set(value); setPage(1); };

  return (
    <Panel>
      <PanelHeader
        title="Security audit trail"
        description="Who did what, to which document, with what result. Entries are chained so edits can be detected."
        actions={<Button variant="outline" size="sm" disabled={integrity.isPending} onClick={() => integrity.mutate()}>Check trail integrity</Button>}
      />
      <div className="space-y-4 p-5">
        {integrity.data && (
          <p role="status" className={integrity.data.intact ? "text-sm text-success" : "text-sm text-destructive"}>
            {integrity.data.intact
              ? `Intact: ${integrity.data.checked} entries checked.`
              : `Altered: the chain breaks at entry ${integrity.data.brokenAtSeq}.`}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-3">
          <Input aria-label="Search the audit trail" className="max-w-xs" placeholder="Reference, user code or transaction" value={q} onChange={(e) => filtered(setQ)(e.target.value)} />
          <select
            aria-label="Filter by action"
            className="h-10 rounded-md border border-input bg-card px-3 text-sm"
            value={action}
            onChange={(e) => filtered(setAction)(e.target.value)}
          >
            <option value="">All actions</option>
            {Object.entries(ACTION_LABELS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={failedOnly} onChange={(e) => filtered(setFailedOnly)(e.target.checked)} />
            Failed and suspicious only
          </label>
        </div>
        <QueryState query={query}>
          {({ events, total, perPage }) => (
            <>
              {events.length ? <EventTimeline events={events} /> : <p className="text-sm text-muted-foreground">No entries match.</p>}
              <Pager page={page} perPage={perPage} total={total} onPage={setPage} />
            </>
          )}
        </QueryState>
      </div>
    </Panel>
  );
}
