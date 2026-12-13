import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileSearch } from "lucide-react";
import { securityApi, type DocumentRow } from "@/lib/securityApi";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { useToast } from "@/hooks/use-toast";
import { EmptyState, HashChip, KV, KVList, LoadingState, Panel, PanelHeader } from "@/components/PageParts";
import { cn } from "@/lib/utils";
import { ChainBadge, EventTimeline, FilePick, Pager, QueryState, VerificationReport, formatWhen } from "./shared";

function DocumentPanel({ row }: { row: DocumentRow }) {
  const { toast } = useToast();
  const client = useQueryClient();
  const [file, setFile] = useState<File | null>(null);
  const detail = useQuery({ queryKey: ["security", "document", row.id], queryFn: () => securityApi.document(row.id) });
  const onError = (error: Error) => toast({ variant: "destructive", title: "That did not work", description: error.message });
  const refresh = () => client.invalidateQueries({ queryKey: ["security"] });
  const verify = useMutation({ mutationFn: () => securityApi.verify(row.id, file), onError, onSettled: refresh });
  const protect = useMutation({
    mutationFn: (kind: "sign" | "register") => securityApi[kind](row.id),
    onError,
    onSettled: refresh,
  });

  return (
    <QueryState query={detail}>
      {({ certificate, attestation, issuerApproved, history }) => (
        <div className="space-y-6">
          <Panel>
            <PanelHeader title={certificate.name} description={certificate.registrationNumber ?? undefined} />
            <KVList className="px-5">
              <KV label="Certificate status"><span className="capitalize">{certificate.validity.toLowerCase()}</span></KV>
              {attestation ? (
                <>
                  <KV label="Signed by">{attestation.issuer}, key version {attestation.keyVersion}</KV>
                  <KV label="Signed at">{formatWhen(attestation.signedAt)}</KV>
                  <KV label="Fingerprint"><HashChip value={attestation.sha256} short label="SHA-256" /></KV>
                  <KV label="Blockchain"><ChainBadge status={attestation.chain.status} /></KV>
                  {attestation.chain.txHash && <KV label="Transaction ID"><HashChip value={attestation.chain.txHash} short label="transaction ID" /></KV>}
                  {attestation.contentReview && <KV label="OCR review">{attestation.contentReview} (advisory)</KV>}
                </>
              ) : (
                <KV label="Signature">Not signed yet</KV>
              )}
            </KVList>
            <div className="space-y-4 border-t border-border p-5">
              {!attestation && (
                <>
                  {!issuerApproved && <p className="text-sm text-muted-foreground">Approve the issuing provider on the Post-quantum tab first.</p>}
                  <Button disabled={!issuerApproved || protect.isPending} onClick={() => protect.mutate("sign")}>
                    {protect.isPending ? "Signing and registering…" : "Sign and register"}
                  </Button>
                </>
              )}
              {attestation && (
                <>
                  <FilePick id="verify-file" label="Check a copy you received (optional)" onFile={setFile} />
                  <div className="flex flex-wrap gap-2">
                    <Button disabled={verify.isPending} onClick={() => verify.mutate()}>
                      {verify.isPending ? "Verifying…" : file ? "Verify this copy" : "Verify the stored document"}
                    </Button>
                    <Button variant="outline" disabled={protect.isPending} onClick={() => protect.mutate("register")}>
                      Check or retry registration
                    </Button>
                  </div>
                </>
              )}
            </div>
          </Panel>
          {verify.isPending && <LoadingState label="Running checks" />}
          {verify.data && !verify.isPending && <VerificationReport result={verify.data} />}
          <Panel>
            <PanelHeader title="Verification history" />
            <div className="p-5">
              {history.length ? <EventTimeline events={history} /> : <p className="text-sm text-muted-foreground">No history yet.</p>}
            </div>
          </Panel>
        </div>
      )}
    </QueryState>
  );
}

export default function VerifyTab() {
  const [page, setPage] = useState(1);
  const [q, setQ] = useState("");
  const [selected, setSelected] = useState<DocumentRow | null>(null);
  const list = useQuery({ queryKey: ["security", "documents", page, q], queryFn: () => securityApi.documents(page, q) });

  return (
    <div className="grid gap-6 lg:grid-cols-[22rem_1fr]">
      <Panel className="self-start">
        <PanelHeader title="Select a document" />
        <div className="space-y-3 p-4">
          <Input
            aria-label="Search certificates"
            placeholder="Name, number or Student UID"
            value={q}
            onChange={(e) => { setQ(e.target.value); setPage(1); }}
          />
          <QueryState query={list}>
            {({ rows, total, perPage }) => (
              <>
                {rows.length === 0 && <p className="text-sm text-muted-foreground">No certificates found.</p>}
                <ul className="space-y-1.5">
                  {rows.map((row) => (
                    <li key={row.id}>
                      <button
                        type="button"
                        aria-pressed={selected?.id === row.id}
                        onClick={() => setSelected(row)}
                        className={cn("w-full rounded-lg border border-border p-3 text-left hover:bg-muted", selected?.id === row.id && "border-primary bg-accent")}
                      >
                        <span className="block truncate text-sm font-medium">{row.name}</span>
                        <span className="mt-1 flex items-center justify-between gap-2 text-xs text-muted-foreground">
                          <span className="font-mono">{row.registrationNumber}</span>
                          <Badge variant={row.attestation?.chain.status === "CONFIRMED" ? "success" : "outline"}>
                            {row.attestation ? (row.attestation.chain.status === "CONFIRMED" ? "Protected" : "Signed") : "Unsigned"}
                          </Badge>
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
                <Pager page={page} perPage={perPage} total={total} onPage={setPage} />
              </>
            )}
          </QueryState>
        </div>
      </Panel>
      <div className="min-w-0">
        {selected ? (
          <DocumentPanel key={selected.id} row={selected} />
        ) : (
          <EmptyState icon={FileSearch} title="Choose a document" description="Then check its integrity, signature and blockchain record." />
        )}
      </div>
    </div>
  );
}
