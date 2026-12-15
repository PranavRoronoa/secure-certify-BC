import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Blocks } from "lucide-react";
import { securityApi, type Attestation } from "@/lib/securityApi";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { EmptyState, HashChip, KV, KVList, LoadingState, Panel, PanelHeader } from "@/components/PageParts";
import { ChainBadge, QueryState, formatWhen } from "./shared";

const Comparison = ({ label, db, chain, same }: { label: string; db: string; chain: string; same: boolean }) => (
  <div className="rounded-lg border border-border p-3">
    <div className="mb-2 flex items-center justify-between gap-2">
      <p className="text-sm font-medium">{label}</p>
      <Badge variant={same ? "success" : "destructive"}>{same ? "Match" : "Different"}</Badge>
    </div>
    <p className="field-label">Application database</p>
    <HashChip value={db} short label={`${label} in database`} />
    <p className="field-label mt-2">Blockchain</p>
    <HashChip value={chain} short label={`${label} on chain`} />
  </div>
);

const RecordDialog = ({ documentRef, onClose }: { documentRef: string | null; onClose: () => void }) => {
  const query = useQuery({
    queryKey: ["security", "record", documentRef],
    queryFn: () => securityApi.chainRecord(documentRef!),
    enabled: Boolean(documentRef),
    retry: false,
  });
  const data = query.data;
  return (
    <Dialog open={Boolean(documentRef)} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-h-[85vh] max-w-2xl overflow-y-auto">
        <DialogHeader>
          <DialogTitle>Record read from the blockchain</DialogTitle>
          <DialogDescription className="font-mono text-xs">{documentRef}</DialogDescription>
        </DialogHeader>
        {query.isLoading && <LoadingState label="Reading the chain" />}
        {query.error && <p role="alert" className="text-sm text-destructive">{(query.error as Error).message}</p>}
        {data && !data.onChain && <p className="text-sm text-destructive">The blockchain has no record for this document.</p>}
        {data?.onChain && data.matches && (
          <div className="space-y-3">
            <Comparison label="Document fingerprint" db={data.expected.sha256} chain={data.onChain.documentHash} same={data.matches.documentHash} />
            <Comparison label="Signature digest" db={data.expected.signatureDigest} chain={data.onChain.signatureDigest} same={data.matches.signature} />
            <Comparison label="Issuer key fingerprint" db={data.expected.keyFingerprint} chain={data.onChain.keyFingerprint} same={data.matches.issuerKey} />
            <p className="text-xs text-muted-foreground">
              Registered {formatWhen(data.onChain.registeredAt)} in block {data.onChain.blockNumber}. Only fingerprints are stored on chain, never the document or personal details.
            </p>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
};

const Transaction = ({ tx, onInspect }: { tx: Attestation; onInspect: () => void }) => (
  <li className="space-y-2 p-5">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <p className="font-medium">
        {tx.title} {tx.isDemo && <Badge variant="outline">Demo</Badge>}
      </p>
      <div className="flex items-center gap-2">
        <ChainBadge status={tx.chain.status} />
        <Button size="sm" variant="outline" onClick={onInspect}>Inspect</Button>
      </div>
    </div>
    <p className="text-xs text-muted-foreground">
      <span className="font-mono">{tx.documentRef}</span>
      {tx.chain.blockNumber != null && `, block ${tx.chain.blockNumber}`}
      {`, ${formatWhen(tx.chain.blockTimestamp ?? tx.chain.submittedAt)}`}
    </p>
    {tx.chain.txHash && (
      <p className="flex flex-wrap items-center gap-2 text-xs">
        <span className="text-muted-foreground">Transaction ID</span>
        <HashChip value={tx.chain.txHash} short label="transaction ID" />
      </p>
    )}
    {tx.chain.error && <p className="text-xs text-destructive">{tx.chain.error}</p>}
  </li>
);

export default function BlockchainTab({ includeDemo }: { includeDemo: boolean }) {
  const [inspect, setInspect] = useState<string | null>(null);
  const query = useQuery({
    queryKey: ["security", "blockchain", includeDemo],
    queryFn: () => securityApi.blockchain(includeDemo),
    refetchInterval: 15000,
  });
  return (
    <QueryState query={query}>
      {({ network, transactions }) => (
        <div className="space-y-6">
          <Panel>
            <PanelHeader title="Network status" description="A permanent, ordered record that the application cannot quietly edit." />
            <KVList className="px-5">
              <KV label="Connection">
                <Badge variant={network.ready ? "success" : "destructive"}>{network.ready ? "Ready" : network.reachable ? "Reachable, not ready" : "Unreachable"}</Badge>
                {network.message && <p className="mt-1 text-muted-foreground">{network.message}</p>}
              </KV>
              <KV label="Network">
                {network.developmentChain ? "Local development chain (history is lost when it restarts)" : network.network}
                {network.chainId != null && `, chain ${network.chainId}`}
              </KV>
              {network.latestBlock != null && <KV label="Latest block" mono>{network.latestBlock}</KV>}
              {network.totalOnChain != null && <KV label="Records on chain" mono>{network.totalOnChain}</KV>}
              {network.contractAddress && <KV label="Registry contract"><HashChip value={network.contractAddress} short label="contract address" /></KV>}
            </KVList>
          </Panel>
          <Panel>
            <PanelHeader title="Latest transactions" description="Select Inspect to read the record straight from the chain." />
            {transactions.length ? (
              <ul className="divide-y divide-border">
                {transactions.map((tx) => <Transaction key={tx.documentRef} tx={tx} onInspect={() => setInspect(tx.documentRef)} />)}
              </ul>
            ) : (
              <div className="p-5"><EmptyState icon={Blocks} title="No transactions yet" description="They appear when documents are signed and registered." /></div>
            )}
          </Panel>
          <RecordDialog documentRef={inspect} onClose={() => setInspect(null)} />
        </div>
      )}
    </QueryState>
  );
}
