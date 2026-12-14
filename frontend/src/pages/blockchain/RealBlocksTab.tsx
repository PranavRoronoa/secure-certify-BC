import { Fragment, FormEvent, useState } from "react";
import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowRight, Link2, RefreshCw, Unlink2 } from "lucide-react";
import { blockchainDemoApi, type Change, type RealBlock } from "@/lib/blockchainDemoApi";
import { KV, KVList, LoadingState, Panel, PanelHeader, TermHint } from "@/components/PageParts";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import { Check, Failure, Hash, SourceTag, btc, when } from "./shared";

const BlockCard = ({ block, selected, onSelect }: { block: RealBlock; selected: boolean; onSelect: () => void }) => (
  <button
    type="button"
    onClick={onSelect}
    aria-pressed={selected}
    className={cn("sheet-surface w-full min-w-0 space-y-2 p-4 text-left transition-shadow lg:min-w-[10.5rem] lg:flex-1", selected && "ring-2 ring-primary")}
  >
    <span className="flex flex-wrap items-baseline justify-between gap-x-2">
      <span className="text-lg font-extrabold tabular-nums">Block {block.height}</span>
      <span className="field-label">{block.txCount.toLocaleString()} transactions</span>
    </span>
    <span className="field-label block">{when(block.timestamp)}</span>
    <span className="block">
      <span className="field-label block">Previous block hash</span>
      <Hash value={block.previousHash} short className="text-xs" />
    </span>
    <span className="block">
      <span className="field-label block">This block’s hash</span>
      <Hash value={block.hash} short className="text-xs font-bold text-primary" />
    </span>
    <span className="field-label block">
      {block.hashMatches && block.meetsTarget ? "Hash and proof of work verified" : "Failed verification"}
    </span>
  </button>
);

const Link = ({ ok }: { ok: boolean }) => (
  <div className={cn("flex shrink-0 items-center justify-center gap-1 py-1 lg:flex-col lg:px-1", ok ? "text-success" : "text-destructive")}>
    {ok ? <Link2 className="h-4 w-4" aria-hidden="true" /> : <Unlink2 className="h-4 w-4" aria-hidden="true" />}
    <ArrowRight className="hidden h-4 w-4 lg:block" aria-hidden="true" />
    <ArrowDown className="h-4 w-4 lg:hidden" aria-hidden="true" />
    <span className="text-xs font-semibold">{ok ? "linked" : "broken"}</span>
  </div>
);

function WhatIfPanel({ height }: { height: number }) {
  const run = useMutation({ mutationFn: (change: Change) => blockchainDemoApi.whatIf(height, change) });
  const result = run.data;
  return (
    <Panel>
      <PanelHeader title="Try to alter this real block" description="The server changes its own copy in memory. Bitcoin is not touched." />
      <div className="space-y-4 p-5">
        <div className="flex flex-wrap gap-2">
          <Button size="sm" variant="outline" disabled={run.isPending} onClick={() => run.mutate("transaction")}>Change a transaction</Button>
          <Button size="sm" variant="outline" disabled={run.isPending} onClick={() => run.mutate("timestamp")}>Change the block time</Button>
        </div>
        {run.error && <Failure error={run.error} />}
        {result && (
          <div className="space-y-3">
            <p className="text-sm font-semibold">{result.summary}</p>
            {result.transaction && (
              <KVList>
                <KV label="ID before" mono>{result.transaction.before}</KV>
                <KV label="ID after" mono><span className="text-destructive">{result.transaction.after}</span></KV>
                <KV label="Merkle root before" mono>{result.original.merkleRoot}</KV>
                <KV label="Merkle root after" mono><span className="text-destructive">{result.merkleRoot}</span></KV>
              </KVList>
            )}
            <KVList>
              <KV label="Original block hash"><Hash value={result.original.hash} /></KV>
              <KV label="Altered block hash"><Hash value={result.altered.hash} className="text-destructive" /></KV>
            </KVList>
            <ul className="space-y-1.5">
              <Check ok={result.altered.meetsTarget}>
                Proof of work: the original hash starts with {result.originalLeadingZeros} zeros, the altered one with {result.altered.leadingZeros}.
              </Check>
              <Check ok={result.linkHolds}>The next block still records the original hash, so the altered block no longer links to it.</Check>
            </ul>
          </div>
        )}
      </div>
    </Panel>
  );
}

function SignaturePanel({ height }: { height: number }) {
  const run = useMutation({ mutationFn: (tamper: boolean) => blockchainDemoApi.signature(height, tamper) });
  const result = run.data;
  return (
    <Panel>
      <PanelHeader title="Check a real digital signature" description="One transaction from this block, signed by whoever held the coins." />
      <div className="space-y-4 p-5">
        <div className="flex flex-wrap gap-2">
          <Button size="sm" disabled={run.isPending} onClick={() => run.mutate(false)}>Verify the signature</Button>
          <Button size="sm" variant="outline" disabled={run.isPending} onClick={() => run.mutate(true)}>Change the amount by 1 satoshi</Button>
        </div>
        {run.error && <Failure error={run.error} />}
        {result && "reason" in result && <p className="text-sm">{result.reason}</p>}
        {result?.available && (
          <div className="space-y-3">
            {result.change && (
              <p className="text-sm font-semibold text-destructive">
                {result.change.field} changed from {result.change.before.toLocaleString()} to {result.change.after.toLocaleString()} satoshis.
              </p>
            )}
            <ul className="space-y-1.5">
              <Check ok={result.signatureValid}>{result.algorithm} signature matches the transaction and the sender’s public key.</Check>
              <Check ok={result.keyMatchesOwner}>That public key is the one the coins were locked to.</Check>
              <Check ok={result.txidMatches}>Recomputed transaction ID equals the published ID.</Check>
              <Check ok={result.inBlock && result.blockMerkleMatches}>The transaction is in this block’s Merkle tree.</Check>
            </ul>
            <KVList>
              <KV label="Transaction ID" mono>{result.txid}</KV>
              <KV label="Sender address" mono>{result.spender}</KV>
              <KV label="Amount spent" mono>{btc(result.amountSats)}</KV>
              <KV label="Public key" mono>{result.publicKey}</KV>
              <KV label="Signature" mono>{result.signature}</KV>
            </KVList>
          </div>
        )}
      </div>
    </Panel>
  );
}

function BlockInspector({ height }: { height: number }) {
  const query = useQuery({ queryKey: ["blockchain-demo", "block", height], queryFn: () => blockchainDemoApi.block(height), retry: 1 });
  if (query.error) return <Failure error={query.error} onRetry={() => query.refetch()} />;
  if (!query.data) return <LoadingState label={`Reading block ${height} and recomputing its hashes…`} />;
  const { block, merkle, transactions, headerHex } = query.data;

  return (
    <div className="space-y-5">
      <Panel>
        <PanelHeader title={`Block ${block.height} in detail`} description={`${block.txCount.toLocaleString()} transactions, ${(block.size / 1e6).toFixed(2)} MB`} />
        <div className="p-5">
          <ul className="mb-4 space-y-1.5">
            <Check ok={block.hashMatches}>SHA-256, applied twice to the 80-byte header, gives the published block hash.</Check>
            <Check ok={block.meetsTarget}>The hash is below the network’s target, which is the miner’s proof of work.</Check>
            <Check ok={merkle.matches}>The Merkle root rebuilt from all {merkle.transactionCount.toLocaleString()} transaction IDs equals the one in the header.</Check>
          </ul>
          <KVList>
            <KV label="Block hash"><Hash value={block.hash} /></KV>
            <KV label="Previous hash"><Hash value={block.previousHash} /></KV>
            <KV label="Merkle root" mono>{block.merkleRoot}</KV>
            <KV label="Timestamp">{when(block.timestamp)}</KV>
            <KV label="Nonce" mono>{block.nonce}</KV>
            <KV label="Difficulty" mono>{Math.round(block.difficulty).toLocaleString()}</KV>
            <KV label="Target"><Hash value={block.target} /></KV>
            <KV label="Raw header" mono>{headerHex}</KV>
          </KVList>
        </div>
      </Panel>

      <Panel>
        <PanelHeader title="Ledger records" description="The first transactions in this block. IDs are covered by the Merkle check above; amounts are as the source reports them." />
        <ul className="divide-y divide-border">
          {transactions.map((tx) => (
            <li key={tx.txid} className="space-y-1 px-5 py-3 text-sm">
              <p className="hash break-all">{tx.txid}</p>
              <p className="field-label">
                {tx.coinbase ? "New coins paid to the miner" : `${tx.inputs} input${tx.inputs === 1 ? "" : "s"}`} · {tx.outputs} output{tx.outputs === 1 ? "" : "s"} · {btc(tx.totalSats)}
                {!tx.coinbase && ` · fee ${tx.feeSats.toLocaleString()} satoshis`}
              </p>
              {tx.recipients[0] && <p className="field-label break-all">To {tx.recipients[0].address} ({btc(tx.recipients[0].sats)})</p>}
            </li>
          ))}
        </ul>
      </Panel>

      <div className="grid items-start gap-5 xl:grid-cols-2">
        <WhatIfPanel height={height} />
        <SignaturePanel height={height} />
      </div>
    </div>
  );
}

export default function RealBlocksTab() {
  const [end, setEnd] = useState<number | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [wanted, setWanted] = useState("");
  const query = useQuery({
    queryKey: ["blockchain-demo", "chain", end],
    queryFn: () => blockchainDemoApi.chain(end),
    placeholderData: keepPreviousData,
    retry: 1,
  });
  const data = query.data;
  const newest = data?.blocks[data.blocks.length - 1]?.height;
  const current = data?.blocks.some((b) => b.height === selected) ? selected! : newest;

  const jump = (event: FormEvent) => {
    event.preventDefault();
    if (!/^\d+$/.test(wanted)) return;
    setEnd(Number(wanted));
    setSelected(Number(wanted));
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 md:flex-row md:items-end md:justify-between">
        <div className="space-y-1.5">
          <SourceTag source="real" />
          {data && (
            <p className="field-label">
              From {data.sources.join(", ")}, fetched {when(data.fetchedAt)}. Latest block: {data.tipHeight.toLocaleString()}.
            </p>
          )}
          {data?.stale && <p className="text-sm font-semibold text-warning">The source cannot be reached. These are real blocks fetched earlier.</p>}
        </div>
        <div className="flex flex-wrap gap-2">
          <form onSubmit={jump} className="flex gap-2">
            <Input inputMode="numeric" value={wanted} onChange={(e) => setWanted(e.target.value.trim())} placeholder="Block number" aria-label="Block number" className="h-9 w-36" />
            <Button type="submit" size="sm" variant="outline">Go</Button>
          </form>
          <Button size="sm" variant="outline" disabled={query.isFetching} onClick={() => { setEnd(null); setSelected(null); query.refetch(); }}>
            <RefreshCw className={cn("h-4 w-4", query.isFetching && "animate-spin")} aria-hidden="true" /> Latest blocks
          </Button>
        </div>
      </div>

      {query.error && <Failure error={query.error} onRetry={() => query.refetch()} />}
      {!data && !query.error && <LoadingState label="Fetching real Bitcoin blocks…" />}
      {data && (
        <>
          <div className="flex flex-col lg:flex-row lg:items-stretch lg:overflow-x-auto lg:pb-2 lg:pt-1 lg:px-1">
            {data.blocks.map((block, i) => (
              <Fragment key={block.hash}>
                {i > 0 && <Link ok={block.linkMatches === true} />}
                <BlockCard block={block} selected={block.height === current} onSelect={() => setSelected(block.height)} />
              </Fragment>
            ))}
          </div>
          <TermHint>
            Each block stores the hash of the block before it. Compare “Previous block hash” on one card with “This block’s hash” on the card before. Select a block to inspect it.
          </TermHint>
          {current !== undefined && <BlockInspector key={current} height={current} />}
        </>
      )}
    </div>
  );
}
