import { FormEvent, useEffect, useState } from "react";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ArrowDown, RotateCcw } from "lucide-react";
import { blockchainDemoApi, type Edits, type SampleBlock, type SampleField } from "@/lib/blockchainDemoApi";
import { LoadingState, Panel, PanelHeader, TermHint } from "@/components/PageParts";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { cn } from "@/lib/utils";
import { Check, Failure, Hash, SourceTag } from "./shared";

const FIELDS: [SampleField, string][] = [["student", "Student"], ["certificate", "Certificate"], ["grade", "Grade"]];

const STATUS = {
  valid: { word: "Valid", border: "border-success/40", text: "text-success" },
  invalid: { word: "Invalid", border: "border-destructive", text: "text-destructive" },
  untrusted: { word: "Cannot be trusted: an earlier block is broken", border: "border-warning", text: "text-warning" },
};

function SampleCard({ block, busy, onApply, onRemine }: {
  block: SampleBlock;
  busy: boolean;
  onApply: (record: Record<SampleField, string>) => void;
  onRemine: () => void;
}) {
  const [draft, setDraft] = useState(block.record);
  useEffect(() => setDraft(block.record), [block.record.student, block.record.certificate, block.record.grade]); // eslint-disable-line react-hooks/exhaustive-deps
  const changed = FIELDS.some(([f]) => draft[f] !== block.record[f]);
  const status = STATUS[block.status];
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (changed) onApply(draft);
  };

  return (
    <section className={cn("sheet-surface border-2 p-4 sm:p-5", status.border)} aria-label={`Sample block ${block.index + 1}`}>
      <div className="mb-3 flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-lg font-extrabold">Sample block {block.index + 1}</h3>
        <p className={cn("text-sm font-bold", status.text)} role="status">{status.word}</p>
      </div>
      <form onSubmit={submit} className="grid gap-3 md:grid-cols-[1fr_1.4fr_5rem_auto] md:items-end">
        {FIELDS.map(([field, label]) => (
          <div key={field} className="space-y-1">
            <Label htmlFor={`b${block.index}-${field}`}>{label}</Label>
            <Input id={`b${block.index}-${field}`} maxLength={60} value={draft[field]} onChange={(e) => setDraft({ ...draft, [field]: e.target.value })} />
          </div>
        ))}
        <Button type="submit" size="sm" disabled={!changed || busy}>Save change</Button>
      </form>

      <div className="mt-4 grid gap-3 text-xs lg:grid-cols-2">
        <div>
          <p className="field-label">Previous hash written in this block</p>
          <Hash value={block.previousHash} className={block.checks.link ? undefined : "text-destructive"} />
        </div>
        <div>
          <p className="field-label">Hash of the previous block as it is now</p>
          <Hash value={block.expectedPrevious} />
        </div>
        <div>
          <p className="field-label">Hash sealed into the chain (nonce {block.nonce})</p>
          <Hash value={block.storedHash} />
        </div>
        <div>
          <p className="field-label">Hash of the contents as they are now</p>
          <Hash value={block.computedHash} className={block.checks.hash ? undefined : "text-destructive"} />
        </div>
      </div>

      <ul className="mt-3 space-y-1">
        <Check ok={block.checks.hash}>Contents match the block’s hash</Check>
        <Check ok={block.checks.link}>Linked to the previous block</Check>
        <Check ok={block.checks.signature}>Record carries the institution’s signature</Check>
      </ul>

      <div className="mt-3 flex flex-wrap items-center gap-3">
        {(!block.checks.hash || !block.checks.link) && (
          <Button size="sm" variant="outline" disabled={busy} onClick={onRemine}>Recalculate (re-mine) this block</Button>
        )}
        {block.attempts !== null && <p className="field-label">Re-mined after {block.attempts.toLocaleString()} attempts.</p>}
      </div>
      <details className="mt-3 text-xs">
        <summary className="cursor-pointer font-semibold">Show the exact text that is hashed</summary>
        <p className="hash mt-1 break-all">{block.hashedText}</p>
      </details>
    </section>
  );
}

export default function TamperTab() {
  const [state, setState] = useState<{ edits: Edits; remined: number[] }>({ edits: {}, remined: [] });
  const query = useQuery({
    queryKey: ["blockchain-demo", "sandbox", state],
    queryFn: () => blockchainDemoApi.sandbox(state.edits, state.remined),
    placeholderData: keepPreviousData,
  });
  const data = query.data;

  // Editing a block throws away later re-mining, so the break is visible again.
  const apply = (index: number, record: Record<SampleField, string>) =>
    setState((s) => ({ edits: { ...s.edits, [index]: record }, remined: s.remined.filter((i) => i < index) }));
  const remine = (index: number) => setState((s) => ({ ...s, remined: [...new Set([...s.remined, index])] }));
  const firstBroken = data?.blocks.find((b) => !b.checks.hash || !b.checks.link)?.index;
  const remineFrom = (index: number) =>
    setState((s) => ({ ...s, remined: [...new Set([...s.remined, ...data!.blocks.slice(index).map((b) => b.index)])] }));

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <SourceTag source="simulation" />
        <Button size="sm" variant="outline" onClick={() => setState({ edits: {}, remined: [] })}>
          <RotateCcw className="h-4 w-4" aria-hidden="true" /> Reset
        </Button>
      </div>

      <Panel>
        <PanelHeader title="Act as the attacker" description="Five fictional certificate records, chained and signed by a sample institution." />
        <ol className="list-decimal space-y-1 py-4 pl-10 pr-5 text-sm">
          <li>Change the grade in block 3 and save. Block 3 and everything after it stop being valid.</li>
          <li>Recalculate block 3. Its hash is consistent again, but block 4 still points to the old one.</li>
          <li>Recalculate all the following blocks. The hashes now agree.</li>
          <li>The chain is still rejected: the signature does not match, and other copies hold a different latest hash.</li>
        </ol>
      </Panel>

      {query.error && <Failure error={query.error} onRetry={() => query.refetch()} />}
      {!data && !query.error && <LoadingState label="Mining the sample chain…" />}
      {data && (
        <>
          <div className={cn("sheet-surface border-2 p-5", data.network.accepted ? "border-success/40" : "border-destructive")} role="status">
            <p className={cn("text-xl font-extrabold", data.network.accepted ? "text-success" : "text-destructive")}>
              {data.network.accepted ? "The chain is valid and the network accepts it" : "The network rejects this copy"}
            </p>
            <div className="mt-2 grid gap-3 text-xs sm:grid-cols-2">
              <div>
                <p className="field-label">Latest hash held by {data.network.honestCopies} honest copies</p>
                <Hash value={data.network.honestTip} />
              </div>
              <div>
                <p className="field-label">Latest hash in your copy</p>
                <Hash value={data.network.yourTip} className={data.network.yourTip === data.network.honestTip ? undefined : "text-destructive"} />
              </div>
            </div>
            {firstBroken !== undefined && (
              <Button size="sm" variant="outline" className="mt-3" disabled={query.isFetching} onClick={() => remineFrom(firstBroken)}>
                Recalculate all blocks from block {firstBroken + 1}
              </Button>
            )}
          </div>

          <div>
            {data.blocks.map((block, i) => (
              <div key={block.index}>
                {i > 0 && (
                  <div className={cn("flex justify-center py-1", block.checks.link ? "text-success" : "text-destructive")}>
                    <ArrowDown className="h-5 w-5" aria-hidden="true" />
                    <span className="ml-1 text-xs font-semibold">{block.checks.link ? "linked" : "broken link"}</span>
                  </div>
                )}
                <SampleCard block={block} busy={query.isFetching} onApply={(record) => apply(block.index, record)} onRemine={() => remine(block.index)} />
              </div>
            ))}
          </div>
          <TermHint>
            This sample mines until a hash starts with {data.difficulty.length} zeros and signs records with {data.signatureAlgorithm}. Bitcoin’s real difficulty is astronomically higher, so redoing its blocks would take more computing power than the rest of the network.
          </TermHint>
        </>
      )}
    </div>
  );
}
