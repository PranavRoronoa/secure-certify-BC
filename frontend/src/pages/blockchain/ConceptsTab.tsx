import { useEffect, useState } from "react";
import { Panel, PanelHeader, TermHint } from "@/components/PageParts";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Hash } from "./shared";

/** Runs in the browser: purely an illustration, nothing relies on it. */
function HashPlayground() {
  const [text, setText] = useState("Sample Student A scored grade B");
  const [hash, setHash] = useState("");
  useEffect(() => {
    let live = true;
    crypto.subtle?.digest("SHA-256", new TextEncoder().encode(text)).then((digest) => {
      if (live) setHash([...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join(""));
    });
    return () => { live = false; };
  }, [text]);

  return (
    <Panel>
      <PanelHeader title="Try hashing" description="Change one letter and watch the whole fingerprint change." />
      <div className="space-y-2 p-5">
        <Label htmlFor="hash-input">Text</Label>
        <Input id="hash-input" value={text} maxLength={200} onChange={(e) => setText(e.target.value)} />
        <p className="field-label">SHA-256</p>
        {hash ? <Hash value={hash} /> : <p className="text-sm">Hashing needs a secure page (https or localhost).</p>}
      </div>
    </Panel>
  );
}

const CONCEPTS: [string, string][] = [
  ["Cryptographic hash", "A fixed-length fingerprint of any data. The same input always gives the same result, any change gives a completely different one, and the data cannot be rebuilt from it."],
  ["Chain of blocks", "Every block stores the previous block’s hash. Altering an old record changes that block’s hash, so the next block no longer matches, and so on to the end."],
  ["Merkle tree", "Transaction IDs are hashed in pairs until one root remains. The root sits in the block header, so changing any single transaction changes the block’s hash."],
  ["Digital signature", "The sender signs with a private key and anyone checks with the public key. It proves who authorised the record and that it is unchanged. Bitcoin uses ECDSA and Schnorr; this application signs certificates with ML-DSA, which is designed to resist quantum computers."],
  ["Verification", "Anyone holding a copy can recompute the hashes, follow the links and check the signatures. Nothing has to be taken on trust from whoever supplied the data."],
  ["Consensus", "Many independent computers must agree on which chain is the real one. Bitcoin uses proof of work: miners spend computation to add a block. Ethereum uses proof of stake: validators put up funds they lose if they cheat. Private chains let named organisations approve blocks."],
];

export default function ConceptsTab() {
  return (
    <div className="space-y-5">
      <div className="grid gap-4 md:grid-cols-2">
        {CONCEPTS.map(([title, body]) => (
          <section key={title} className="sheet-surface p-5">
            <h3 className="text-base font-bold">{title}</h3>
            <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground">{body}</p>
          </section>
        ))}
      </div>

      <HashPlayground />

      <Panel>
        <PanelHeader title="How this protects records from undetected changes" />
        <div className="space-y-3 p-5 text-sm leading-relaxed">
          <p>
            A normal database can be edited by anyone with enough access, leaving no sign. When a record’s hash is also written to a blockchain that the editor does not control, the edited record no longer matches it, and the difference shows on the next check.
          </p>
          <p>
            Blockchain makes tampering <strong>detectable</strong>, not impossible. It also cannot tell whether a record was true when it was first written, which is why the issuer’s signature and approval matter.
          </p>
          <TermHint>
            The protection is only as strong as the chain’s independence. A chain run by one person on one computer can simply be rewritten by that person.
          </TermHint>
        </div>
      </Panel>
    </div>
  );
}
