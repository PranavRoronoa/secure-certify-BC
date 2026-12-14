import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import { blockchainDemoApi } from "@/lib/blockchainDemoApi";
import { useAuth } from "@/contexts/AuthContext";
import { KV, KVList, LoadingState, Panel, PanelHeader, TermHint } from "@/components/PageParts";
import { Button } from "@/components/ui/button";
import { Failure, SourceTag } from "./shared";

const STEPS: [string, string][] = [
  ["Fingerprint", "The server calculates the SHA-256 hash of the certificate file when it is issued."],
  ["Sign", "The approved issuer’s ML-DSA key signs that fingerprint."],
  ["Record", "Only the fingerprint, signature digest and key fingerprint go to the smart contract. No file and no student details are put on the chain."],
  ["Verify", "A presented file is hashed again and compared with the signature and the chain record. One changed byte fails."],
];

export default function ApplicationTab() {
  const { userRole } = useAuth();
  const query = useQuery({ queryKey: ["blockchain-demo", "application"], queryFn: blockchainDemoApi.application });
  const chain = query.data;

  return (
    <div className="space-y-5">
      <SourceTag source="application" />

      <ol className="grid gap-4 md:grid-cols-2">
        {STEPS.map(([title, body], i) => (
          <li key={title} className="sheet-surface p-5">
            <h3 className="text-base font-bold">{i + 1}. {title}</h3>
            <p className="mt-1.5 text-sm leading-relaxed text-muted-foreground">{body}</p>
          </li>
        ))}
      </ol>

      <Panel>
        <PanelHeader title="This application’s chain right now" />
        <div className="p-5">
          {query.error && <Failure error={query.error} onRetry={() => query.refetch()} />}
          {!chain && !query.error && <LoadingState />}
          {chain && (
            <KVList>
              <KV label="Status">{chain.ready ? "Connected, contract deployed" : "Not running or not deployed"}</KV>
              <KV label="Network">{chain.network}{chain.developmentChain && " (development chain on this computer)"}</KV>
              <KV label="Latest block" mono>{chain.latestBlock ?? "—"}</KV>
              <KV label="Contract" mono>{chain.contractAddress ?? "—"}</KV>
              <KV label="Records on chain" mono>{chain.records ?? "—"}</KV>
            </KVList>
          )}
          <TermHint className="mt-3">
            This is an Ethereum-compatible chain used for development, not Bitcoin or the public Ethereum network. It is held in memory on one computer, so it shows how the protection works without giving the independence a shared network would.
          </TermHint>
          <div className="mt-4 flex flex-wrap gap-2">
            {userRole === "student_admin" && (
              <Button asChild size="sm"><Link to="/dashboard/security?tab=demo">Test a real certificate check in the Security center</Link></Button>
            )}
            <Button asChild size="sm" variant="outline"><Link to={userRole === "certificate_provider" ? "/provider/verification" : "/dashboard/verify"}>Verify a certificate</Link></Button>
          </div>
        </div>
      </Panel>
    </div>
  );
}
