import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { securityApi, type Issuer } from "@/lib/securityApi";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { ConfirmDialog, type Confirmation } from "@/components/ConfirmDialog";
import { EmptyState, HashChip, KV, KVList, Panel, PanelHeader } from "@/components/PageParts";
import { EventTimeline, QueryState, formatWhen } from "./shared";

const TRUST = {
  trusted: { label: "Trusted issuer", variant: "success" },
  revoked: { label: "No usable key", variant: "destructive" },
  not_approved: { label: "Not approved", variant: "outline" },
} as const;

export default function PqcTab({ includeDemo }: { includeDemo: boolean }) {
  const { toast } = useToast();
  const client = useQueryClient();
  const query = useQuery({ queryKey: ["security", "pqc", includeDemo], queryFn: () => securityApi.pqc(includeDemo) });
  const action = useMutation({
    mutationFn: (run: () => Promise<unknown>) => run(),
    onError: (error: Error) => toast({ variant: "destructive", title: "That did not work", description: error.message }),
    onSettled: () => client.invalidateQueries({ queryKey: ["security"] }),
  });

  const [confirmation, setConfirmation] = useState<Confirmation | null>(null);

  const approve = (issuer: Issuer) =>
    setConfirmation({
      title: `Trust ${issuer.name} to sign documents?`,
      description: "A signing key will be created for them.",
      confirmLabel: "Approve issuer",
      onConfirm: () => action.mutate(() => securityApi.approveIssuer(issuer.userId)),
    });
  const rotate = (issuer: Issuer) =>
    setConfirmation({
      title: `Create a new signing key for ${issuer.name}?`,
      description: "Documents signed with the old key stay valid.",
      confirmLabel: "Rotate key",
      onConfirm: () => action.mutate(() => securityApi.rotateKey(issuer.userId)),
    });
  const revoke = (issuer: Issuer, keyId: string) =>
    setConfirmation({
      title: `Revoke this key of ${issuer.name}?`,
      description: "Every document it signed will stop being trusted. This cannot be undone.",
      confirmLabel: "Revoke key",
      destructive: true,
      reasonLabel: "Reason",
      onConfirm: (reason) => action.mutate(() => securityApi.revokeKey(keyId, reason)),
    });

  return (
    <QueryState query={query}>
      {({ algorithms, keyVault, issuers, signatureHistory }) => (
        <div className="space-y-6">
          <Panel>
            <PanelHeader title="Active cryptography" description="Signing proves who issued a document. Hashing shows whether it changed. Neither hides its contents." />
            <KVList className="px-5">
              {(["signature", "hash", "keyEstablishment", "atRest"] as const).map((use) => (
                <KV key={use} label={{ signature: "Signatures", hash: "Fingerprints", keyEstablishment: "Key establishment", atRest: "Key storage" }[use]}>
                  <span className="font-medium">{algorithms[use].name}</span> <span className="text-muted-foreground">({algorithms[use].standard})</span>
                  <p className="text-muted-foreground">{algorithms[use].purpose}</p>
                </KV>
              ))}
              <KV label="Offline recovery">
                <Badge variant={keyVault.recovery.enabled ? "success" : "outline"}>{keyVault.recovery.enabled ? "Enabled" : "Not configured"}</Badge>
                {keyVault.recovery.fingerprint && <div className="mt-1.5"><HashChip value={keyVault.recovery.fingerprint} short label="recovery key fingerprint" /></div>}
              </KV>
            </KVList>
          </Panel>

          <Panel>
            <PanelHeader title="Issuers and keys" description="A provider’s signature is only trusted after you approve them. Private keys never leave the server." />
            <div className="divide-y divide-border">
              {issuers.length === 0 && <div className="p-5"><EmptyState icon={KeyRound} title="No certificate providers yet" description="Provider accounts appear here once they register." /></div>}
              {issuers.map((issuer) => (
                <div key={issuer.userId} className="space-y-3 p-5">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <p className="font-medium">{issuer.name}</p>
                      <p className="font-mono text-xs text-muted-foreground">{issuer.userCode}</p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant={TRUST[issuer.trust].variant}>{TRUST[issuer.trust].label}</Badge>
                      {!issuer.isDemo && issuer.trust !== "trusted" && (
                        <Button size="sm" disabled={action.isPending} onClick={() => approve(issuer)}>Approve issuer</Button>
                      )}
                      {!issuer.isDemo && issuer.trust === "trusted" && (
                        <Button size="sm" variant="outline" disabled={action.isPending} onClick={() => rotate(issuer)}>Rotate key</Button>
                      )}
                    </div>
                  </div>
                  {issuer.keys.map((key) => (
                    <div key={key.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 rounded-lg border border-border bg-muted/30 p-3 text-xs">
                      <span className="font-medium">Version {key.version}</span>
                      <Badge variant={key.status === "active" ? "success" : key.status === "revoked" ? "destructive" : "outline"}>{key.status}</Badge>
                      <span>{key.algorithm}</span>
                      <HashChip value={key.fingerprint} short label="key fingerprint" />
                      <HashChip value={key.publicKey} short label="public key" />
                      <span className="text-muted-foreground">{formatWhen(key.createdAt)}</span>
                      {key.revokedReason && <span className="text-destructive">{key.revokedReason}</span>}
                      {key.status !== "revoked" && (
                        <Button size="sm" variant="ghost" className="ml-auto text-destructive" disabled={action.isPending} onClick={() => revoke(issuer, key.id)}>Revoke</Button>
                      )}
                    </div>
                  ))}
                </div>
              ))}
            </div>
          </Panel>

          <Panel>
            <PanelHeader title="Signature history" description="Signing and signature checks, including failed attempts." />
            <div className="p-5">
              {signatureHistory.length ? <EventTimeline events={signatureHistory} /> : <p className="text-sm text-muted-foreground">No signatures yet.</p>}
            </div>
          </Panel>
          <ConfirmDialog request={confirmation} onClose={() => setConfirmation(null)} />
        </div>
      )}
    </QueryState>
  );
}
