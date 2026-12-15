import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { securityApi } from "@/lib/securityApi";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { HashChip, SoftSection, TermHint } from "@/components/PageParts";
import { ChainBadge, QueryState, formatWhen } from "@/pages/security/shared";

/** The issuing provider's view of a certificate's signature, with the way to create it. */
export default function SignaturePanel({ certificateId }: { certificateId: string }) {
  const { toast } = useToast();
  const client = useQueryClient();
  const query = useQuery({ queryKey: ["security", "document", certificateId], queryFn: () => securityApi.document(certificateId) });
  const action = useMutation({
    mutationFn: (kind: "sign" | "register") => securityApi[kind](certificateId),
    onError: (error: Error) => toast({ variant: "destructive", title: "That did not work", description: error.message }),
    onSettled: () => client.invalidateQueries({ queryKey: ["security"] }),
  });

  return (
    <SoftSection className="lg:col-span-2">
      <h2 className="mb-3 flex items-center gap-2 text-lg font-bold">
        <KeyRound className="h-5 w-5 text-primary" aria-hidden="true" /> Quantum-resistant signature
      </h2>
      <QueryState query={query}>
        {({ attestation, issuerApproved }) =>
          attestation ? (
            <div className="space-y-3 text-sm">
              <p>
                Signed with {attestation.algorithm} by {attestation.issuer} (key version {attestation.keyVersion}) on {formatWhen(attestation.signedAt)}.
              </p>
              <div className="flex flex-wrap items-center gap-2">
                <ChainBadge status={attestation.chain.status} />
                {attestation.chain.txHash && <HashChip value={attestation.chain.txHash} short label="transaction ID" />}
                {attestation.chain.status !== "CONFIRMED" && (
                  <Button size="sm" variant="outline" disabled={action.isPending} onClick={() => action.mutate("register")}>Retry registration</Button>
                )}
              </div>
              {attestation.chain.error && <p className="text-destructive">{attestation.chain.error}</p>}
            </div>
          ) : (
            <div className="space-y-3">
              <p className="text-sm">
                {issuerApproved
                  ? "This certificate has not been signed yet."
                  : "The coordinator has not approved your account as a signing issuer yet."}
              </p>
              <Button size="sm" disabled={!issuerApproved || action.isPending} onClick={() => action.mutate("sign")}>
                {action.isPending ? "Signing and registering…" : "Sign and register"}
              </Button>
            </div>
          )
        }
      </QueryState>
      <TermHint className="mt-3">Signs the file’s fingerprint and records it on the blockchain. The certificate itself stays off chain. This record is separate from the ledger anchor.</TermHint>
    </SoftSection>
  );
}
