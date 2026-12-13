import { ReactNode, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download } from "lucide-react";
import { securityApi, type Attestation, type VerificationResult } from "@/lib/securityApi";
import { Button } from "@/components/ui/button";
import { useToast } from "@/hooks/use-toast";
import { HashChip, KV, KVList, LoadingState, Panel, PanelHeader } from "@/components/PageParts";
import { ChainBadge, FilePick, QueryState, VerificationReport } from "./shared";

const useRun = () => {
  const { toast } = useToast();
  const client = useQueryClient();
  return useMutation<VerificationResult, Error, () => Promise<VerificationResult>>({
    mutationFn: (run) => run(),
    onError: (error) => toast({ variant: "destructive", title: "The test could not run", description: error.message }),
    onSettled: () => client.invalidateQueries({ queryKey: ["security"] }),
  });
};

const Explain = ({ steps }: { steps: string[] }) => (
  <ol className="list-decimal space-y-1 pl-5 text-sm text-muted-foreground">
    {steps.map((step) => <li key={step}>{step}</li>)}
  </ol>
);

const Scenario = ({ title, expect, steps, children, run }: {
  title: string;
  expect: string;
  steps: string[];
  children: ReactNode;
  run: ReturnType<typeof useRun>;
}) => (
  <Panel>
    <PanelHeader title={title} description={`Expected outcome: ${expect}`} />
    <div className="space-y-4 p-5">
      <Explain steps={steps} />
      {children}
      {run.isPending && <LoadingState label="Running real checks" />}
      {run.data && !run.isPending && <VerificationReport result={run.data} />}
    </div>
  </Panel>
);

function UploadScenario({ doc, variant }: { doc: Attestation; variant: "original" | "tampered" }) {
  const { toast } = useToast();
  const [file, setFile] = useState<File | null>(null);
  const run = useRun();
  const original = variant === "original";
  return (
    <Scenario
      run={run}
      title={original ? "Test 1: authentic document" : "Test 2: modified document"}
      expect={original ? "Authentic" : "Tampered, with a security alert"}
      steps={original
        ? [
            "Download the registered test document.",
            "Upload it here without changing it.",
            "The server calculates its SHA-256 fingerprint, verifies the ML-DSA signature and reads the blockchain record.",
          ]
        : [
            "Download the copy whose grade was changed from B to A (one byte), or edit the original yourself.",
            "Upload the modified file.",
            "The new fingerprint differs, so the original signature no longer verifies and the blockchain record does not match.",
          ]}
    >
      <Button
        variant="outline"
        onClick={() => securityApi.downloadDemo(doc.documentRef, variant).catch((e: Error) => toast({ variant: "destructive", title: "Download failed", description: e.message }))}
      >
        <Download className="h-4 w-4" aria-hidden="true" />
        {original ? "Download original" : "Download modified copy"}
      </Button>
      <FilePick id={`demo-${variant}`} label="File to verify" onFile={setFile} />
      <Button disabled={!file || run.isPending} onClick={() => run.mutate(() => securityApi.demoVerify(doc.documentRef, file!))}>
        Run test
      </Button>
    </Scenario>
  );
}

function SignatureScenario({ doc }: { doc: Attestation }) {
  const run = useRun();
  return (
    <Scenario
      run={run}
      title="Test 3: invalid digital signature"
      expect="Invalid signature, with a recorded security event"
      steps={[
        "The genuine document is checked against a signature that should be rejected.",
        "Either flip one bit of the real signature, or sign with a key that is not in the trust registry.",
        "ML-DSA verification fails with the issuer’s registered public key. The stored signature is not modified.",
      ]}
    >
      <div className="flex flex-wrap gap-2">
        <Button disabled={run.isPending} onClick={() => run.mutate(() => securityApi.demoInvalidSignature(doc.documentRef, "altered"))}>
          Alter the signature
        </Button>
        <Button variant="outline" disabled={run.isPending} onClick={() => run.mutate(() => securityApi.demoInvalidSignature(doc.documentRef, "foreign-key"))}>
          Use an unregistered key
        </Button>
      </div>
    </Scenario>
  );
}

export default function DemoTab() {
  const { toast } = useToast();
  const client = useQueryClient();
  const documents = useQuery({ queryKey: ["security", "demo"], queryFn: securityApi.demoDocuments });
  const create = useMutation({
    mutationFn: securityApi.createDemo,
    onError: (error: Error) => toast({ variant: "destructive", title: "Could not create the test document", description: error.message }),
    onSettled: () => client.invalidateQueries({ queryKey: ["security"] }),
  });

  return (
    <QueryState query={documents}>
      {([doc]) => (
        <div className="space-y-6">
          <Panel>
            <PanelHeader
              title="First, prepare a test document"
              description="A generated test PDF is signed by a separate demonstration issuer and registered on the development blockchain. No real certificate is touched."
              actions={
                <Button disabled={create.isPending} onClick={() => create.mutate()}>
                  {create.isPending ? "Signing and registering…" : doc ? "Create a fresh one" : "Create test document"}
                </Button>
              }
            />
            {doc && (
              <KVList className="px-5">
                <KV label="Reference" mono>{doc.documentRef}</KV>
                <KV label="Fingerprint"><HashChip value={doc.sha256} short label="SHA-256" /></KV>
                <KV label="Signature">{doc.algorithm}, {doc.signatureBytes} bytes, {doc.issuer}</KV>
                <KV label="Blockchain">
                  <ChainBadge status={doc.chain.status} />
                  {doc.chain.txHash && <div className="mt-1.5"><HashChip value={doc.chain.txHash} short label="transaction ID" /></div>}
                  {doc.chain.error && <p className="mt-1 text-destructive">{doc.chain.error}</p>}
                </KV>
              </KVList>
            )}
          </Panel>
          {doc && (
            <div key={doc.documentRef} className="space-y-6">
              <UploadScenario doc={doc} variant="original" />
              <UploadScenario doc={doc} variant="tampered" />
              <SignatureScenario doc={doc} />
            </div>
          )}
        </div>
      )}
    </QueryState>
  );
}
