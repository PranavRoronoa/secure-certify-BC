import { ReactNode, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { ChevronDown, Globe, Loader2 } from "lucide-react";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import { format } from "date-fns";
import { getErrorMessage } from "@/lib/errors";
import { publishCertificateToIpfs, IpfsPublishResult } from "@/lib/certificateAccess";

// Collapsed-by-default technical explanation — the IPFS/content-identifier
// wording this panel always carried, just no longer shown ahead of the
// plain-language warning and the publish action.
const AboutIpfs = ({ children }: { children: ReactNode }) => (
  <Collapsible>
    <CollapsibleTrigger asChild>
      <Button
        variant="ghost"
        size="sm"
        className="h-auto w-full justify-between px-2 py-1.5 text-xs font-medium text-muted-foreground [&[data-state=open]>svg]:rotate-180"
      >
        About IPFS
        <ChevronDown className="h-3.5 w-3.5 shrink-0" />
      </Button>
    </CollapsibleTrigger>
    <CollapsibleContent className="space-y-1.5 px-2 pb-1 pt-1.5 text-[11px] text-muted-foreground">
      {children}
    </CollapsibleContent>
  </Collapsible>
);

// --- IPFS publication panel -----------------------------------------------
//
// The body of the "Publish to IPFS" dialog. Rendered inside the existing
// certificate dialog shell in Certificates.tsx, the same way AiAdvisoryPanel
// sits inside the analysis dialog.
//
// Publication is an IRREVERSIBLE PUBLIC DISCLOSURE. backend/ipfsStorage.cjs
// requires all three of an operator-enabled deployment, an owner/provider/
// admin actor, and explicit per-request consent; this panel weakens none of
// them. It only adds the one thing a UI can add — telling the person what
// they are about to do, in the words the backend uses, before they do it.
//
// Consent lives in this component's state and nowhere else. The dialog
// unmounts its content when it closes, so every opening starts unchecked;
// there is no stored preference, and nothing here can be pre-consented.
export const IpfsPublishPanel = ({
  certificateId,
  // A publication this session already watched succeed. Absent for a
  // certificate published in some earlier session: the certificate rows this
  // app reads deliberately do not carry a CID, and inventing one here would be
  // a claim the client cannot make.
  result,
  onPublished,
}: {
  certificateId: string;
  result?: IpfsPublishResult;
  onPublished: (certificateId: string, result: IpfsPublishResult) => void;
}) => {
  const [consent, setConsent] = useState(false);
  const [publishing, setPublishing] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const published = result;

  const handlePublish = async () => {
    // The button is already disabled without consent. This refuses anyway, so
    // the gate is not a disabled attribute — and publishCertificateToIpfs
    // refuses a third time before it touches the network.
    if (!consent || publishing || published) return;
    setPublishing(true);
    setError(null);
    try {
      const outcome = await publishCertificateToIpfs(certificateId, true);
      // Reported only here, after the server returned a content identifier.
      // Nothing before this line may say the certificate is public.
      onPublished(certificateId, outcome);
    } catch (err) {
      // Every outcome that is not a publication arrives here: IPFS not enabled
      // on this deployment, consent refused, an unauthorised actor, an
      // unreachable or failing node, a response carrying no identifier. In all
      // of them nothing was published, so all of them read the same way.
      setError(getErrorMessage(err, "Failed to publish this certificate to IPFS"));
    } finally {
      setPublishing(false);
    }
  };

  return (
    <div className="space-y-4">
      {!published && (
        <>
          {/* The consequence, in plain language, immediately below the
              dialog's short purpose line — never weakened or hidden behind a
              disclosure. */}
          <div className="rounded-md bg-destructive/10 p-3 text-xs text-destructive space-y-2">
            <p className="font-medium">This cannot be undone.</p>
            <ul className="list-disc space-y-1 pl-4">
              <li>Anyone with the public link can access this copy &mdash; no login or permission from you required.</li>
              <li>It is <span className="font-medium">not encrypted</span>, and it cannot be recalled once published.</li>
              <li>A certificate revoked later would still be retrievable at its public link.</li>
            </ul>
          </div>

          <div className="flex items-start space-x-2">
            <Checkbox
              id="ipfs-consent"
              className="mt-0.5"
              checked={consent}
              onCheckedChange={(checked) => setConsent(checked === true)}
              disabled={publishing}
            />
            <Label
              htmlFor="ipfs-consent"
              className="text-sm font-normal cursor-pointer leading-snug"
            >
              I understand this makes the certificate permanently public, and I want to publish
              it.
            </Label>
          </div>
        </>
      )}

      <Button
        variant="default"
        className="w-full"
        disabled={!!published || !consent || publishing}
        onClick={handlePublish}
      >
        {publishing ? (
          <Loader2 className="mr-2 h-4 w-4 animate-spin" />
        ) : (
          <Globe className="mr-2 h-4 w-4" />
        )}
        {published ? "Published to IPFS" : publishing ? "Publishing..." : "Publish Public Copy"}
      </Button>

      {error && <p className="text-sm text-destructive">{error}</p>}

      {published && (
        <div className="border rounded-lg p-3 space-y-2 text-sm">
          <div className="flex items-center justify-between">
            <span className="text-muted-foreground">Status:</span>
            <Badge variant="outline" className="gap-1">
              <Globe className="h-3 w-3" />
              Published to IPFS
            </Badge>
          </div>
          <div className="space-y-1 text-xs">
            <span className="text-muted-foreground">Content identifier (CID):</span>
            <p className="break-all font-mono">{published.cid}</p>
          </div>
          {published.publishedAt && (
            <div className="flex items-center justify-between text-xs">
              <span className="text-muted-foreground">Published at:</span>
              <span>{format(new Date(published.publishedAt), "PPp")}</span>
            </div>
          )}
          {/* The server's own wording for what has just happened, reproduced
              rather than paraphrased into something softer. */}
          {published.warning && <p className="text-xs text-destructive">{published.warning}</p>}
        </div>
      )}

      <AboutIpfs>
        <p>
          IPFS (InterPlanetary File System) is a public, distributed storage network. Anyone
          holding this file&apos;s content identifier can fetch it from any IPFS gateway, with no
          account or grant from you. Unpinning removes only this deployment&apos;s copy &mdash;
          the identifier stays valid and copies held elsewhere are unaffected.
        </p>
        <p>
          The content identifier is a public address, not a secret: it is not a verification
          token and grants no access to anything else in this application. Publishing does not
          replace SecureCertify&apos;s certificate record, verification, SHA-256 integrity check,
          sharing controls or revocation, and it is not required for normal certificate
          verification &mdash; the original certificate remains managed by SecureCertify.
        </p>
      </AboutIpfs>
    </div>
  );
};
