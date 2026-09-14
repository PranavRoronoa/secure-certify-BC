import { ReactNode, useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { ChevronDown, Loader2, RotateCw } from "lucide-react";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import { getErrorMessage } from "@/lib/errors";
import { CertificateStatusBadge, ChainSyncBadge, ChainSyncState } from "@/components/CertificateBadges";
import {
  reconcileCertificateBlockchain,
  BlockchainReconcileResult,
} from "@/lib/certificateAccess";

// Collapsed-by-default technical explanation — the SHA-256/synchronisation
// wording this panel always carried, just no longer shown ahead of the plain
// status card and the retry action.
const TechnicalDetails = ({ children }: { children: ReactNode }) => (
  <Collapsible>
    <CollapsibleTrigger asChild>
      <Button
        variant="ghost"
        size="sm"
        className="h-auto w-full justify-between px-2 py-1.5 text-xs font-medium text-muted-foreground [&[data-state=open]>svg]:rotate-180"
      >
        Technical details
        <ChevronDown className="h-3.5 w-3.5 shrink-0" />
      </Button>
    </CollapsibleTrigger>
    <CollapsibleContent className="space-y-1.5 px-2 pb-1 pt-1.5 text-[11px] text-muted-foreground">
      {children}
    </CollapsibleContent>
  </Collapsible>
);

// --- Blockchain reconciliation panel ---------------------------------------
//
// The body of the "Blockchain Synchronisation" dialog. Rendered inside the
// existing certificate dialog shell in Certificates.tsx, the same way
// IpfsPublishPanel and SupersedePanel sit inside theirs.
//
// The endpoint this drives already exists and already owns every decision:
// who may call it, what the chain believes, whether the two records agree,
// and whether a failed chain write may be re-sent at all. None of that is
// reproduced here — this panel asks the question, says what came back in
// plain words, and offers the retry only where the backend itself will act.
//
// WHAT THIS DIALOG IS ABOUT, AND WHAT IT IS NOT
// --------------------------------------------
// backend/certificateChainSync.cjs writes the database FIRST and never rolls it
// back, so a revocation is always real in the application the moment it is
// recorded — every verification flow, including the public QR check, already
// reports it. What can lag behind is the chain's copy. So nothing in this
// panel may be read as "the revocation did not happen": the only thing in
// question is whether the blockchain record has caught up.
//
// NO CONFIRMATION PROMPT
// ----------------------
// Deliberately not an AlertDialog. The read is a read; the retry only re-sends
// a write for a revocation the user already confirmed and the application
// already committed, is idempotent server-side, and changes no application
// behaviour. This follows the existing action pattern in the Blockchain Anchor
// dialog — a button that acts, with the outcome reported afterwards — rather
// than adding a second confirmation for a repair.

interface ReconcileDescription {
  title: string;
  detail: string;
  // Whether the backend will actually act on a retry for this state. Only the
  // recoverable direction; see the route's own note on why
  // REVOKED_ONCHAIN_ONLY is never auto-healed.
  canRetry: boolean;
}

/**
 * What each backend outcome means, in the words a person reads.
 *
 * Exported so the wording for every state can be asserted directly, and
 * exhaustive by construction: the default branch claims nothing at all, so a
 * state this build has never heard of can never be rendered as a success.
 */
export function describeReconcileState(result: BlockchainReconcileResult): ReconcileDescription {
  // Checked before `state`, deliberately. The route computes the comparison
  // BEFORE it retries and returns that same pre-retry state beside the retry
  // outcome, so a successful retry still arrives labelled
  // REVOKED_OFFCHAIN_ONLY. Reading `state` first would report a synchronisation
  // that just succeeded as still pending.
  //
  // This is the ONLY branch that reports a synchronisation, and it is reached
  // only from the server's own `retry.synced === true` — the point at which
  // retryRevocationSync() has written blockchain_status = 'revoked'.
  if (result.retryRequested && result.retrySynced) {
    return {
      title: "The blockchain record has been updated",
      detail:
        "The blockchain record now shows this certificate as revoked, matching its status "
        + "here. The certificate was already revoked in SecureCertify — this only brought "
        + "the blockchain record into line.",
      canRetry: false,
    };
  }

  switch (result.state) {
    case "CONSISTENT":
      return {
        title: "The blockchain record matches",
        detail: result.databaseRevoked
          ? "This certificate is revoked here, and the blockchain record shows it as revoked "
            + "too. Nothing needs to be synchronised."
          : "This certificate is active here, and the blockchain record agrees. Nothing needs "
            + "to be synchronised.",
        canRetry: false,
      };
    case "NOT_ANCHORED":
      // Never imply a record exists here. There is nothing on the chain to
      // compare against, and nothing was written by asking.
      return {
        title: "No blockchain record for this certificate",
        detail:
          "This certificate has no record on the blockchain, so there is nothing to compare "
          + "against and nothing to synchronise. Its status here is unaffected.",
        canRetry: false,
      };
    case "REVOKED_OFFCHAIN_ONLY":
      return {
        title: "Blockchain synchronisation is still pending",
        detail:
          "The blockchain record has not been updated yet, so it still shows this certificate "
          + "as active. Retrying asks the server to send that update again.",
        canRetry: true,
      };
    case "REVOKED_ONCHAIN_ONLY":
      return {
        title: "The two records disagree and need review",
        detail:
          "The blockchain record shows this certificate as revoked, but it is not revoked "
          + "here. This is not resolved automatically in either direction — review it before "
          + "relying on this certificate.",
        canRetry: false,
      };
    case "SUPERSEDED_ONCHAIN":
      return {
        title: "The blockchain record shows a replacement",
        detail:
          "The blockchain record says this certificate has been superseded by a later one. "
          + "That is not a revocation, and there is nothing to synchronise.",
        canRetry: false,
      };
    case "ERROR":
      return {
        title: "The blockchain could not be checked",
        detail:
          "The blockchain could not be consulted, so the two records could not be compared. "
          + "Nothing was changed, and nothing is claimed about the blockchain record. Try "
          + "again later.",
        canRetry: false,
      };
    case "NOT_SUPPORTED":
      return {
        title: "This deployment does not record revocation on a blockchain",
        detail:
          "Revocation here is recorded in the application, and that is what every verification "
          + "reports. There is no separate blockchain record to compare it against.",
        canRetry: false,
      };
    default:
      // A state this build does not recognise. Reported as unknown rather than
      // guessed at — the open union in the client exists for exactly this.
      return {
        title: "The blockchain state could not be determined",
        detail:
          "The server reported a state this app does not recognise, so nothing is claimed "
          + "about the blockchain record. Nothing was changed.",
        canRetry: false,
      };
  }
}

/**
 * The reported outcome. Split out so every state can be rendered and read on
 * its own, and so the retry result and the initial read share one presentation.
 */
export const ReconcileOutcome = ({
  result,
  certificateStatus,
}: {
  result: BlockchainReconcileResult;
  // The application's own certificate status, from the row the page already
  // holds. Shown plainly beside the blockchain record so both halves of the
  // comparison this dialog makes are visible at once — never derived from
  // `result`, which only ever reports the chain's side of it.
  certificateStatus?: string;
}) => {
  const described = describeReconcileState(result);
  // Same reason the description checks the retry first: after a confirmed
  // retry the two records agree, whatever the pre-retry comparison said.
  const badgeState: ChainSyncState = result.retryRequested && result.retrySynced
    ? "CONSISTENT"
    : (result.state as ChainSyncState);
  return (
    <div className="border rounded-lg p-3 space-y-2 text-sm">
      {certificateStatus && (
        <div className="flex items-center justify-between gap-2">
          <span className="text-muted-foreground">Certificate Status:</span>
          <CertificateStatusBadge status={certificateStatus} />
        </div>
      )}
      <div className="flex items-center justify-between gap-2">
        <span className="text-muted-foreground">Blockchain Record:</span>
        <ChainSyncBadge state={badgeState} />
      </div>
      <p className="font-medium">{described.title}</p>
      <p className="text-xs text-muted-foreground">{described.detail}</p>

      {/* A retry that was asked for and not confirmed. The certificate's own
          revocation is untouched by this and is restated so the two are not
          read as one failure. */}
      {result.retryRequested && !result.retrySynced && (
        <p className="text-xs text-destructive border-t pt-2">
          The blockchain record could not be updated. This certificate is still revoked here
          and every verification still reports it as revoked. You can try again later.
        </p>
      )}
    </div>
  );
};

export const ReconcilePanel = ({
  certificateId,
  // The application's own certificate status, from the row the page already
  // holds. Used to show the Certificate Status row plainly beside the
  // blockchain record, and to say plainly that a revocation itself is not in
  // question here — never to decide anything about the chain.
  certificateStatus,
  onReconciled,
}: {
  certificateId: string;
  certificateStatus: string;
  onReconciled: (certificateId: string, result: BlockchainReconcileResult) => void;
}) => {
  const certificateRevoked = certificateStatus === "revoked";
  const [result, setResult] = useState<BlockchainReconcileResult | null>(null);
  const [loading, setLoading] = useState(true);
  const [retrying, setRetrying] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // The read-only comparison, run once the dialog opens. Sends retry:false, so
  // opening this dialog can never write anything — the same shape as the
  // Blockchain Anchor dialog, which verifies on open and anchors only when
  // asked.
  useEffect(() => {
    let cancelled = false;
    setResult(null);
    setError(null);
    setLoading(true);
    reconcileCertificateBlockchain(certificateId, false)
      .then((outcome) => { if (!cancelled) setResult(outcome); })
      .catch((err) => {
        // Every outcome that is not an answer arrives here: an unauthorised
        // actor, a certificate that no longer exists, a server that cannot be
        // reached, a response that reports no state. None of them say anything
        // about the blockchain record, so all of them read the same way.
        if (!cancelled) {
          setError(getErrorMessage(err, "Failed to check this certificate's blockchain record"));
        }
      })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [certificateId]);

  const described = result ? describeReconcileState(result) : null;

  const handleRetry = async () => {
    // The button is already hidden unless the backend reported the one state
    // it will act on. This refuses anyway, so the gate is not a rendering
    // decision.
    if (!described?.canRetry || retrying || loading) return;
    setRetrying(true);
    setError(null);
    try {
      const outcome = await reconcileCertificateBlockchain(certificateId, true);
      setResult(outcome);
      // Reported only here, from what the server returned. Nothing before this
      // line may say the blockchain record was updated.
      onReconciled(certificateId, outcome);
    } catch (err) {
      setError(getErrorMessage(err, "Failed to retry the blockchain synchronisation"));
    } finally {
      setRetrying(false);
    }
  };

  return (
    <div className="space-y-4">
      {/* For a certificate sitting at revoke_pending the local revocation and
          the chain lag are different facts, and must not be collapsed into a
          single worry. */}
      {certificateRevoked && (
        <div className="rounded-md bg-muted/50 p-3 text-xs space-y-1">
          <p className="font-medium text-foreground">This certificate is revoked.</p>
          <p className="text-muted-foreground">
            The revocation is recorded in SecureCertify and is not in question here. Every
            verification &mdash; including a public QR scan &mdash; already reports this
            certificate as revoked. Only the separate blockchain record is being checked below.
          </p>
        </div>
      )}

      {loading && !result && (
        <p className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin" />
          Checking the blockchain record...
        </p>
      )}

      {retrying && (
        <p className="flex items-center gap-2 text-sm text-muted-foreground">
          <Loader2 className="h-4 w-4 animate-spin" />
          Retrying the blockchain synchronisation...
        </p>
      )}

      {error && <p className="text-sm text-destructive">{error}</p>}

      {result && !retrying && (
        <ReconcileOutcome result={result} certificateStatus={certificateStatus} />
      )}

      {/* ACTION — shown, and worded as what to do next, only in the one state
          the backend will actually act on. */}
      {described?.canRetry && (
        <div className="space-y-1.5">
          <p className="text-xs text-muted-foreground">
            The blockchain record needs to be brought up to date.
          </p>
          <Button
            variant="default"
            className="w-full"
            disabled={retrying || loading}
            onClick={handleRetry}
          >
            {retrying ? (
              <Loader2 className="mr-2 h-4 w-4 animate-spin" />
            ) : (
              <RotateCw className="mr-2 h-4 w-4" />
            )}
            {retrying ? "Retrying..." : "Retry blockchain sync"}
          </Button>
        </div>
      )}

      <TechnicalDetails>
        <p>
          Blockchain anchoring records the certificate&apos;s SHA-256 fingerprint. This check
          (technically: <span className="font-medium text-foreground">Reconcile Blockchain</span>)
          compares SecureCertify&apos;s certificate state with that blockchain record and decides
          whether a failed update may be re-sent.
        </p>
        <p>
          SHA-256 file integrity and certificate status remain authoritative. Nothing is reported
          as synchronised until the server confirms it, and the certificate&apos;s status in
          SecureCertify is never changed by this check.
        </p>
      </TechnicalDetails>
    </div>
  );
};
