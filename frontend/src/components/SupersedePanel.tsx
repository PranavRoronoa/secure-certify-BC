import { ReactNode, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ChevronDown, Loader2, Replace } from "lucide-react";
import {
  Collapsible,
  CollapsibleContent,
  CollapsibleTrigger,
} from "@/components/ui/collapsible";
import { format } from "date-fns";
import { getErrorMessage } from "@/lib/errors";
import { supersedeCertificate, SupersedeCertificateResult } from "@/lib/certificateAccess";

// Collapsed-by-default technical/lifecycle explanation — kept out of the
// short consequence list above the action so a first-time user is not asked
// to read implementation detail before using the feature.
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

// --- Certificate supersession panel ---------------------------------------
//
// The body of the "Supersede certificate" dialog. Rendered inside the existing
// certificate dialog shell in Certificates.tsx, the same way IpfsPublishPanel
// sits inside the publish dialog and AiAdvisoryPanel inside the analysis one.
//
// The endpoint this drives already exists and already owns every decision:
// who may act, whether the replacement verifiably matches its recorded
// fingerprint, and whether the chain accepts the transaction. This panel adds
// only what a UI can add — letting the person pick the replacement from
// certificates they already hold, saying plainly what supersession does and
// what it is not, and requiring them to say so before anything is sent.
//
// Confirmation lives in this component's state and nowhere else. The dialog
// unmounts its content when it closes, so every opening starts unconfirmed
// with no replacement selected; nothing here can be pre-confirmed.

// The fields this panel reads from a certificate row. A subset of what
// Certificates.tsx already holds — no new identifier is introduced, the
// replacement is named by the same `id` every other action on the page uses.
export interface SupersedeCandidate {
  id: string;
  certificate_name: string;
  student_uid: string;
  status: string;
  issued_at: string;
}

/**
 * The certificates that may be offered as a replacement.
 *
 * Two exclusions, and deliberately no more:
 *  - the certificate being superseded, which the server rejects with "A
 *    certificate cannot supersede itself";
 *  - rows with no usable id (the retired pre-Phase-4 rows Certificates.tsx
 *    already withholds actions from), which no route could resolve.
 *
 * Lifecycle state is NOT filtered here. Whether a given certificate can stand
 * as a replacement is the backend's decision — it checks the recorded
 * fingerprint and the chain's own view of both records — and second-guessing
 * that in the browser would be a duplicate rule that could disagree with it.
 * The status of each candidate is shown instead, so the choice is informed
 * rather than pre-empted.
 */
export function selectableReplacements<T extends SupersedeCandidate>(
  certificates: T[],
  certificateId: string,
): T[] {
  return (certificates || []).filter(
    (c) => c && typeof c.id === "string" && c.id.length > 0 && c.id !== certificateId,
  );
}

export const SupersedePanel = ({
  certificate,
  certificates,
  // A supersession this session already watched succeed. Absent otherwise: the
  // certificate rows this page reads report chain state, not a replacement
  // link, so inventing one here would be a claim the client cannot make.
  result,
  onSuperseded,
}: {
  certificate: SupersedeCandidate;
  certificates: SupersedeCandidate[];
  result?: SupersedeCertificateResult;
  onSuperseded: (result: SupersedeCertificateResult) => void;
}) => {
  const [replacementId, setReplacementId] = useState("");
  const [confirmed, setConfirmed] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const candidates = selectableReplacements(certificates, certificate.id);
  const replacement = candidates.find((c) => c.id === replacementId);
  const done = result;

  const handleSupersede = async () => {
    // The button is already disabled in every one of these states. This
    // refuses anyway, so the gate is not a disabled attribute — and
    // supersedeCertificate refuses the self-selection a third time before it
    // touches the network.
    if (!replacementId || replacementId === certificate.id || !confirmed || submitting || done) {
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      const outcome = await supersedeCertificate(certificate.id, replacementId);
      // Reported only here, after the server confirmed the supersession.
      // Nothing before this line may say the certificate has been superseded.
      onSuperseded(outcome);
    } catch (err) {
      // Every outcome that is not a supersession arrives here: an unauthorised
      // actor, a replacement that does not match its fingerprint, a
      // certificate the chain considers inactive or already replaced, a ledger
      // that cannot express supersession or cannot be reached, a response that
      // confirms nothing. In all of them nothing was superseded, so all of
      // them read the same way.
      setError(getErrorMessage(err, "Failed to supersede this certificate"));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-4">
      {!done && (
        <>
          <div className="space-y-2">
            <Label htmlFor="supersede-replacement" className="text-sm">
              Replacement certificate
            </Label>
            <Select
              value={replacementId}
              onValueChange={(value) => setReplacementId(value)}
              disabled={submitting || candidates.length === 0}
            >
              <SelectTrigger id="supersede-replacement" className="w-full">
                <SelectValue
                  placeholder={
                    candidates.length === 0
                      ? "No other certificate is available"
                      : "Select the certificate that replaces this one"
                  }
                />
              </SelectTrigger>
              <SelectContent>
                {candidates.map((c) => (
                  <SelectItem key={c.id} value={c.id}>
                    {c.certificate_name}
                    {c.issued_at ? ` — ${format(new Date(c.issued_at), "PP")}` : ""}
                    {c.status && c.status !== "issued" ? ` (${c.status})` : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <p className="text-xs text-muted-foreground">
              {candidates.length === 0
                ? "A replacement has to be a certificate that already exists here. Issue the corrected certificate first, then supersede this one with it."
                : "The replacement must already exist as a certificate. Its file, fingerprint and QR token are used as they are."}
            </p>
          </div>

          <div className="rounded-md bg-muted/50 p-3 text-xs space-y-2">
            <p className="font-medium text-foreground">This is a consequential change.</p>
            <ul className="list-disc space-y-1 pl-4 text-muted-foreground">
              <li>
                <span className="font-medium text-foreground">
                  {certificate.certificate_name}
                </span>{" "}
                will be recorded as <strong>SUPERSEDED</strong>, and anyone verifying it will
                see that it has been replaced.
              </li>
              <li>
                This is <strong>not</strong> the same as revoking it &mdash; the original record
                is kept.
              </li>
              <li>This cannot be undone from the app.</li>
            </ul>
          </div>

          <div className="flex items-start space-x-2">
            <Checkbox
              id="supersede-confirm"
              className="mt-0.5"
              checked={confirmed}
              onCheckedChange={(checked) => setConfirmed(checked === true)}
              disabled={submitting}
            />
            <Label
              htmlFor="supersede-confirm"
              className="text-sm font-normal cursor-pointer leading-snug"
            >
              I understand this certificate will be superseded by the one selected above, and
              that this is not the same as revoking it.
            </Label>
          </div>

          <TechnicalDetails>
            <p>
              {replacement ? (
                <>
                  <span className="font-medium text-foreground">
                    {replacement.certificate_name}
                  </span>{" "}
                  becomes its replacement and stays available
                </>
              ) : (
                "The certificate you select becomes its replacement and stays available"
              )}{" "}
              &mdash; it can still be viewed, verified, shared and downloaded exactly as before.
            </p>
            <p>
              Revoking withdraws a certificate and reports it as invalid; superseding says a
              corrected certificate has taken its place. The original record, its file and its
              fingerprint are kept. Supersession is recorded by the server, which decides whether
              it is permitted and whether the replacement verifiably matches its recorded
              fingerprint &mdash; nothing is superseded until the server confirms it.
            </p>
          </TechnicalDetails>
        </>
      )}

      <Button
        variant="default"
        className="w-full"
        disabled={!!done || !replacementId || !confirmed || submitting}
        onClick={handleSupersede}
      >
        {submitting ? (
          <Loader2 className="mr-2 h-4 w-4 animate-spin" />
        ) : (
          <Replace className="mr-2 h-4 w-4" />
        )}
        {done ? "Superseded" : submitting ? "Superseding..." : "Supersede Certificate"}
      </Button>

      {error && <p className="text-sm text-destructive">{error}</p>}

      {done && (
        <div className="border rounded-lg p-3 space-y-2 text-sm">
          <div className="flex items-center justify-between">
            <span className="text-muted-foreground">Status:</span>
            <Badge variant="secondary">Superseded</Badge>
          </div>
          <p className="text-xs text-muted-foreground">
            This certificate has been superseded. Its replacement remains available and is
            verified under its own record.
          </p>
        </div>
      )}
    </div>
  );
};
