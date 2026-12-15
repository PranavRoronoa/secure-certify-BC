import { Badge } from "@/components/ui/badge";
import { formatEventAction } from "@/components/provider/ActivityRow";

/**
 * Tracking status vocabulary.
 *
 * Follows the same rule as utils/certificateStatus.tsx: these maps exist so a
 * filter, a column header, a badge and a timeline all render the same word for
 * the same state. The server owns the state itself (server/utils/trackingState.js
 * is the single authority); nothing here derives it.
 *
 * Deliberately separate from the validity/integrity/ledger vocabularies: a
 * tracking state answers "how far along is this certificate", which is a
 * different question from "is this certificate currently valid".
 */

export const TRACKING_STATES = [
  "NOT_ISSUED",
  "ISSUED",
  "INTEGRITY_VERIFIED",
  "ANCHORED",
  "PUBLISHED",
  "COMPLETE",
  "DRAFT",
  "EXPIRED",
  "REVOKED",
  "SUPERSEDED",
] as const;

export type TrackingState = (typeof TRACKING_STATES)[number] | (string & {});

export const TRACKING_STATE_LABELS: Record<string, string> = {
  NOT_ISSUED: "Not issued",
  ISSUED: "Issued",
  INTEGRITY_VERIFIED: "Integrity verified",
  ANCHORED: "Anchored on ledger",
  PUBLISHED: "Published",
  COMPLETE: "Fully tracked",
  DRAFT: "Draft",
  EXPIRED: "Expired",
  REVOKED: "Revoked",
  SUPERSEDED: "Superseded",
};

type Tone = "default" | "secondary" | "success" | "destructive" | "warning" | "outline";

const STATE_TONE: Record<string, Tone> = {
  NOT_ISSUED: "outline",
  ISSUED: "secondary",
  INTEGRITY_VERIFIED: "secondary",
  ANCHORED: "success",
  PUBLISHED: "success",
  COMPLETE: "success",
  DRAFT: "outline",
  EXPIRED: "warning",
  REVOKED: "destructive",
  SUPERSEDED: "secondary",
};

/**
 * Extended for the tracking actions that did not exist when the provider
 * activity feed was written. Re-using `formatEventAction` for the label keeps
 * one wording per action across the audit page, the dashboard feed, this
 * timeline and the tracker.
 */
const ACTION_TONE: Record<string, Tone> = {
  issued: "success",
  created: "secondary",
  anchored: "success",
  integrity_verified: "secondary",
  public_verified: "secondary",
  external_verification: "secondary",
  revoked: "destructive",
  superseded: "secondary",
  replaced_certificate: "secondary",
  published_ipfs: "success",
  metadata_updated: "secondary",
  access_granted: "secondary",
  access_revoked: "secondary",
  viewed: "outline",
  downloaded: "outline",
  tracking_viewed: "outline",
  alert_acknowledged: "outline",
};

export function trackingTone(state: string): Tone {
  return STATE_TONE[state] || "outline";
}

export function actionTone(action: string): Tone {
  return ACTION_TONE[action] || "outline";
}

/** Compact label for a tracking state, for table cells and grid rows. */
export function trackingLabel(state: string): string {
  return TRACKING_STATE_LABELS[state] || state;
}

export const TrackingStateBadge = ({ state }: { state: string }) => (
  <Badge variant={trackingTone(state)}>{trackingLabel(state)}</Badge>
);

export const TrackingActionBadge = ({ action }: { action: string }) => (
  <Badge variant={actionTone(action)}>{formatEventAction(action)}</Badge>
);

/**
 * How a viewer should be named in the UI.
 *
 * The server sends `actor_user_code` for an insider and null for a public or
 * granted reader, so "not shown" is a real state here rather than a bug — it is
 * what keeps an anonymous reader from learning who revoked a certificate.
 */
export function actorLabel(
  actorUserCode: string | null | undefined,
  actorRole?: string | null
): string {
  if (actorUserCode) return actorUserCode;
  if (actorRole === "public") return "Public verification";
  return "Not shown to your role";
}

export const HIT_ACTION_LABELS: Record<string, string> = {
  viewed: "Viewed the certificate",
  downloaded: "Downloaded the file",
  public_verified: "Verified with the QR code",
  tracking_viewed: "Looked up by registration number",
};
