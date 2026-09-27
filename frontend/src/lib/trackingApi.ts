// Client for the certificate tracking endpoints (server/routes/certificateTracking.js).
//
// Same transport conventions as lib/certificateAccess.ts: plain REST rather
// than the PostgREST-shaped builder in integrations/supabase/client.ts, because
// these routes do server-side grant resolution and audience redaction that a
// generic table query cannot express. API_URL/authHeaders/parseErrorMessage are
// duplicated deliberately to match the sibling clients — introducing a shared
// HTTP layer here would mean refactoring three existing modules to use it.
//
// The four audiences this module serves (`insider` | `granted` | `public`)
// are decided by the server, never inferred here: the client renders whatever
// it is given, and `audience` is carried through so the UI can explain why a
// timeline is shorter than it expected.

const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:3001";

function authHeaders(): HeadersInit {
  const token = localStorage.getItem("supabase.auth.token") || "";
  return { Authorization: `Bearer ${token}` };
}

async function parseErrorMessage(res: Response): Promise<string> {
  try {
    const body = await res.json();
    return body.error || `Request failed (${res.status})`;
  } catch {
    return `Request failed (${res.status})`;
  }
}

/**
 * Unwraps the `{ data: ... }` envelope the detail routes reply with.
 *
 * The two list routes (`/tracking/feed`, `/tracking/certificates`) put paging
 * metadata beside `data` at the root, so those return `res.json()` directly —
 * this helper is for the single-resource routes only.
 */
async function unwrap<T>(res: Response): Promise<T> {
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  const body = await res.json();
  return (body?.data ?? body) as T;
}

/** Who the server rendered a tracking payload for. */
export type TrackingAudience = "insider" | "granted" | "public";

/**
 * A step in the certificate's journey. `state` is one of:
 *   done       the milestone happened; `at` is when
 *   pending    expected next, has not happened yet
 *   not_taken  never will — the certificate reached a terminal state first
 */
export interface TrackingStep {
  key: "issued" | "integrity_verified" | "anchored" | "published";
  label: string;
  description?: string;
  state: "done" | "pending" | "not_taken";
  at: string | null;
  actor: string | null;
  actions?: string[];
}

export interface TrackingState {
  /** The last milestone reached, or a terminal state. See the state machine. */
  state: string;
  terminal: string | null;
  isTerminal: boolean;
  /** 0-based index of the first incomplete step, or totalSteps when complete. */
  currentStep: number;
  totalSteps: number;
  steps: TrackingStep[];
  counts: { views: number; downloads: number; verifications: number; total: number };
  lastActivityAt: string | null;
}

/** One entry in a certificate's timeline. */
export interface TrackingEvent {
  id: string | null;
  certificate_id: string;
  action: string;
  at: string | null;
  /** null for a public or granted reader — the server withholds identity. */
  actor_user_code: string | null;
  actor_user_id?: string | null;
  actor_role?: string | null;
  detail: unknown;
  visibility?: "public" | "private";
}

/** One recorded access: who did what, and when. Never an IP or user agent. */
export interface TrackingHit {
  id: string;
  action: string;
  at: string | null;
  actor_user_code: string | null;
  actor_user_id: string | null;
  actor_role: string | null;
}

export interface CertificateTracking {
  certificate: {
    id: string;
    certificateName: string;
    studentUid: string;
    registrationNumber: string | null;
    status: string;
    issuedAt: string | null;
    validUntil: string | null;
    fileType: string;
    blockchainStatus: string | null;
    ipfsCid: string | null;
    /** Only present for an insider — the QR token is a capability. */
    qrToken?: string;
  };
  validity: { result: string; validUntil: string | null; supersededBy: unknown };
  tracking: TrackingState;
  timeline: TrackingEvent[];
  hits: TrackingHit[];
  audience: TrackingAudience;
}

/** The anonymous lookup by registration number. Summary only — no timeline. */
export interface PublicTrackingSummary {
  result: "FOUND" | "NOT_FOUND" | "INVALID" | "ERROR";
  certificateId: string | null;
  certificateName: string | null;
  studentUid: string | null;
  registrationNumber: string | null;
  issuedAt: string | null;
  validUntil: string | null;
  validity: string;
  trackingState: string;
  isTerminal: boolean;
  currentStep: number;
  totalSteps: number;
  steps: Array<Pick<TrackingStep, "key" | "label" | "state">>;
  counts: { views: number; downloads: number };
  lastActivityAt: string | null;
}

/** A row in the interviewer's tracking dashboard. */
export interface TrackedCertificateRow {
  id: string;
  certificateName: string;
  studentUid: string;
  registrationNumber: string | null;
  status: string;
  issuedAt: string | null;
  trackingState: string;
  currentStep: number;
  totalSteps: number;
  counts: TrackingState["counts"];
  lastActivityAt: string | null;
}

/** One entry in the viewer's own activity feed. */
export interface ViewerActivityRow {
  id: string;
  certificateId: string;
  certificateName: string | null;
  studentUid: string | null;
  certificateStatus: string | null;
  action: string;
  at: string | null;
  detail: unknown;
  visibility: "public" | "private";
  actor_user_code: string | null;
  actor_role: string | null;
  /** null when the viewer is not an interviewer (only they hold grants). */
  hasActiveGrant: boolean | null;
}

export interface TrackingAnalytics {
  windowDays: number;
  totalEvents: number;
  byAction: Record<string, number>;
  byActorRole: Record<string, number>;
  series: Array<{ day: string; events: number }>;
  topCertificates: Array<{
    certificateId: string;
    certificateName: string | null;
    studentUid: string | null;
    status: string | null;
    events: number;
    views: number;
    downloads: number;
    verifications: number;
  }>;
  scope: "provider" | "all";
}

/**
 * The full tracker for one certificate: derived state, a redacted timeline and
 * the access-hit log. 403s for a viewer with no grant.
 */
export async function fetchCertificateTracking(certificateId: string): Promise<CertificateTracking> {
  const res = await fetch(`${API_URL}/api/certificates/${certificateId}/tracking`, {
    headers: { ...authHeaders() },
  });
  return unwrap<CertificateTracking>(res);
}

/** Who has viewed, verified or downloaded a certificate. */
export async function fetchCertificateHits(
  certificateId: string,
  limit = 100
): Promise<{ hits: TrackingHit[]; audience: TrackingAudience; total: number }> {
  const res = await fetch(
    `${API_URL}/api/certificates/${certificateId}/tracking/hits?limit=${limit}`,
    { headers: { ...authHeaders() } }
  );
  return unwrap<{ hits: TrackingHit[]; audience: TrackingAudience; total: number }>(res);
}

/**
 * Marks a tracking alert as acknowledged. Owner/provider/admin only — a granted
 * interviewer cannot dismiss somebody else's alert.
 */
export async function acknowledgeTrackingEvent(
  certificateId: string,
  eventId: string
): Promise<{ acknowledged: boolean }> {
  const res = await fetch(`${API_URL}/api/certificates/${certificateId}/tracking/ack`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: JSON.stringify({ eventId }),
  });
  return unwrap<{ acknowledged: boolean }>(res);
}

/**
 * Public lookup by the registration number printed on the certificate.
 *
 * `token` is the QR token. It is required unless the caller already has a
 * session with access: the number is sequential and printed on the document, so
 * on its own it is not proof of anything. Returns a summary with no timeline
 * and no actor identity.
 */
export async function trackByRegistrationNumber(
  registrationNumber: string,
  token?: string
): Promise<PublicTrackingSummary> {
  const query = token ? `?token=${encodeURIComponent(token)}` : "";
  const res = await fetch(
    `${API_URL}/api/verify/track/${encodeURIComponent(registrationNumber)}${query}`,
    { headers: { ...authHeaders() } }
  );
  if (!res.ok) {
    // 404 covers both "no such certificate" and "you did not prove you hold
    // the token" — the endpoint deliberately does not tell them apart.
    throw new Error(
      res.status === 404
        ? "We could not match that number to a certificate. Check the number, and make sure you are using the tracking link from the certificate (or the QR code)."
        : await parseErrorMessage(res)
    );
  }
  return unwrap<PublicTrackingSummary>(res);
}

/** The signed-in viewer's own tracking activity, newest first. */
export async function fetchTrackingFeed(
  params: { page?: number; perPage?: number; before?: string } = {}
): Promise<{ data: ViewerActivityRow[]; page: number; perPage: number; total: number; hasMore: boolean }> {
  const search = new URLSearchParams();
  if (params.page) search.set("page", String(params.page));
  if (params.perPage) search.set("perPage", String(params.perPage));
  if (params.before) search.set("before", params.before);
  const qs = search.toString();
  const res = await fetch(`${API_URL}/api/tracking/feed${qs ? `?${qs}` : ""}`, {
    headers: { ...authHeaders() },
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  return res.json();
}

/**
 * The certificates the viewer can currently track. For an interviewer this is
 * exactly the set they hold a live grant on, so it is the primary dashboard
 * source; a provider gets what they issued, a student their own.
 */
export async function fetchTrackedCertificates(
  params: { page?: number; perPage?: number; q?: string } = {}
): Promise<{ data: TrackedCertificateRow[]; page: number; perPage: number; total: number; hasMore: boolean }> {
  const search = new URLSearchParams();
  if (params.page) search.set("page", String(params.page));
  if (params.perPage) search.set("perPage", String(params.perPage));
  if (params.q) search.set("q", params.q);
  const qs = search.toString();
  const res = await fetch(`${API_URL}/api/tracking/certificates${qs ? `?${qs}` : ""}`, {
    headers: { ...authHeaders() },
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  return res.json();
}

/** Aggregated tracking volume. Providers see their own scope, admins the system. */
export async function fetchTrackingAnalytics(days = 30): Promise<TrackingAnalytics> {
  const res = await fetch(`${API_URL}/api/tracking/analytics?days=${days}`, {
    headers: { ...authHeaders() },
  });
  return unwrap<TrackingAnalytics>(res);
}
