// API base URL. Empty string (Docker/nginx same-origin) sends requests to the
// current origin, which the reverse proxy forwards to the backend. Falls back
// to the local dev backend when VITE_API_URL is not set at build time.
const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:3001";

function authHeaders(): HeadersInit {
  const token = localStorage.getItem("supabase.auth.token") || "";
  return { Authorization: `Bearer ${token}` };
}

async function apiGet<T>(path: string): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, { headers: authHeaders() });
  if (!res.ok) {
    const body = await res.json().catch(() => ({}));
    throw new Error(body.error || `Request failed (${res.status})`);
  }
  return res.json();
}

async function apiPost<T>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    const b = await res.json().catch(() => ({}));
    throw new Error(b.error || `Request failed (${res.status})`);
  }
  return res.json();
}

async function apiPatch<T>(path: string, body?: unknown): Promise<T> {
  const res = await fetch(`${API_URL}${path}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) {
    const b = await res.json().catch(() => ({}));
    throw new Error(b.error || `Request failed (${res.status})`);
  }
  return res.json();
}

// ── Student lookup ──────────────────────────────────────────────────────────
export interface StudentLookup {
  id: string;
  fullName: string;
  studentUid: string;
  role: string;
}

export async function lookupStudent(uid: string): Promise<StudentLookup> {
  const res = await apiGet<{ data: StudentLookup }>(`/api/providers/students/${encodeURIComponent(uid)}`);
  return res.data;
}

// ── Dashboard ───────────────────────────────────────────────────────────────
export interface DashboardCounts {
  total: number;
  issued: number;
  valid: number;
  expired: number;
  revoked: number;
  superseded: number;
  notAnchored: number;
  integrityMismatches: number;
  integrityChecked: number;
  integrityCheckComplete: boolean;
}

export interface DashboardCertificate {
  id: string;
  certificateName: string;
  studentUid: string;
  issuedAt: string;
  fileType: string;
  status: string;
  validity: { result: string; validUntil: string | null; supersededBy: unknown };
  integrity: { result: string } | null;
  ledger: { result: string } | null;
}

export interface DashboardActivity {
  certificateId: string;
  certificateName: string;
  studentUid: string;
  action: string;
  at: string | null;
  by: string | null;
  detail: unknown;
}

export interface DashboardAttention {
  id: string;
  certificateName: string;
  studentUid: string;
  issuedAt: string;
  reason: string;
  validity: string;
  integrity: string | null;
}

export interface DashboardData {
  counts: DashboardCounts;
  recentCertificates: DashboardCertificate[];
  activity: DashboardActivity[];
  attention: DashboardAttention[];
}

export async function fetchDashboard(): Promise<DashboardData> {
  const res = await apiGet<{ data: DashboardData }>("/api/providers/dashboard");
  return res.data;
}

// ── Certificates list ───────────────────────────────────────────────────────
export interface CertificateListRow {
  id: string;
  certificateName: string;
  studentUid: string;
  fileType: string;
  status: string;
  issuedAt: string;
  validity: { result: string; validUntil: string | null; supersededBy: unknown };
  integrity: { result: string };
  ledger: { result: string };
}

export interface CertificatesListData {
  rows: CertificateListRow[];
  page: number;
  perPage: number;
  total: number;
  truncated: boolean;
}

export interface CertificateListParams {
  page?: number;
  perPage?: number;
  q?: string;
  validity?: string;
  integrity?: string;
  ledger?: string;
  sort?: "newest" | "oldest";
  from?: string;
  to?: string;
}

export async function fetchCertificates(params: CertificateListParams = {}): Promise<CertificatesListData> {
  const sp = new URLSearchParams();
  if (params.page && params.page > 1) sp.set("page", String(params.page));
  if (params.perPage && params.perPage !== 25) sp.set("perPage", String(params.perPage));
  if (params.q) sp.set("q", params.q);
  if (params.validity) sp.set("validity", params.validity);
  if (params.integrity) sp.set("integrity", params.integrity);
  if (params.ledger) sp.set("ledger", params.ledger);
  if (params.sort === "oldest") sp.set("sort", "oldest");
  if (params.from) sp.set("from", params.from);
  if (params.to) sp.set("to", params.to);
  const qs = sp.toString();
  const res = await apiGet<{ data: CertificatesListData }>(`/api/providers/certificates${qs ? `?${qs}` : ""}`);
  return res.data;
}

// ── Certificate details ─────────────────────────────────────────────────────
export interface CertificateDetails {
  id: string;
  certificateName: string;
  studentUid: string;
  fileType: string;
  status: string;
  issuedAt: string;
  createdAt: string;
  updatedAt: string;
  validity: { result: string; validUntil: string | null; supersededBy: { certificateId: string; certificateName: string | null; issuedAt: string | null } | null };
  integrity: { result: string; storedHash: string | null; computedHash: string | null };
  ledger: { result: string; txHash: string | null; anchoredAt: string | null };
  file: { fileName: string | null; fileSize: number | null; missing: boolean };
  providerName: string | null;
  supersedes: { certificateId: string; certificateName: string | null; issuedAt: string | null } | null;
  supersededBy: { certificateId: string; certificateName: string | null; issuedAt: string | null } | null;
  lastIntegrityVerified: { action: string; at: string | null; result: string | null } | null;
  qrToken: string | null;
}

export async function fetchCertificateDetails(id: string): Promise<CertificateDetails> {
  const res = await apiGet<{ data: CertificateDetails }>(`/api/certificates/${encodeURIComponent(id)}/details`);
  return res.data;
}

// ── Audit history ───────────────────────────────────────────────────────────
export interface AuditEvent {
  certificateId: string;
  certificateName: string;
  studentUid: string;
  certificateStatus: string;
  action: string;
  at: string | null;
  by: string | null;
  detail: unknown;
}

export interface AuditData {
  events: AuditEvent[];
  total: number;
  page: number;
  perPage: number;
}

export interface AuditParams {
  certificateId?: string;
  action?: string;
  actor?: string;
  actorRole?: string;
  from?: string;
  to?: string;
  page?: number;
  perPage?: number;
}

export async function fetchAudit(params: AuditParams = {}): Promise<AuditData> {
  const sp = new URLSearchParams();
  if (params.certificateId) sp.set("certificateId", params.certificateId);
  if (params.action) sp.set("action", params.action);
  if (params.actor) sp.set("actor", params.actor);
  if (params.actorRole) sp.set("actorRole", params.actorRole);
  if (params.from) sp.set("from", params.from);
  if (params.to) sp.set("to", params.to);
  if (params.page && params.page > 1) sp.set("page", String(params.page));
  if (params.perPage && params.perPage !== 25) sp.set("perPage", String(params.perPage));
  const qs = sp.toString();
  const res = await apiGet<{ data: AuditData }>(`/api/providers/audit${qs ? `?${qs}` : ""}`);
  return res.data;
}

// ── Issue certificate ───────────────────────────────────────────────────────
export interface IssueCertificateInput {
  studentId: string;
  studentUid: string;
  certificateName: string;
  file: File;
  validUntil?: string | null;
}

export async function issueCertificate(input: IssueCertificateInput): Promise<{ id: string; certificateName: string; studentUid: string }> {
  // 1. Upload the file to storage
  const ext = input.file.name.split(".").pop() || "pdf";
  // storagePath is relative to the bucket — the endpoint adds the bucket
  // prefix itself, so it must NOT begin with "certificates/" again.
  const storagePath = `provider/${crypto.randomUUID()}.${ext}`;
  const form = new FormData();
  form.append("file", input.file);
  const uploadRes = await fetch(`${API_URL}/storage/v1/object/certificates/${storagePath}`, {
    method: "POST",
    headers: authHeaders(),
    body: form,
  });
  if (!uploadRes.ok) {
    const uBody = await uploadRes.json().catch(() => ({}));
    throw new Error(uBody.error || `File upload failed (${uploadRes.status})`);
  }
  const uploadBody = await uploadRes.json();
  const fileUrl = uploadBody.publicUrl || uploadBody.url;

  // 2. Insert the certificate row
  const insertRes = await fetch(`${API_URL}/api/query`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: JSON.stringify({
      table: "certificates",
      method: "insert",
      data: {
        student_id: input.studentId,
        student_uid: input.studentUid,
        certificate_name: input.certificateName,
        file_url: fileUrl,
        file_type: ext,
        status: "issued",
        issued_at: new Date().toISOString(),
        valid_until: input.validUntil || null,
      },
    }),
  });
  if (!insertRes.ok) {
    const iBody = await insertRes.json().catch(() => ({}));
    throw new Error(iBody.error || `Certificate issue failed (${insertRes.status})`);
  }
  const insertBody = await insertRes.json();
  const cert = insertBody.data?.[0];
  return { id: cert.id, certificateName: cert.certificate_name, studentUid: cert.student_uid };
}
