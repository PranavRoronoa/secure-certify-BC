// Client for the admin/interviewer student search endpoints
// (server/routes/studentSearch.js).
//
// Plain REST rather than the PostgREST-shaped builder in
// integrations/supabase/client.ts, for the same reason as its siblings
// (lib/trackingApi.ts, lib/chatApi.ts): the `profiles` authorizer on the generic
// /api/query path deliberately withholds cross-account reads from anyone but an
// admin, so this data has to come from a purpose-built route. API_URL and
// authHeaders are duplicated from those modules to match the existing
// convention.
//
// The server decides who may search and what they may see. An interviewer is
// confined to student accounts and cannot widen that with a query parameter, so
// nothing here filters or redacts — the client renders what it is given, and
// treats a 403 as "not your role" rather than as an empty result.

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

export type StudentRole =
  | "student"
  | "interviewer"
  | "certificate_provider"
  | "student_admin";

/** One row of the search / directory listing. */
export interface StudentSearchResult {
  id: string;
  full_name: string | null;
  email: string;
  student_uid: string | null;
  role: StudentRole | null;
  created_at: string | null;
}

/** The account detail behind a result row. */
export interface StudentAccountDetail extends StudentSearchResult {
  avatar_url: string | null;
  updated_at: string | null;
}

export interface StudentSearchPage {
  data: StudentSearchResult[];
  page: number;
  perPage: number;
  total: number;
}

export interface StudentSearchParams {
  /** Free-text term. Matched as a UID (exact) and as a name/email substring. */
  q?: string;
  /** Role filter. Admins only — the server pins an interviewer to `student`. */
  role?: StudentRole | "all";
  /** 1-based page number. */
  page?: number;
  pageSize?: number;
  sortColumn?: "created_at" | "full_name" | "email" | "student_uid";
  sortDir?: "asc" | "desc";
}

export async function searchStudents(
  params: StudentSearchParams = {},
): Promise<StudentSearchPage> {
  const query = new URLSearchParams();
  if (params.q?.trim()) query.set("q", params.q.trim());
  if (params.role) query.set("role", params.role);
  if (params.page != null) query.set("page", String(params.page));
  if (params.pageSize != null) query.set("perPage", String(params.pageSize));
  if (params.sortColumn) query.set("sortColumn", params.sortColumn);
  if (params.sortDir) query.set("sortDir", params.sortDir);

  const res = await fetch(`${API_URL}/api/students/search?${query.toString()}`, {
    headers: authHeaders(),
  });
  if (!res.ok) throw new Error(await parseErrorMessage(res));

  const body = await res.json();
  return {
    data: body.data ?? [],
    page: body.page ?? 1,
    perPage: body.perPage ?? 25,
    total: body.total ?? 0,
  };
}

export async function getStudentAccount(
  id: string,
): Promise<StudentAccountDetail> {
  const res = await fetch(
    `${API_URL}/api/students/${encodeURIComponent(id)}`,
    { headers: authHeaders() },
  );
  if (!res.ok) throw new Error(await parseErrorMessage(res));
  const body = await res.json();
  return body.data as StudentAccountDetail;
}
