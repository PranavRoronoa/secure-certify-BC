// Client for the certificate assistant endpoint (POST /api/chat).
//
// Deliberately not a general-purpose HTTP client: this app has no shared
// interceptor, and each lib/*Api.ts builds its own auth header from the token in
// localStorage. This follows that convention exactly rather than introducing a
// second, competing transport layer for one endpoint.
//
// The token is read from the same key every other API helper uses
// ("supabase.auth.token"), so the assistant is authenticated as whoever is
// currently signed in — which is precisely why the backend can trust its own
// view of the caller's identity and why the chat is scoped to that user's
// records.
const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:3001";

function authHeaders(): HeadersInit {
  const token = localStorage.getItem("supabase.auth.token") || "";
  return { Authorization: `Bearer ${token}` };
}

export interface ChatTurn {
  role: "user" | "assistant";
  content: string;
}

export interface ChatReply {
  message: string;
  /** Allow-listed tools the server actually ran for this answer. */
  toolsUsed: string[];
}

export class ChatError extends Error {
  status: number;

  constructor(message: string, status: number) {
    super(message);
    this.name = "ChatError";
    this.status = status;
  }
}

/**
 * Sends one message to the assistant.
 *
 * `history` holds PRIOR turns only — the caller appends the new message itself.
 * The server re-validates every entry and drops anything that is not a user or
 * assistant message, so a tampered client cannot smuggle in a system prompt; the
 * array is also truncated server-side to the configured context window.
 */
export async function sendChatMessage(
  message: string,
  history: ChatTurn[] = [],
): Promise<ChatReply> {
  const res = await fetch(`${API_URL}/api/chat`, {
    method: "POST",
    headers: { "Content-Type": "application/json", ...authHeaders() },
    body: JSON.stringify({ message, history }),
  });

  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body && body.error) detail = body.error;
    } catch {
      // Non-JSON error body (a proxy 502, say) — keep the status-based message.
    }
    throw new ChatError(detail, res.status);
  }

  const body = await res.json();
  return {
    message: typeof body?.message === "string" ? body.message : "",
    toolsUsed: Array.isArray(body?.toolsUsed) ? body.toolsUsed : [],
  };
}
