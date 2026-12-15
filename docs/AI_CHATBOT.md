# AI Certificate Assistant

A chat interface that answers questions about **your own** certificates, backed
by a configurable Hugging Face chat model.

The model is given five fixed actions and nothing else. It cannot query the
database, cannot read a certificate it was not authorized to see, and cannot
reach any other account. The backend decides what a question is allowed to
return; the model only phrases the answer.

---

## Design in one sentence

**The model never touches data — it only names one of five actions, and the
server authorizes every one of them against the signed-in user before it runs.**

---

## The five tools

| Tool | Answers | Authorized by |
| --- | --- | --- |
| `get_my_certificates` | "What certificates do I have?" | Role: student → issued to them; provider → issued by them; interviewer → granted to them; admin → told it holds none |
| `get_certificate_status` | "Is `abc-123` valid?" | Owner, issuing provider, admin, or interviewer with a live `view`/`download` grant |
| `verify_certificate` | "Is this genuine?" | Same as `canVerifyCertificate` in `services/grants.js` — the same rule the verification page uses |
| `get_application_status` | "Where is my request?" | The signed-in user's own `AccessRequest` rows only |
| `get_certificate_download_information` | "Where do I download it?" | Same rule as `GET /api/certificates/:id/download` |

Anything not on that list is refused by name lookup before any code runs.

### What a tool can return

Certificates are projected field by field in `publicCertificate()`:
`certificateId`, `certificateName`, `fileType`, `status`, `issuedAt`,
`validUntil`. Never a SHA-256 hash, a QR token, a `file_url`, an internal `_id`,
a password, or another user's identity.

---

## How a request flows

```
browser ──POST /api/chat──► requireAuth ──► per-user rate limit ──► validate
                                                                    │
                                                          chatbot.js (orchestrator)
                                                                    │
                                              ┌─────────────────────┴─────────────────────┐
                                    huggingface.js (provider)                    chatToolContract.js
                                     tool schemas in, calls out                    allowlist + arg gate
                                            │                                              │
                                     chatTools.js  ◄── identity from requireAuth, never the model
                                            │
                                        MongoDB
```

Each file has one job:

| File | Responsibility |
| --- | --- |
| `server/services/chatConfig.js` | Reads and bounds every setting. `describeChatConfig()` is the only part exposed via `/health`, and it reduces the key to a boolean |
| `server/services/chatPrompt.js` | The system prompt and the five tool schemas. Plain text, no secrets |
| `server/services/huggingface.js` | The only module that knows what a Hugging Face request looks like. Never throws; every failure becomes `{ok: false, error: {code}}` |
| `server/services/chatToolContract.js` | The security gate: allowlist, argument whitelist, id format. **No database import** — readable and testable on its own |
| `server/services/chatTools.js` | The authorized implementations, composed from the same helpers the REST routes use |
| `server/services/chatbot.js` | Prompt assembly, history bounds, the bounded tool loop, and the single user-facing failure sentence |
| `server/routes/chat.js` | `requireAuth`, rate limit, validation, and the response shape |

### Why the orchestrator does not know the wire format

`handleChatMessage()` says *"this turn may call a tool"* (`allowToolCall: true`).
Whether that becomes a native `tools` array or a `{"action": ...}` object in the
text is decided inside `huggingface.js` from `CHAT_TOOL_MODE`. These are
different questions: the closing turn of a tool loop must be tool-free, while
`CHAT_TOOL_MODE=json` must still parse actions on a turn that sends no schemas.
Conflating the two made JSON mode silently drop every action.

---

## Security rules

1. **Identity comes from the JWT, never from the request or the model.**
   `requireAuth` sets `req.authUser`; the route reads only `message` and
   `history` from the body, so a client appending `userId` or `role` changes
   nothing. `tests/chat.e2e.js` asserts this.
2. **Allowlist by identity check.** `isAllowedTool()` uses `Set.has()`. The
   implementation map is never indexed with a model-supplied string, so
   `constructor` and `__proto__` are refused like any other unknown name.
3. **One argument, validated by pattern.** Only `certificateId` is read, and it
   must match `/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/`. That excludes the Mongo
   operator document `{"$ne": null}`, dotted paths, and any whitespace.
4. **Not found is not "not yours".** A certificate the caller cannot see returns
   exactly the same shape as one that does not exist, so the assistant cannot be
   used to discover who owns what.
5. **Untrusted history is sanitised.** `system`, `developer` and `tool` entries
   are dropped, non-string content is discarded, each message is length-capped,
   and only the most recent `CHAT_MAX_MESSAGES` survive. The system prompt is
   always first — nothing a client sends can precede it.
6. **Bounded work.** `CHAT_MAX_TOOL_ROUNDS` rounds, at most 4 tool calls per
   turn, 20 rows per result, `CHAT_MAX_MESSAGE_LENGTH` per message, and one
   final tool-free turn so a model that keeps calling tools still terminates.
7. **The token is read in one place.** `huggingface.js` attaches it and it never
   appears in a log line, an error, a response, or `/health`.
8. **Logs are metadata only** — request id, user id, tool name, outcome,
   duration. Never the message, the arguments, the answer, or the key.
9. **One failure sentence.** Every upstream failure maps to
   `Sorry, I'm unable to process that request right now. Please try again.`
   A stack trace, query text or provider error body cannot reach the browser.

---

## Configuration

All optional; the assistant reports itself unconfigured rather than failing.

| Variable | Default | Purpose |
| --- | --- | --- |
| `HF_API_KEY` | — | Provider key. Falls back to `HF_TOKEN` |
| `HF_API_URL` | `https://router.huggingface.co/v1/chat/completions` | Endpoint |
| `HF_MODEL` | `meta-llama/Llama-3.1-8B-Instruct` | Model id |
| `CHAT_REASONING_EFFORT` | unset | `none`/`low`/`medium`/`high`; use `none` with thinking models |
| `HF_TIMEOUT_MS` | `20000` | Aborts a hung provider |
| `CHAT_TOOL_MODE` | `auto` | `auto`/`native` send tool schemas; `json` asks for a structured action in the text |
| `CHAT_TEMPERATURE` | `0.2` | |
| `CHAT_MAX_TOKENS` | `400` | |
| `CHAT_MAX_MESSAGES` | `10` | History turns replayed |
| `CHAT_MAX_MESSAGE_LENGTH` | `1000` | |
| `CHAT_MAX_TOOL_ROUNDS` | `3` | |
| `CHAT_RATE_LIMIT_MAX` / `CHAT_RATE_LIMIT_WINDOW_MS` | `20` / `60000` | Per authenticated user |
| `CHAT_DISABLED` | `false` | Turns the assistant off; the route answers the disabled sentence |

`GET /health` reports `{enabled, configured, model, toolMode, ...}` — never the key.

### Using a model without native tool calling

Set `CHAT_TOOL_MODE=json`. The system prompt then carries an explicit protocol
and the model replies with a single JSON object, which the adapter normalises
into the same `toolCalls` array a native call produces. The allowlist applies
identically to both.

---

## API

### `POST /api/chat`

Requires `Authorization: Bearer <jwt>`. Reads `message` and optional `history`;
every other field is ignored.

```jsonc
// request
{ "message": "Is certificate abc-123 still valid?", "history": [] }

// 200
{ "success": true, "message": "Yes — it is VALID until 2027-01-04.", "toolsUsed": ["get_certificate_status"] }
```

| Status | When |
| --- | --- |
| `400` | Empty, missing, over-long, or control-character message |
| `401` | Missing or invalid token |
| `429` | Per-user rate limit exceeded |
| `200` | Success **and** upstream failure (a friendly sentence, `success: true`) |

A provider failure is a `200` on purpose: the request was understood and
authorized, and the assistant is answering. That keeps the frontend's error path
for genuine failures (auth, rate limit, validation) instead of conflating the two.

---

## Frontend

`frontend/src/components/chat/` — a floating button that opens a right-hand
sheet. Mounted once in `App.tsx` inside `AuthProvider`, and rendered only for an
authenticated user, so the transcript resets on account change.

| File | Role |
| --- | --- |
| `Chatbot.tsx` | Auth gate and mount point |
| `ChatWindow.tsx` | State, history, error and loading handling |
| `ChatMessage.tsx` | User/assistant bubbles |
| `ChatInput.tsx` | Enter sends, Shift+Enter newlines |
| `QuickActions.tsx` | Starter questions, sent as ordinary messages |
| `lib/chatApi.ts` | The fetch wrapper, using the same token storage as the rest of the app |

---

## Tests

```bash
npm run test:chat      # 172 checks. No database, no network, no key
npm run test:chat:e2e  # 80 checks. Needs MongoDB; no network, no key
```

**`tests/chat.test.js`** covers the prompt, the argument gate, history bounds,
configuration, and the Hugging Face adapter. The adapter is exercised against a
local HTTP server that speaks the same OpenAI-compatible shape, so request
construction, native tool calls, the JSON fallback, timeouts, and every upstream
error code are all covered without stubbing the transport.

**`tests/chat.e2e.js`** covers what only a live system shows. It spawns the real
server, signs users up through the real auth flow, seeds real certificates,
grants and access requests, and then proves:

- a student cannot read another student's certificate, and cannot distinguish
  "not yours" from "does not exist";
- a revoked grant removes access immediately;
- the chat verdict matches the download route's rule, including the case where a
  revoked certificate stays downloadable for its owner but not for a
  grant-holder;
- verification reports `INTACT` by genuinely recomputing the file hash;
- a client-supplied `system` message, `userId` or `role` changes nothing;
- the rate limit is per user, not global;
- a provider error body never reaches the user.

It uses its own database (`securecertify_chat_e2e`), dropped on the way in and
out, and points `HF_API_URL` at a local fake with a fixture key — so it cannot
touch development data and cannot spend real quota.

Override the database with `CHAT_E2E_MONGO_URI` if yours is not at the default.

---

## What this deliberately does not do

- **No fine-tuning, no RAG.** The answer comes from the user's live records.
- **No model-side database access.** The model never sees a query, a document, or
  a connection string.
- **No conversation memory server-side.** History is sent by the client,
  sanitised, bounded, and dropped on the next request. Nothing is persisted.
- **No new authorization rules.** Every tool composes the helpers the REST
  routes already use, so a verdict cannot drift between chat and the page.
