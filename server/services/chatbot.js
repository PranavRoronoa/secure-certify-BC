// Chatbot orchestrator.
//
// Sits between the HTTP route and the model provider, and owns the parts of the
// conversation that are policy rather than plumbing:
//
//   * builds the message array (system prompt, bounded history, current turn);
//   * runs the tool round-trip loop;
//   * hands every proposed action to services/chatTools.js, which is the only
//     thing allowed to touch application data;
//   * maps every failure to a short, safe sentence.
//
// What it deliberately does NOT do: authenticate, authorize, or decide what data
// the user may see. Those happen upstream (requireAuth) and downstream
// (chatTools). By the time a request reaches this file the caller is already an
// authenticated `req.authUser`, and the model still cannot widen its own access.
//
// The model is a guest here. It contributes language; every fact in the answer
// originates in a tool result or in the static system prompt.

import { completeChat, parseStructuredAction } from './huggingface.js';
import { chatConfig } from './chatConfig.js';
import { SYSTEM_PROMPT_WITH_TOOLS, JSON_TOOL_PROTOCOL } from './chatPrompt.js';

const HISTORY_ROLES = new Set(['user', 'assistant']);

// One generic sentence for every upstream failure. The specifics of why a model
// call failed (bad key, timeout, 429, malformed body) are useful to an operator
// in the log line and useless — and mildly informative to an attacker — in a
// chat bubble. The route surfaces this string verbatim.
const GENERIC_FAILURE = "Sorry, I'm unable to process that request right now. Please try again.";

// Bounds the work a single request can cause. The loop is capped at
// maxToolRounds, and each turn can request at most a few tools, so the total
// number of tool invocations per request is small and known.
const MAX_TOOL_CALLS_PER_TURN = 4;

// Failures that a second attempt cannot change: they need an operator.
const PERMANENT_FAILURES = new Set([
  'CHAT_DISABLED',
  'CHAT_NOT_CONFIGURED',
  'CHAT_UPSTREAM_UNAUTHORIZED',
  'CHAT_UPSTREAM_NO_CREDITS',
  'CHAT_MODEL_UNAVAILABLE',
]);

// Only these two roles may appear in replayed history. A `system`, `developer` or
// `tool` message arriving from the client is dropped rather than forwarded, so a
// client cannot append its own system prompt ahead of ours or forge a tool
// result to prime the model.
function sanitiseHistory(rawHistory, maxMessages, maxMessageLength) {
  if (!Array.isArray(rawHistory) || maxMessages <= 0) return [];

  // Inspect only the tail: a client could post a megabyte-long array, and we
  // only ever keep the last maxMessages entries anyway.
  const window = rawHistory.slice(-(maxMessages + 20));

  const cleaned = [];
  for (const entry of window) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    if (!HISTORY_ROLES.has(entry.role)) continue;
    if (typeof entry.content !== 'string') continue;

    const content = entry.content.trim();
    if (!content) continue;

    cleaned.push({ role: entry.role, content: content.slice(0, maxMessageLength) });
  }

  // Keep the MOST RECENT turns, and do it after filtering so that a run of
  // malformed trailing entries cannot push the budget below what the caller
  // asked for.
  return cleaned.slice(-maxMessages);
}

// The final message array, in the one order that matters: our system prompt,
// first, always. Nothing after it can change the rules above it, and the
// backend enforces those rules regardless.
function buildMessages({ message, history }) {
  const cfg = chatConfig();
  // The prompt states the protocol the configured model can actually speak: the
  // native one when the endpoint takes tool schemas, the JSON one otherwise.
  const system = cfg.toolMode === 'json'
    ? `${SYSTEM_PROMPT_WITH_TOOLS}${JSON_TOOL_PROTOCOL}`
    : SYSTEM_PROMPT_WITH_TOOLS;

  const messages = [{ role: 'system', content: system }];

  let replay = sanitiseHistory(history, cfg.maxMessages, cfg.maxMessageLength);

  // The client is expected to send prior turns only. Tolerate a client that
  // included the current turn as the last entry rather than duplicating it.
  const last = replay[replay.length - 1];
  if (last && last.role === 'user' && last.content === message) replay = replay.slice(0, -1);

  messages.push(...replay);
  messages.push({ role: 'user', content: message });
  return messages;
}

// Serialises a tool result for the model. Only the sanitized `data` the tool
// built is sent — never the raw Mongo record, and never the error's internal
// code, which is for the log, not the model.
function toolResultContent(result) {
  return JSON.stringify(result.ok ? { ok: true, ...result.data } : { ok: false, error: result.error.message });
}

// The tool layer (services/chatTools.js) is the only module here that reaches
// the database — transitively, through the existing lifecycle → tracking → db
// chain — so it is loaded on first use rather than at import time. That keeps
// this orchestrator, and its unit tests, importable without MongoDB running.
let cachedToolRunner = null;

async function resolveToolRunner(injected) {
  if (typeof injected === 'function') return injected;
  if (!cachedToolRunner) {
    const mod = await import('./chatTools.js');
    cachedToolRunner = mod.runChatTool;
  }
  return cachedToolRunner;
}

/**
 * Handles one authenticated chat turn.
 *
 * @param {object}  params
 * @param {object}  params.authUser   `req.authUser` from requireAuth. Required.
 * @param {string}  params.message    The user's message. Required, pre-validated.
 * @param {Array}   [params.history]  Prior turns, untrusted, sanitised here.
 * @param {string}  [params.requestId] Correlation id for the log line.
 * @param {Function} [params.completion] Test seam: overrides completeChat.
 * @param {Function} [params.toolRunner] Test seam: overrides runChatTool. Lets
 *        the tool-loop and dispatch rules be tested without a database; the
 *        authorization rules inside runChatTool are covered by tests/chat.e2e.js
 *        against a live MongoDB.
 * @returns {Promise<{ok: boolean, message: string, toolsUsed: string[]}>}
 */
async function handleChatMessage({
  authUser,
  message,
  history,
  requestId,
  completion = completeChat,
  toolRunner,
} = {}) {
  const startedAt = Date.now();
  const complete = typeof completion === 'function' ? completion : completeChat;

  const log = (extra) => {
    // Metadata only, deliberately: request id, user id, tool names, outcome and
    // duration. Never the message, the tool arguments, the answer, the token or
    // the model provider's key.
    console.log('chat', JSON.stringify({
      requestId: requestId || null,
      userId: authUser && authUser.id ? authUser.id : null,
      ...extra,
      durationMs: Date.now() - startedAt,
    }));
  };

  if (!authUser || !authUser.id) {
    return { ok: false, message: GENERIC_FAILURE, toolsUsed: [] };
  }

  const cfg = chatConfig();
  const messages = buildMessages({ message, history });
  const toolsUsed = [];
  let lastError = null;

  // The tool loop. Each iteration either produces the answer or makes progress
  // toward it; `maxToolRounds` is a hard stop so a model that keeps calling
  // tools cannot spin.
  for (let round = 0; round < cfg.maxToolRounds; round += 1) {
    const turn = await complete(messages, { allowToolCall: true });

    if (!turn || turn.ok !== true) {
      lastError = turn && turn.error ? turn.error : { code: 'CHAT_UNKNOWN', message: GENERIC_FAILURE };
      log({
        outcome: 'model_error',
        code: lastError.code,
        upstreamStatus: lastError.status,
        upstreamCode: lastError.upstreamCode || undefined,
        model: cfg.model,
        round,
      });
      break;
    }

    if (!Array.isArray(turn.toolCalls) || turn.toolCalls.length === 0) {
      const answer = normaliseAnswer(turn.text);
      if (answer) {
        log({ outcome: 'answered', toolsUsed, round });
        return { ok: true, message: answer, toolsUsed };
      }
      // An empty or whitespace-only completion is treated as no answer at all
      // rather than passed through as an empty bubble.
      lastError = { code: 'CHAT_EMPTY', message: GENERIC_FAILURE };
      log({ outcome: 'empty_completion', toolsUsed, round });
      break;
    }

    const runTool = await resolveToolRunner(toolRunner);

    for (const call of turn.toolCalls.slice(0, MAX_TOOL_CALLS_PER_TURN)) {
      const result = await runTool(call.name, call.arguments, authUser);
      if (result.ok) toolsUsed.push(call.name);

      log({
        outcome: 'tool',
        tool: typeof call.name === 'string' ? call.name.slice(0, 40) : 'malformed',
        toolOk: result.ok,
        toolErrorCode: result.ok ? null : result.error.code,
        round,
      });

      const content = toolResultContent(result);

      if (call.source === 'native') {
        // Proper OpenAI-shaped tool round-trip. The assistant turn is replayed
        // with the calls it made so the model can match results to requests.
        messages.push({
          role: 'assistant',
          content: typeof turn.text === 'string' && turn.text ? turn.text : null,
          tool_calls: [{
            id: call.id || `call_${round}_${toolsUsed.length}`,
            type: 'function',
            function: { name: call.name, arguments: JSON.stringify(call.arguments || {}) },
          }],
        });
        messages.push({ role: 'tool', tool_call_id: call.id || `call_${round}_${toolsUsed.length}`, content });
      } else {
        // Structured-action path: the model emitted JSON as its reply, so the
        // result is fed back as a plain turn. Sentences are fixed here, never
        // built from user input.
        messages.push({
          role: 'user',
          content: `TOOL_RESULT ${call.name}: ${content}\n\nGive your answer to the user now, in plain language.`,
        });
      }
    }
  }

  // Whatever went wrong — the model errored, it returned an empty completion, or
  // it spent every round calling tools without producing prose — one last,
  // tool-free turn gives it a chance to answer with what it already has. If that
  // fails too, the user gets the generic line.
  const finalTurn = lastError && PERMANENT_FAILURES.has(lastError.code)
    ? null
    : await complete(messages, { allowToolCall: false });
  const answer = finalTurn && finalTurn.ok === true ? normaliseAnswer(finalTurn.text) : '';
  if (answer) {
    log({ outcome: 'answered_after_recovery', toolsUsed, code: lastError ? lastError.code : null });
    return { ok: true, message: answer, toolsUsed };
  }

  log({ outcome: 'failed', toolsUsed, code: lastError ? lastError.code : 'CHAT_EXHAUSTED' });
  return { ok: false, message: GENERIC_FAILURE, toolsUsed };
}

// Final guard on whatever the model produced before it becomes a chat bubble.
// Caps the length, and strips a leading "Assistant:" style prefix the model
// sometimes adds. It deliberately does NOT try to redact secrets by pattern —
// there is nothing in the model's context to redact, and a half-working secret
// scrubber is worse than none. The key never enters the prompt in the first
// place.
//
// A structured action object is control data, never an answer, so it is treated
// as "no answer" even on a turn where tool calls are not being accepted. Without
// that, a model that obeys the JSON protocol but is cut off mid-loop would print
// its own `{"action": ...}` into the chat bubble.
function normaliseAnswer(text) {
  if (typeof text !== 'string') return '';
  const trimmed = text.trim();
  if (!trimmed) return '';
  if (parseStructuredAction(trimmed)) return '';
  return trimmed
    .replace(/^(assistant|bot)\s*:\s*/i, '')
    .slice(0, 4000)
    .trim();
}

export { handleChatMessage, sanitiseHistory, buildMessages, normaliseAnswer, GENERIC_FAILURE };
