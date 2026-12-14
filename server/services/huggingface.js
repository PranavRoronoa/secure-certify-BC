// Hugging Face chat adapter.
//
// The ONLY module in the backend that knows what a Hugging Face chat-completions
// request or response looks like. Everything above it (services/chatbot.js) works
// against the normalised shape returned by `completeChat()`:
//
//   { ok: true,  text, toolCalls: [{ id, name, arguments }], finishReason, usage }
//   { ok: false, error: { code, message } }
//
// So the rest of the application does not depend on Hugging Face's response
// format, and swapping providers means writing one new adapter, not touching the
// orchestrator or the tools.
//
// Design posture, matching services/aiExtraction.js:
//
//   * It never throws. Every failure — missing key, timeout, 401, 429, 5xx,
//     non-JSON body, an unexpected shape — resolves to `{ ok: false, error }`
//     with a stable code. The caller maps codes to user-facing sentences, so an
//     upstream stack trace can never reach a browser.
//   * It is the only place the provider token is read (via chatConfig) and it
//     never appears in a log line, an error message or a returned object.
//   * Tool calls are normalised from BOTH shapes seen in the wild: the native
//     OpenAI-compatible `message.tool_calls` array, and a structured
//     `{"action": ..., "arguments": {...}}` object emitted as plain text by
//     models whose endpoint has no native tool support. Both land in the same
//     `toolCalls` array, so the orchestrator has a single code path and the
//     allowlist check in services/chatTools.js applies identically to both.
//
// Nothing here executes model output. A tool call is data; whether it may run
// is decided in chatTools.js, against an allowlist, with backend authorization.

import { chatConfig } from './chatConfig.js';
import { TOOL_DEFINITIONS } from './chatPrompt.js';

const ERROR_CODES = {
  DISABLED: 'CHAT_DISABLED',
  NOT_CONFIGURED: 'CHAT_NOT_CONFIGURED',
  TIMEOUT: 'CHAT_TIMEOUT',
  UNAUTHORIZED: 'CHAT_UPSTREAM_UNAUTHORIZED',
  RATE_LIMITED: 'CHAT_UPSTREAM_RATE_LIMITED',
  UPSTREAM: 'CHAT_UPSTREAM_ERROR',
  NO_CREDITS: 'CHAT_UPSTREAM_NO_CREDITS',
  MODEL_UNAVAILABLE: 'CHAT_MODEL_UNAVAILABLE',
  MALFORMED: 'CHAT_MALFORMED_RESPONSE',
  NETWORK: 'CHAT_NETWORK_ERROR',
};

// Trims reasoning traces some hosted models emit alongside (or instead of)
// `content`. Qwen3-8B and the 27B route return `reasoning_content`; the 4B
// instruct build does not. Anything that is not a plain string is discarded
// rather than coerced, so an object can never be stringified into the answer.
function asText(value) {
  if (typeof value !== 'string') return '';
  return value.trim();
}

// Extracts a single JSON object from model text. Handles a fenced ```json block
// first, then the first balanced-looking {...} span. Deliberately narrow: it
// returns null rather than guessing, because a wrong guess here would become a
// tool invocation.
function extractJsonObject(text) {
  if (!text) return null;

  const fenced = /```(?:json)?\s*([\s\S]*?)\s*```/.exec(text);
  const candidate = fenced ? fenced[1] : text;

  const start = candidate.indexOf('{');
  const end = candidate.lastIndexOf('}');
  if (start === -1 || end <= start) return null;

  try {
    const parsed = JSON.parse(candidate.slice(start, end + 1));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch (_err) {
    return null;
  }
}

// Pulls a tool call out of the structured `{"action": ..., "arguments": {...}}`
// form. Only the two documented keys are read; anything else in the object is
// discarded here rather than reaching the dispatcher.
function parseStructuredAction(text) {
  const parsed = extractJsonObject(text);
  if (!parsed) return null;

  const name = typeof parsed.action === 'string' ? parsed.action.trim() : null;
  if (!name) return null;

  const args = parsed.arguments && typeof parsed.arguments === 'object' && !Array.isArray(parsed.arguments)
    ? parsed.arguments
    : {};

  return { id: null, name, arguments: args, source: 'structured' };
}

// Native tool calls. `function.arguments` arrives as a JSON *string* on the
// OpenAI-compatible route, but an already-parsed object on some others, so both
// are accepted. An unparseable argument blob becomes `{}` rather than `null`:
// the tool's own argument validation then rejects it, which keeps every rejection
// decision inside the allowlist module instead of here.
function parseNativeToolCalls(raw) {
  if (!Array.isArray(raw)) return [];

  const calls = [];
  for (const call of raw.slice(0, 4)) {
    const fn = call && typeof call === 'object' ? call.function : null;
    if (!fn || typeof fn.name !== 'string' || !fn.name.trim()) continue;

    let args = {};
    if (fn.arguments && typeof fn.arguments === 'object') {
      args = fn.arguments;
    } else if (typeof fn.arguments === 'string' && fn.arguments.trim()) {
      try {
        const parsed = JSON.parse(fn.arguments);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) args = parsed;
      } catch (_err) {
        args = {};
      }
    }

    calls.push({
      id: typeof call.id === 'string' ? call.id : null,
      name: fn.name.trim().slice(0, 64),
      arguments: args,
      source: 'native',
    });
  }
  return calls;
}

// The provider's machine-readable error identifier, and nothing else. The rest
// of an error body is never read into a log or a reply, because it may quote the
// prompt or the key. Anything that is not a short identifier is dropped.
async function upstreamErrorCode(res) {
  try {
    const body = await res.json();
    const code = body?.error?.code ?? body?.code;
    return typeof code === 'string' && /^[a-z_]{1,64}$/i.test(code) ? code : null;
  } catch (_err) {
    return null;
  }
}

// HTTP status -> stable error code. The distinctions are for the operator's log
// line: a rejected token, an empty account and a retired model each need a
// different action.
function codeForStatus(status, upstreamCode) {
  if (status === 401 || status === 403) return ERROR_CODES.UNAUTHORIZED;
  if (status === 402) return ERROR_CODES.NO_CREDITS;
  if (status === 429) return ERROR_CODES.RATE_LIMITED;
  if (status === 404 || /^model_not_(supported|found)$/.test(upstreamCode || '')) {
    return ERROR_CODES.MODEL_UNAVAILABLE;
  }
  return ERROR_CODES.UPSTREAM;
}

function messageForCode(code) {
  switch (code) {
    case ERROR_CODES.DISABLED:
      return 'The certificate assistant is turned off in this environment.';
    case ERROR_CODES.NOT_CONFIGURED:
      return 'The certificate assistant is not configured.';
    case ERROR_CODES.TIMEOUT:
      return 'The assistant did not respond in time.';
    case ERROR_CODES.UNAUTHORIZED:
      return 'The assistant is not authorised to reach the model provider.';
    case ERROR_CODES.RATE_LIMITED:
      return 'The assistant is being rate limited by the model provider.';
    case ERROR_CODES.NETWORK:
      return 'The assistant could not reach the model provider.';
    case ERROR_CODES.MALFORMED:
      return 'The assistant returned an unreadable response.';
    default:
      return 'The assistant is temporarily unavailable.';
  }
}

function failure(code) {
  return { ok: false, error: { code, message: messageForCode(code) } };
}

// Sends one chat turn. Resolves with the normalised result above; never rejects.
//
// `messages` must already be the final, sanitised array built by the caller
// (system prompt first, bounded history, the current user message).
//
// `options.allowToolCall` is the orchestrator's instruction for THIS turn: true
// on a working round, where the model may ask for a tool; false on the final
// closing turn, where only prose is wanted. It is deliberately NOT the same
// thing as the wire format. Whether the request advertises native `tools` and
// whether a structured `{"action": ...}` object in the text is interpreted are
// both decided by `cfg.toolMode`, because that is a property of the configured
// model rather than of the individual turn. Conflating the two used to make
// CHAT_TOOL_MODE=json silently drop every action, since a json-mode turn both
// sends no tool schemas and must still parse the model's reply.
async function completeChat(messages, options = {}) {
  const cfg = chatConfig();

  if (cfg.disabled) return failure(ERROR_CODES.DISABLED);
  if (!cfg.apiKey) return failure(ERROR_CODES.NOT_CONFIGURED);

  const allowToolCall = options.allowToolCall !== false;
  const nativeProtocol = cfg.toolMode !== 'json';
  const body = {
    model: cfg.model,
    messages,
    temperature: cfg.temperature,
    max_tokens: cfg.maxTokens,
    stream: false,
  };
  if (cfg.reasoningEffort) body.reasoning_effort = cfg.reasoningEffort;
  if (allowToolCall && nativeProtocol) {
    body.tools = TOOL_DEFINITIONS;
    body.tool_choice = 'auto';
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), cfg.timeoutMs);

  try {
    const res = await fetch(cfg.apiUrl, {
      method: 'POST',
      headers: {
        // The one and only place the provider token is attached.
        Authorization: `Bearer ${cfg.apiKey}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });

    if (!res.ok) {
      const upstreamCode = await upstreamErrorCode(res);
      const failed = failure(codeForStatus(res.status, upstreamCode));
      return { ok: false, error: { ...failed.error, status: res.status, upstreamCode } };
    }

    let payload;
    try {
      payload = await res.json();
    } catch (_err) {
      return failure(ERROR_CODES.MALFORMED);
    }

    // OpenAI-compatible shape: choices[0].message. Anything else is treated as
    // malformed rather than partially trusted.
    const choice = payload && Array.isArray(payload.choices) ? payload.choices[0] : null;
    const message = choice && typeof choice === 'object' ? choice.message : null;
    if (!message || typeof message !== 'object') return failure(ERROR_CODES.MALFORMED);

    const text = asText(message.content);

    // Native calls win when present. Otherwise, if this turn may use a tool and
    // the model has no native tool support, look for a structured action object
    // in the text (the CHAT_TOOL_MODE=json path).
    const nativeCalls = parseNativeToolCalls(message.tool_calls);
    const structured = allowToolCall && nativeCalls.length === 0 ? parseStructuredAction(text) : null;
    const toolCalls = nativeCalls.length > 0 ? nativeCalls : structured ? [structured] : [];

    return {
      ok: true,
      // A structured action is control data, never an answer: when one is parsed
      // the raw text is dropped so the JSON cannot be shown to the user verbatim.
      text: structured ? '' : text,
      toolCalls,
      finishReason: typeof choice.finish_reason === 'string' ? choice.finish_reason : null,
      usage: payload.usage && typeof payload.usage === 'object'
        ? {
          promptTokens: Number.isFinite(payload.usage.prompt_tokens) ? payload.usage.prompt_tokens : null,
          completionTokens: Number.isFinite(payload.usage.completion_tokens) ? payload.usage.completion_tokens : null,
        }
        : null,
      model: typeof payload.model === 'string' ? payload.model : cfg.model,
    };
  } catch (err) {
    if (err && err.name === 'AbortError') return failure(ERROR_CODES.TIMEOUT);
    return failure(ERROR_CODES.NETWORK);
  } finally {
    clearTimeout(timer);
  }
}

export {
  completeChat,
  ERROR_CODES,
  messageForCode,
  extractJsonObject,
  parseStructuredAction,
  parseNativeToolCalls,
};
