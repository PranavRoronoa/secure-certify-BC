// Centralised configuration for the Secure Certificate chatbot.
//
// Single source of truth for every model/provider/generation setting so the
// model can be swapped (or the whole provider replaced) by editing the
// environment — never the code. Nothing else in the backend may read
// HF_API_KEY / HF_MODEL / HF_API_URL directly; they come through here.
//
// Security notes, deliberately mirroring the posture of services/aiExtraction.js:
//
//   * The API key is read here and nowhere else. It is never returned by any
//     exported function, never logged, and never included in a response body.
//     `describeChatConfig()` exists precisely so health checks and startup logs
//     can report *that* a key is configured without ever touching its value.
//   * Every numeric setting is range-clamped. A typo in the environment
//     (temperature=50, maxTokens=-1) degrades to a safe default instead of
//     producing an upstream error or an unbounded request.
//
// Environment (all optional; defaults are production-sane):
//
//   HF_API_KEY             Chat provider token. Falls back to HF_TOKEN, which
//                          the Python ai-service already uses, so a single
//                          token serves both subsystems. An empty value counts
//                          as unset.
//   HF_MODEL               Chat model id. Default: a Llama 3.1 8B instruct model.
//   HF_API_URL             Chat completions endpoint. Default: the Hugging
//                          Face OpenAI-compatible router.
//   HF_TIMEOUT_MS          Upstream request timeout. Default 30000.
//   CHAT_DISABLED          'true' to turn the chatbot off entirely.
//   CHAT_TEMPERATURE       Sampling temperature. Default 0.2 (deterministic).
//   CHAT_MAX_TOKENS        Completion budget. Default 400.
//   CHAT_REASONING_EFFORT  'none', 'low', 'medium' or 'high', sent as
//                          reasoning_effort. Unset by default. Use 'none' with a
//                          thinking model, or its reasoning can spend the whole
//                          completion budget before any answer.
//   CHAT_MAX_MESSAGES      Prior turns replayed to the model. Default 10.
//   CHAT_MAX_MESSAGE_LENGTH  Max characters in one user message. Default 1000.
//   CHAT_MAX_TOOL_ROUNDS   Max tool round-trips per answer. Default 3.
//   CHAT_TOOL_MODE         'auto' (native tools, JSON fallback parsed),
//                          'native' (tools only) or 'json' (structured action
//                          protocol only, for models without native support).
//   CHAT_RATE_LIMIT_MAX    Requests per window, per user. Default 20.
//   CHAT_RATE_LIMIT_WINDOW_MS  Rate-limit window. Default 60000.

const DEFAULT_MODEL = 'meta-llama/Llama-3.1-8B-Instruct';
const DEFAULT_API_URL = 'https://router.huggingface.co/v1/chat/completions';

const DEFAULT_TEMPERATURE = 0.2;
const DEFAULT_MAX_TOKENS = 400;
const DEFAULT_MAX_MESSAGES = 10;
const DEFAULT_MAX_MESSAGE_LENGTH = 1000;
const DEFAULT_MAX_TOOL_ROUNDS = 3;
const DEFAULT_TIMEOUT_MS = 30000;
const DEFAULT_RATE_LIMIT_MAX = 20;
const DEFAULT_RATE_LIMIT_WINDOW_MS = 60 * 1000;

const TOOL_MODES = new Set(['auto', 'native', 'json']);
const REASONING_EFFORTS = new Set(['none', 'low', 'medium', 'high']);

// Reads an integer env var, falling back when it is absent, unparseable or
// outside [min, max]. A nonsense value must never reach the upstream API.
function intFromEnv(raw, fallback, min, max) {
  const n = Number.parseInt(raw, 10);
  if (!Number.isInteger(n) || n < min) return fallback;
  return Math.min(n, max);
}

function floatFromEnv(raw, fallback, min, max) {
  const n = Number.parseFloat(raw);
  if (!Number.isFinite(n) || n < min) return fallback;
  return Math.min(n, max);
}

function truthy(raw) {
  return String(raw || '').trim().toLowerCase() === 'true';
}

// An empty/whitespace value is treated as unset so a blank `HF_API_KEY=` line
// in .env falls through to HF_TOKEN instead of producing an empty bearer token.
function nonEmpty(raw) {
  const s = typeof raw === 'string' ? raw.trim() : '';
  return s || null;
}

function chatConfig() {
  const toolModeRaw = String(process.env.CHAT_TOOL_MODE || 'auto').trim().toLowerCase();

  const effort = String(process.env.CHAT_REASONING_EFFORT || '').trim().toLowerCase();

  return {
    // `HF_API_KEY` is the documented name for the chatbot; `HF_TOKEN` is the
    // name the existing Python ai-service already uses, so both work and one
    // token can serve vision extraction and chat.
    apiKey: nonEmpty(process.env.HF_API_KEY) || nonEmpty(process.env.HF_TOKEN),
    model: nonEmpty(process.env.HF_MODEL) || DEFAULT_MODEL,
    apiUrl: nonEmpty(process.env.HF_API_URL) || DEFAULT_API_URL,
    timeoutMs: intFromEnv(process.env.HF_TIMEOUT_MS, DEFAULT_TIMEOUT_MS, 1000, 120000),
    temperature: floatFromEnv(process.env.CHAT_TEMPERATURE, DEFAULT_TEMPERATURE, 0, 2),
    maxTokens: intFromEnv(process.env.CHAT_MAX_TOKENS, DEFAULT_MAX_TOKENS, 64, 4096),
    maxMessages: intFromEnv(process.env.CHAT_MAX_MESSAGES, DEFAULT_MAX_MESSAGES, 0, 50),
    maxMessageLength: intFromEnv(
      process.env.CHAT_MAX_MESSAGE_LENGTH,
      DEFAULT_MAX_MESSAGE_LENGTH,
      1,
      10000,
    ),
    maxToolRounds: intFromEnv(process.env.CHAT_MAX_TOOL_ROUNDS, DEFAULT_MAX_TOOL_ROUNDS, 1, 6),
    toolMode: TOOL_MODES.has(toolModeRaw) ? toolModeRaw : 'auto',
    rateLimitMax: intFromEnv(
      process.env.CHAT_RATE_LIMIT_MAX,
      DEFAULT_RATE_LIMIT_MAX,
      1,
      1000,
    ),
    rateLimitWindowMs: intFromEnv(
      process.env.CHAT_RATE_LIMIT_WINDOW_MS,
      DEFAULT_RATE_LIMIT_WINDOW_MS,
      1000,
      60 * 60 * 1000,
    ),
    reasoningEffort: REASONING_EFFORTS.has(effort) ? effort : null,
    disabled: truthy(process.env.CHAT_DISABLED),
  };
}

// Safe, loggable view of the configuration. The key is reduced to a boolean —
// nothing here can leak the secret.
function describeChatConfig() {
  const cfg = chatConfig();
  return {
    enabled: !cfg.disabled,
    configured: Boolean(cfg.apiKey),
    model: cfg.model,
    provider: 'huggingface',
    toolMode: cfg.toolMode,
    temperature: cfg.temperature,
    maxTokens: cfg.maxTokens,
    maxMessages: cfg.maxMessages,
    maxMessageLength: cfg.maxMessageLength,
    maxToolRounds: cfg.maxToolRounds,
  };
}

export {
  chatConfig,
  describeChatConfig,
  DEFAULT_MODEL,
  DEFAULT_API_URL,
};
