// The chatbot's tool contract — the pure, database-free half of the tool layer.
//
// Everything in this file is a *gate*: which actions may run, and which
// arguments they may be given. It contains no database access, no authorization
// logic and no I/O, which is deliberate. Two reasons:
//
//   1. It is the part of the chatbot that has to be right. A module this small
//      can be read end-to-end and asserted on directly, and
//      tests/chat.test.js can exercise every hostile input against it without a
//      running MongoDB.
//   2. It keeps the orchestrator (services/chatbot.js) importable without a
//      database, since services/chatTools.js transitively opens a connection
//      through the existing lifecycle → tracking → db chain.
//
// The gate is deliberately allowlist-shaped rather than deny-list-shaped. A name
// must appear in TOOL_ALLOWLIST to be dispatched, so adding a capability to the
// chatbot is always a deliberate edit here, and anything the model invents —
// including anything resembling SQL, a Mongo filter, a shell command, a URL or
// code — fails by not being on the list.

import { TOOL_DEFINITIONS } from './chatPrompt.js';

// Derived from the schema the model is shown, so the two cannot drift.
const TOOL_ALLOWLIST = TOOL_DEFINITIONS.map((t) => t.function.name);

// Certificate ids in this schema are UUIDs, but the model and the user both talk
// about them loosely, so the validator is shape-based rather than UUID-only.
// What it must guarantee is narrow and absolute: a plain string of safe
// characters. A value matching this can never be a Mongo operator document such
// as `{"$ne": null}`, and can never contain a dot that would walk into a nested
// document path.
const CERTIFICATE_ID_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

/**
 * Reduces whatever the model produced to the single argument any tool accepts.
 *
 * This is also where a hallucinated identity is dropped. There is no `userId`
 * parameter for a tool to receive, so a model that invents one changes nothing:
 * the key is not forwarded, and the caller is always the `authUser` derived from
 * the verified JWT by requireAuth.
 */
function sanitiseArguments(raw) {
  const args = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const candidate = typeof args.certificateId === 'string' ? args.certificateId.trim() : '';
  const valid = CERTIFICATE_ID_PATTERN.test(candidate);

  return {
    certificateId: valid ? candidate : null,
    // Distinguishing "no id given" from "id given but malformed" lets a tool
    // answer differently: one is a clarifying question, the other is not-found.
    certificateIdProvided: candidate.length > 0,
    certificateIdValid: valid,
  };
}

/** Identity check against the allowlist. Never used for dynamic dispatch. */
function isAllowedTool(name) {
  return typeof name === 'string' && TOOL_ALLOWLIST.includes(name);
}

/** The uniform refusal for anything not on the list. */
function toolNotAllowed() {
  return {
    ok: false,
    error: {
      code: 'TOOL_NOT_ALLOWED',
      message: 'That action is not available. Use one of the approved application tools.',
    },
  };
}

export {
  TOOL_ALLOWLIST,
  CERTIFICATE_ID_PATTERN,
  sanitiseArguments,
  isAllowedTool,
  toolNotAllowed,
};
