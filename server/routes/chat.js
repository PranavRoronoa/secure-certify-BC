// POST /api/chat — the certificate assistant.
//
//   request ─► requireAuth ─► chatLimiter ─► validate ─► chatbot service ─► HF
//                                                                              │
//                                            tools ◄── chatTools (owns authz) ◄─┘
//
// Handlers live inline in this file, matching every other route in the project.
// The request-scoped identity (`req.authUser`) is established by requireAuth and
// is the only identity the tool layer ever sees.

import express from 'express';
import { requireAuth } from '../middleware/authorize.js';
import { rateLimit } from '../utils/rateLimit.js';
import { handleChatMessage } from '../services/chatbot.js';
import { chatConfig } from '../services/chatConfig.js';

// Control characters (NUL, escape sequences, DEL) have no place in a chat message
// and are a favourite way to smuggle text past naive splitting or filtering.
// Built from escapes so the source file itself stays plain ASCII.
const CONTROL_CHARACTERS = new RegExp('[\\u0000-\\u0008\\u000b\\u000c\\u000e-\\u001f\\u007f]');

const router = express.Router();

// Per-user, not per-IP: a shared office NAT should not exhaust one person's
// budget, and an authenticated user is already a known principal. Registered
// AFTER requireAuth so `req.authUser` exists for the keyFn; the `req.ip`
// fallback keeps the limiter working if the order is ever changed.
const chatLimiter = rateLimit({
  windowMs: chatConfig().rateLimitWindowMs,
  max: chatConfig().rateLimitMax,
  keyFn: (req) => (req.authUser && req.authUser.id) || req.ip,
});

router.post('/chat', requireAuth, chatLimiter, async (req, res) => {
  const cfg = chatConfig();
  const requestId = req.headers['x-request-id'] || `chat_${Date.now().toString(36)}`;

  const body = req.body;
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return res.status(400).json({ error: 'Send a JSON object with a "message" field.' });
  }

  // The only field read from the request is `message`, plus an optional history
  // array. `userId`, `email`, `role` and anything else a client might append are
  // never read: the caller is already identified by their verified JWT, and
  // ignoring the rest is what makes that guarantee hold.
  const rawMessage = typeof body.message === 'string' ? body.message : '';
  const message = rawMessage.trim();

  if (!message) {
    return res.status(400).json({ error: 'Please type a message before sending.' });
  }
  if (message.length > cfg.maxMessageLength) {
    return res.status(400).json({
      error: `Your message is too long. Please keep it under ${cfg.maxMessageLength} characters.`,
    });
  }
  if (CONTROL_CHARACTERS.test(message)) {
    return res.status(400).json({ error: 'Your message contains unsupported characters.' });
  }

  // `history` is optional. Anything that is not an array is ignored rather than
  // rejected, so a client-side bug degrades to a stateless answer instead of an
  // error. The array itself is re-sanitised in the chatbot service — in
  // particular, any `system` message in it is dropped.
  const history = Array.isArray(body.history) ? body.history : [];

  try {
    const result = await handleChatMessage({
      authUser: req.authUser,
      message,
      history,
      requestId: String(requestId).slice(0, 100),
    });

    // A model-side failure is still a successful HTTP exchange: the request was
    // understood and authorised, and the assistant is answering with a friendly
    // line. 200 keeps the frontend's single error path for genuine failures
    // (auth, rate limit, validation) instead of conflating the two.
    return res.json({
      success: true,
      message: result.message,
      toolsUsed: result.toolsUsed,
    });
  } catch (err) {
    // Nothing from `err` reaches the client: a Mongoose or fetch error can carry
    // query text, collection names and connection strings.
    console.error('Chat request error:', { requestId, userId: req.authUser?.id, message: err && err.message });
    return res.json({
      success: true,
      message: "Sorry, I'm unable to process that request right now. Please try again.",
      toolsUsed: [],
    });
  }
});

export default router;
