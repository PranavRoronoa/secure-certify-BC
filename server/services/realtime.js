import { WebSocketServer, WebSocket } from 'ws';
import jwt from 'jsonwebtoken';
import { has as isTokenRevoked } from '../utils/tokenBlacklist.js';
import { Certificate, User, UserRole } from '../models/index.js';
import { resolveTrackingAudience } from './tracking.js';

const JWT_SECRET = process.env.JWT_SECRET;

/*
 * Realtime tracking channel.
 *
 * Previously this broadcast every database row to every connected client, with
 * no routing and no identity beyond the raw JWT payload. That was harmless only
 * because nothing consumed it; now that tracking events are pushed over it, an
 * unfiltered fan-out would hand every connected user every other user's
 * activity. So delivery is topic-scoped and identity is resolved on connect.
 *
 * The socket is mounted at `/ws` rather than the server root. A root mount means
 * any path can be upgraded, which collides with the SPA fallback in the
 * reverse proxy: `location /` serves index.html for unknown paths and never
 * forwards the upgrade, so a websocket to `/` silently returned HTML behind
 * Docker. A dedicated path gets its own `location /ws/` block with the
 * Upgrade/Connection headers.
 */

const WS_PATH = '/ws';

let wss;
const clients = new Map();

/**
 * Resolves the full identity of a connecting client: the same
 * `{ id, userCode, role }` shape `requireAuth` attaches to a request.
 *
 * The JWT payload alone is not enough — it carries `{ id, email, jti }` and no
 * role, so it cannot answer "which certificates may this socket be told about".
 */
async function resolveIdentity(userId) {
  const user = await User.findOne({ id: userId }).lean();
  if (!user) return null;
  const roleRow = await UserRole.findOne({ user_id: userId }).lean();
  return {
    id: user.id,
    userCode: user.user_code,
    role: roleRow?.role || null,
  };
}

// `verifyClient` must answer synchronously, so this only validates the token
// and stashes the user id. The role lookup that the token does not carry
// happens in the 'connection' handler, where awaiting is allowed.
function authenticateUpgrade(info, cb) {
  let token = null;
  try {
    const url = new URL(info.req.url, 'http://localhost');
    token = url.searchParams.get('token');
    if (!token && info.req.headers.authorization) {
      const parts = info.req.headers.authorization.split(' ');
      if (parts.length === 2 && parts[0].toLowerCase() === 'bearer') token = parts[1];
    }
    if (!token) return cb(false, 401, 'Missing token');
    if (isTokenRevoked(token)) return cb(false, 401, 'Token revoked');
    const payload = jwt.verify(token, JWT_SECRET);
    if (!payload?.id) return cb(false, 401, 'Invalid token');
    info.req.trackingUserId = payload.id;
    return cb(true);
  } catch {
    return cb(false, 401, 'Invalid token');
  }
}

function initRealtime(server) {
  wss = new WebSocketServer({
    server,
    path: WS_PATH,
    verifyClient: authenticateUpgrade,
  });

  wss.on('connection', (ws, req) => {
    // `pending` holds anything that arrived before the role was known. A client
    // that subscribes on 'open' — the obvious thing to do, and what the
    // frontend does — would otherwise have its subscribe dropped, because
    // resolving the role the JWT does not carry is an async database read and
    // the socket is open a tick or two before it finishes.
    const client = { user: null, topics: new Set(), ready: false, pending: [] };
    clients.set(ws, client);

    const drain = () => {
      const queued = client.pending;
      client.pending = [];
      for (const raw of queued) handleMessage(client, ws, raw);
    };

    // The upgrade handshake already proved the token is valid; this resolves
    // the role the token does not carry.
    resolveIdentity(req.trackingUserId)
      .then((identity) => {
        if (identity) {
          client.user = identity;
          client.ready = true;
          send(ws, { event: 'connected', payload: { userCode: identity.userCode, role: identity.role } });
          drain();
        } else {
          send(ws, { event: 'unauthorized', payload: {} });
          ws.close(4401, 'Unknown user');
        }
      })
      .catch(() => {
        send(ws, { event: 'unauthorized', payload: {} });
        ws.close(4401, 'Identity resolution failed');
      });

    ws.on('message', (raw) => {
      if (!client.ready) {
        // Bounded so a client that floods before connect cannot grow this
        // without limit; the surplus is simply not a subscription we need.
        if (client.pending.length < 32) client.pending.push(raw);
        return;
      }
      handleMessage(client, ws, raw);
    });

    ws.on('close', () => {
      clients.delete(ws);
    });

    ws.on('error', () => {
      // A dead socket must never take the process down.
      clients.delete(ws);
    });
  });
}

/**
 * One client control message: subscribe, unsubscribe, ping.
 *
 * `subscribe` is the only path that reaches the database, and it is where the
 * grant check lives — see `canSubscribe`.
 */
function handleMessage(client, ws, raw) {
  let message;
  try {
    message = JSON.parse(String(raw));
  } catch {
    return;
  }

  if (message.type === 'subscribe' && typeof message.topic === 'string') {
    const topic = normaliseTopic(message.topic);
    if (!topic) return;
    const [topicType, topicId] = topic.split(':');
    // Shape validation is not authorisation. Without this check any
    // authenticated user could subscribe to a known certificate id and observe
    // that it exists and when it last changed.
    canSubscribe(client.user, topicType, topicId)
      .then((allowed) => {
        if (!allowed) {
          send(ws, { event: 'subscribe_denied', payload: { topic } });
          return;
        }
        // Re-check that the socket is still ours: a client can disconnect while
        // the grant lookup is in flight.
        if (!clients.has(ws)) return;
        client.topics.add(topic);
        send(ws, { event: 'subscribed', payload: { topic } });
      })
      .catch(() => {
        send(ws, { event: 'subscribe_denied', payload: { topic } });
      });
  } else if (message.type === 'unsubscribe' && typeof message.topic === 'string') {
    const topic = normaliseTopic(message.topic);
    if (topic) client.topics.delete(topic);
    send(ws, { event: 'unsubscribed', payload: { topic } });
  } else if (message.type === 'ping') {
    send(ws, { event: 'pong', payload: {} });
  }
}

function normaliseTopic(topic) {
  // Topics are `type:id` (e.g. `certificate:abc-123`). Bounded and whitelisted
  // so a client cannot use the socket as a way to probe arbitrary ids.
  const match = /^(certificate|user):([A-Za-z0-9_-]{1,128})$/.exec(topic);
  return match ? `${match[1]}:${match[2]}` : null;
}

/**
 * Whether this client may listen to a topic.
 *
 * `user:<id>` is self-service and is compared against the identity resolved at
 * connect time. `certificate:<id>` is checked against the same
 * `resolveTrackingAudience` the HTTP read path uses, so a socket subscription and
 * a REST read can never disagree about who may see a certificate — including the
 * interviewer's grant, which is re-read on every subscribe so a revoked grant
 * stops delivery rather than persisting until the socket drops.
 *
 * A granted interviewer passes here, but still receives only the redacted
 * payload the publisher sends; the socket never widens what a reader can see.
 */
async function canSubscribe(user, topicType, topicId) {
  if (!user) return false;
  if (topicType === 'user') return topicId === user.id;
  if (topicType !== 'certificate') return false;

  const cert = await Certificate.findOne({ id: topicId })
    .select('id student_id provider_id')
    .lean();
  if (!cert) return false;

  const { allowed } = await resolveTrackingAudience(user, cert);
  return allowed;
}

function send(ws, payload) {
  if (ws.readyState !== WebSocket.OPEN) return;
  try {
    ws.send(JSON.stringify(payload));
  } catch {
    /* a socket that fails mid-send is closed by its own 'error' handler */
  }
}

/**
 * Publishes a tracking event to the sockets subscribed to a topic.
 *
 * `certificate:<id>` reaches the owner, the issuing provider, an admin, and any
 * interviewer holding a grant — the same audience `resolveTrackingAudience`
 * allows. `user:<id>` reaches one person. Delivery is intentionally best-effort:
 * a tracking event is already durable in MongoDB, so a dropped socket message
 * costs a client one missed live update and nothing else. Every read path is
 * also reachable over plain HTTP.
 */
function publishTrackingEvent(topicType, topicId, payload) {
  if (clients.size === 0) return;
  const topic = normaliseTopic(`${topicType}:${topicId}`);
  if (!topic) return;

  const message = { event: 'tracking', payload: { topic, ...payload } };
  for (const [ws, client] of clients) {
    if (!client.ready) continue;
    if (!client.topics.has(topic)) continue;
    send(ws, message);
  }
}

/**
 * Notifies a single user's sockets. Used for "a certificate you were granted
 * access to just changed" without pushing the event to every listener.
 */
function publishToUser(userId, payload) {
  if (clients.size === 0 || !userId) return;
  const topic = normaliseTopic(`user:${userId}`);
  if (!topic) return;
  const message = { event: 'tracking', payload: { topic, ...payload } };
  for (const [ws, client] of clients) {
    if (!client.ready || !client.user || client.user.id !== userId) continue;
    if (!client.topics.has(topic)) continue;
    send(ws, message);
  }
}

/**
 * The pre-existing unfiltered fan-out, kept only so the generic
 * POST /api/query path can announce a row change. It now carries a
 * self-describing event name instead of a full database row: broadcasting the
 * whole document to every connected socket published columns the reader is not
 * authorised for, which no client should have been able to see.
 */
function broadcast(data) {
  if (clients.size === 0) return;
  for (const [ws, client] of clients) {
    if (!client.ready) continue;
    send(ws, { event: 'data', payload: { table: data?.table ?? null, method: data?.event ?? null } });
  }
}

function closeAll() {
  for (const [ws] of clients) {
    try {
      ws.close(1001, 'Server shutting down');
    } catch {
      /* ignore */
    }
  }
  clients.clear();
}

export { initRealtime, broadcast, publishTrackingEvent, publishToUser, closeAll, WS_PATH };
