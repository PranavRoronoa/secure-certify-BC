// Realtime tracking client.
//
// The server mounts the tracking socket at `/ws` (server/services/realtime.js),
// NOT at the server root. That matters: a root-mounted socket collides with the
// SPA fallback in nginx's `location /`, which answers a websocket handshake
// with index.html and the socket never opens. `frontend/nginx.conf` therefore
// has a dedicated `location /ws` block carrying the Upgrade headers.
//
// One socket is shared by the whole app. Subscribers register a topic
// (`certificate:<id>` or `user:<id>`) and a callback; the socket subscribes,
// fans out, and reconnects on its own.
//
// Live updates are strictly an optimisation. Every read this file notifies about
// is also available over plain HTTP, and a dropped socket costs one missed
// refresh — so a failed connection degrades to polling rather than to a broken
// page, and nothing here is required for the tracker to be correct.

const API_URL = import.meta.env.VITE_API_URL ?? "http://localhost:3001";

/** A message pushed for a topic this client subscribed to. */
export interface TrackingPush {
  topic: string;
  action: string;
  at: string;
  actor_user_code?: string | null;
}

type Listener = (push: TrackingPush) => void;
type StatusListener = (status: RealtimeStatus) => void;

export type RealtimeStatus = "connecting" | "open" | "closed" | "unauthorized";

interface Subscription {
  topic: string;
  listener: Listener;
}

const subscriptions = new Map<string, Subscription>();
// Topics the server refused, so a reconnect does not re-request them.
const deniedTopics = new Set<string>();
const statusListeners = new Set<StatusListener>();

let socket: WebSocket | null = null;
let status: RealtimeStatus = "closed";
let reconnectAttempt = 0;
let reconnectTimer: ReturnType<typeof setTimeout> | null = null;
let manuallyClosed = false;

// Backoff is capped: a certificate tracker left open in a background tab should
// not hammer the server, but a laptop resuming from sleep should recover
// quickly, so the ceiling is a few seconds rather than a minute.
const RECONNECT_BASE_MS = 1000;
const RECONNECT_MAX_MS = 15000;
const HEARTBEAT_MS = 30000;

function socketUrl(): string {
  const token = localStorage.getItem("supabase.auth.token") || "";
  const base = API_URL
    ? API_URL.replace(/^http/, "ws")
    : `${window.location.protocol === "https:" ? "wss" : "ws"}://${window.location.host}`;
  // The token travels as a query parameter because the browser WebSocket API
  // cannot set an Authorization header. It is the same bearer token the REST
  // calls use, over the same transport, and the server rejects a revoked one.
  return `${base}/ws?token=${encodeURIComponent(token)}`;
}

function setStatus(next: RealtimeStatus) {
  if (status === next) return;
  status = next;
  for (const listener of statusListeners) listener(next);
}

function send(message: unknown) {
  if (socket && socket.readyState === WebSocket.OPEN) {
    socket.send(JSON.stringify(message));
  }
}

/** Re-subscribe to everything after a reconnect. */
function syncSubscriptions() {
  for (const topic of subscriptions.keys()) {
    send({ type: "subscribe", topic });
  }
}

function scheduleReconnect() {
  if (manuallyClosed || reconnectTimer) return;
  const delay = Math.min(RECONNECT_BASE_MS * 2 ** reconnectAttempt, RECONNECT_MAX_MS);
  reconnectAttempt += 1;
  reconnectTimer = setTimeout(() => {
    reconnectTimer = null;
    connect();
  }, delay);
}

function heartbeat() {
  send({ type: "ping" });
}

function connect() {
  if (!subscriptions.size) return;
  if (socket && (socket.readyState === WebSocket.OPEN || socket.readyState === WebSocket.CONNECTING)) return;

  manuallyClosed = false;
  setStatus("connecting");

  let ws: WebSocket;
  try {
    ws = new WebSocket(socketUrl());
  } catch {
    setStatus("closed");
    scheduleReconnect();
    return;
  }
  socket = ws;

  ws.onopen = () => {
    reconnectAttempt = 0;
    setStatus("open");
    syncSubscriptions();
    // A cheap periodic ping keeps intermediaries from culling an idle socket
    // and surfaces a half-open connection before the next real event.
    const timer = setInterval(heartbeat, HEARTBEAT_MS);
    ws.addEventListener("close", () => clearInterval(timer), { once: true });
  };

  ws.onmessage = (event) => {
    let message: { event?: string; payload?: Record<string, unknown> };
    try {
      message = JSON.parse(String(event.data));
    } catch {
      return;
    }

    if (message.event === "unauthorized") {
      setStatus("unauthorized");
      return;
    }
    // The server checks every certificate subscription against the same
    // grant logic as the REST read, so a denied subscribe is a real 403 in
    // socket form — most often a grant that was revoked while the tab was open.
    // Drop the topic so the client stops re-asking on every reconnect, and let
    // the HTTP read surface the error to the user.
    if (message.event === "subscribe_denied" && message.payload?.topic) {
      subscriptions.delete(String(message.payload.topic));
      deniedTopics.add(String(message.payload.topic));
      if (subscriptions.size === 0) {
        manuallyClosed = true;
        socket?.close(1000, "No permitted subscriptions");
        socket = null;
        setStatus("closed");
      }
      return;
    }
    if (message.event !== "tracking" || !message.payload?.topic) return;

    const topic = String(message.payload.topic);
    const subscription = subscriptions.get(topic);
    if (!subscription) return;

    subscription.listener({
      topic,
      action: String(message.payload.action ?? ""),
      at: String(message.payload.at ?? ""),
      actor_user_code: (message.payload.actor_user_code as string | null) ?? null,
    });
  };

  ws.onclose = () => {
    socket = null;
    // 'unauthorized' means the token is gone or revoked; reconnecting with it
    // would fail identically, so stop and let the auth layer re-establish.
    if (status !== "unauthorized") setStatus("closed");
    scheduleReconnect();
  };

  ws.onerror = () => {
    // `onclose` always follows, which is where reconnection is handled.
  };
}

/**
 * Subscribes to a topic. Returns an unsubscribe function.
 *
 * The socket is opened lazily on the first subscription and closed once the
 * last one is removed, so a user who never visits a tracker never opens one.
 */
export function subscribeTracking(topic: string, listener: Listener): () => void {
  const existing = subscriptions.get(topic);
  if (existing) {
    // Re-subscribing to a live topic replaces the listener rather than
    // stacking, so a re-render cannot cause duplicate invalidations.
    existing.listener = listener;
    return () => unsubscribeTracking(topic);
  }

  // A denial is remembered for this page's lifetime only: if the grant is
  // reinstated the user can reload to pick tracking back up.
  if (deniedTopics.has(topic)) return () => {};

  subscriptions.set(topic, { topic, listener });
  connect();
  send({ type: "subscribe", topic });

  return () => unsubscribeTracking(topic);
}

function unsubscribeTracking(topic: string) {
  if (!subscriptions.delete(topic)) return;
  send({ type: "unsubscribe", topic });

  if (subscriptions.size === 0 && socket) {
    manuallyClosed = true;
    if (reconnectTimer) {
      clearTimeout(reconnectTimer);
      reconnectTimer = null;
    }
    socket.close(1000, "No longer tracking");
    socket = null;
    setStatus("closed");
  }
}

/** Observes connection state, for the "live"/"reconnecting" indicator. */
export function onRealtimeStatus(listener: StatusListener): () => void {
  statusListeners.add(listener);
  listener(status);
  return () => {
    statusListeners.delete(listener);
  };
}

export function getRealtimeStatus(): RealtimeStatus {
  return status;
}

/**
 * Drops the socket without unsubscribing. Used when the session changes, so a
 * new user never inherits the previous user's subscriptions on the same socket.
 */
export function resetRealtime() {
  manuallyClosed = true;
  if (reconnectTimer) {
    clearTimeout(reconnectTimer);
    reconnectTimer = null;
  }
  subscriptions.clear();
  deniedTopics.clear();
  if (socket) {
    socket.close(1000, "Session changed");
    socket = null;
  }
  reconnectAttempt = 0;
  setStatus("closed");
}
