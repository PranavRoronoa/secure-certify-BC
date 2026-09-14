import { WebSocketServer, WebSocket } from 'ws';
import jwt from 'jsonwebtoken';
import { has as isTokenRevoked } from '../utils/tokenBlacklist.js';

const JWT_SECRET = process.env.JWT_SECRET;

let wss;
const clients = new Map();

function authenticateUpgrade(info, cb) {
  try {
    let token = null;
    const url = new URL(info.req.url, 'http://localhost');
    token = url.searchParams.get('token');
    if (!token && info.req.headers.authorization) {
      const parts = info.req.headers.authorization.split(' ');
      if (parts.length === 2 && parts[0].toLowerCase() === 'bearer') token = parts[1];
    }
    if (!token) return cb(false, 401, 'Missing token');
    if (isTokenRevoked(token)) return cb(false, 401, 'Token revoked');
    const payload = jwt.verify(token, JWT_SECRET);
    info.req.authUser = payload;
    cb(true);
  } catch (err) {
    cb(false, 401, 'Invalid token');
  }
}

function initRealtime(server) {
  wss = new WebSocketServer({
    server,
    verifyClient: authenticateUpgrade,
  });

  wss.on('connection', (ws, req) => {
    const user = req.authUser || {};
    clients.set(ws, { user });

    ws.on('message', (message) => {
      // Future: subscribe to user-specific certificate events
    });

    ws.on('close', () => {
      clients.delete(ws);
    });
  });
}

function broadcast(data) {
  if (clients.size === 0) return;

  const payload = JSON.stringify(data);
  for (const [ws] of clients) {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(payload);
    }
  }
}

export { initRealtime, broadcast };