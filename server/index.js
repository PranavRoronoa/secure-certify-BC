import express from 'express';
import cors from 'cors';
import http from 'http';
import mongoose from 'mongoose';

// Import models first so all schemas (and their indexes) are registered
// before any route runs.
import './models/index.js';

import { router as authRouter } from './routes/auth.js';
import storageRouter from './routes/storage.js';
import dataRouter from './routes/data.js';
import certificateAccessRouter from './routes/certificateAccess.js';
import certificateTrackingRouter from './routes/certificateTracking.js';
import certificateVerificationRouter from './routes/certificateVerification.js';
import adminRouter from './routes/admin.js';
import studentSearchRouter from './routes/studentSearch.js';
import chatRouter from './routes/chat.js';
import securityRouter from './routes/security.js';
import blockchainDemoRouter from './routes/blockchainDemo.js';
import { initRealtime, closeAll, WS_PATH } from './services/realtime.js';
import { describeChatConfig } from './services/chatConfig.js';
import { ready as dbReady } from './db.js';

const app = express();
const server = http.createServer(app);

// Behind a reverse proxy every connection comes from the proxy's address, so
// all clients would share one rate limit. TRUST_PROXY_HOPS is the number of
// proxies in front of this server; the client address is then taken from
// X-Forwarded-For. Leave it unset when clients connect directly, or they could
// forge the header and escape the limits.
const proxyHops = Number(process.env.TRUST_PROXY_HOPS);
if (Number.isInteger(proxyHops) && proxyHops > 0) app.set('trust proxy', proxyHops);

// CORS — the frontend dev server (Vite :8081 / Tauri) and the Vite preview
// server (:4173) are the only browser origins accepted by default. Vite binds
// host "::", so IPv6-loopback forms are included too. Any extra origin (a LAN
// IP, tunnel URL, or custom port) can be added with CORS_ORIGINS, a
// comma-separated list. Requests without an Origin header (curl, tests,
// server-to-server) are always allowed.
const DEFAULT_ALLOWED_ORIGINS = [
  'http://localhost:8081',
  'http://127.0.0.1:8081',
  'http://[::1]:8081',
  'http://localhost:4173',
  'http://127.0.0.1:4173',
  'http://[::1]:4173',
];
const EXTRA_ORIGINS = (process.env.CORS_ORIGINS || '')
  .split(',')
  .map((o) => o.trim())
  .filter(Boolean);
const ALLOWED_ORIGINS = [...DEFAULT_ALLOWED_ORIGINS, ...EXTRA_ORIGINS];
const corsOptions = {
  origin(origin, callback) {
    // Allow requests with no Origin header (curl, server-to-server, tests).
    if (!origin || ALLOWED_ORIGINS.includes(origin)) {
      return callback(null, true);
    }
    const err = new Error(`Origin not allowed by CORS: ${origin}`);
    err.origin = origin;
    return callback(err);
  },
  credentials: true,
};

app.use(cors(corsOptions));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Health check — used by Docker/orchestration to gate readiness. Reports 200
// only when MongoDB is connected (readyState 1), 503 otherwise. No auth: it
// exposes nothing sensitive, only liveness and DB connectivity.
app.get('/health', (req, res) => {
  const dbState = mongoose.connection.readyState; // 0 disconnected, 1 connected, 2 connecting, 3 disconnecting
  const healthy = dbState === 1;
  res.status(healthy ? 200 : 503).json({
    status: healthy ? 'ok' : 'degraded',
    service: 'securecertify-api',
    db: { connected: healthy, readyState: dbState },
    // Whether the certificate assistant can serve traffic, and which model it
    // would use. `describeChatConfig` reduces the provider token to a boolean —
    // no secret can appear here. Reported independently of the DB so a
    // misconfigured chatbot is visible without failing the whole health check.
    chat: describeChatConfig(),
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
  });
});

// Routes
app.use('/auth/v1', authRouter);
app.use('/storage', storageRouter);
// Security Center first, so its own rate limits apply rather than inheriting
// the certificate routes' per-IP budget.
app.use('/api', securityRouter);
app.use('/api', blockchainDemoRouter);
app.use('/api', dataRouter);
app.use('/api', certificateAccessRouter);
app.use('/api', certificateTrackingRouter);
app.use('/api', certificateVerificationRouter);
app.use('/api', adminRouter);
// Admin/interviewer student search. Mounted under /api like the other
// purpose-built routers; it is not part of the generic POST /api/query surface,
// because the profiles authorizer in that path deliberately withholds
// cross-account reads from everyone but an admin.
app.use('/api', studentSearchRouter);
app.use('/api', chatRouter);

// Realtime tracking channel. Mounted at /ws (not the server root) so the
// reverse proxy can route it to a location block with the Upgrade headers —
// the SPA fallback in `location /` would otherwise answer a websocket
// handshake with index.html.
initRealtime(server);
console.log(`Realtime tracking channel mounted at ws://<host>${WS_PATH}`);

const PORT = Number(process.env.PORT) || 3001;

dbReady
  .then(async () => {
    // Fill in Student UIDs on accounts created before they were issued
    // automatically. Certificate issuance refuses to issue to a profile with no
    // UID, and the write path in middleware/authorize.js is closed to
    // `student_uid` for every caller — so an un-backfilled legacy account would
    // be permanently unissuable with no way for the student to fix it. Running
    // it here, before the process accepts traffic, means such an account can be
    // issued to immediately.
    //
    // Awaited, but never fatal. A failure is logged and the server starts
    // anyway: the alternative — refusing to boot — would turn a repairable
    // data gap into a total outage. The gap degrades to "this account cannot
    // receive a certificate yet", which the health endpoint and the log line
    // both make visible, and which `node server/scripts/migrateStudentUids.js`
    // can repair.
    try {
      const { backfillMissingStudentUids } = await import('./services/studentUids.js');
      const backfill = await backfillMissingStudentUids();
      if (backfill.assigned > 0) {
        console.log(`Assigned ${backfill.assigned} missing Student UID(s) to legacy student account(s)`);
      }
      if (backfill.failed > 0) {
        console.error(
          `Failed to assign a Student UID to ${backfill.failed} account(s). Those accounts ` +
            'cannot receive a certificate until this is resolved — run ' +
            '`node server/scripts/migrateStudentUids.js`.'
        );
      }
    } catch (err) {
      console.error(
        'Student UID backfill could not run. Legacy student accounts without a UID cannot ' +
          'receive a certificate until it is re-run: `node server/scripts/migrateStudentUids.js`\n' +
          `  ${err.message}`
      );
    }

    server.listen(PORT, () => {
      console.log(`SecureCertify API listening on port ${PORT}`);
      console.log(`CORS: allowing browser origins ${ALLOWED_ORIGINS.join(', ')}`);
    });
  })
  .catch((err) => {
    console.error('FATAL: database initialization failed:', err);
    process.exit(1);
  });

// Drop tracking sockets before the process exits so clients reconnect
// deliberately rather than hanging on a half-open connection.
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => {
    closeAll();
    server.close(() => process.exit(0));
    // Do not wait forever for lingering keep-alive sockets.
    setTimeout(() => process.exit(0), 3000).unref();
  });
}
