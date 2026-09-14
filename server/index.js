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
import certificateVerificationRouter from './routes/certificateVerification.js';
import adminRouter from './routes/admin.js';
import { initRealtime } from './services/realtime.js';
import { ready as dbReady } from './db.js';

const app = express();
const server = http.createServer(app);

// CORS — the frontend dev server (Vite :8080 / Tauri) and the Vite preview
// server (:4173) are the only browser origins accepted by default. Vite binds
// host "::", so IPv6-loopback forms are included too. Any extra origin (a LAN
// IP, tunnel URL, or custom port) can be added with CORS_ORIGINS, a
// comma-separated list. Requests without an Origin header (curl, tests,
// server-to-server) are always allowed.
const DEFAULT_ALLOWED_ORIGINS = [
  'http://localhost:8080',
  'http://127.0.0.1:8080',
  'http://[::1]:8080',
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
    uptime: process.uptime(),
    timestamp: new Date().toISOString(),
  });
});

// Routes
app.use('/auth/v1', authRouter);
app.use('/storage', storageRouter);
app.use('/api', dataRouter);
app.use('/api', certificateAccessRouter);
app.use('/api', certificateVerificationRouter);
app.use('/api', adminRouter);

initRealtime(server);

const PORT = Number(process.env.PORT) || 3001;

dbReady
  .then(() => {
    server.listen(PORT, () => {
      console.log(`SecureCertify API listening on port ${PORT}`);
      console.log(`CORS: allowing browser origins ${ALLOWED_ORIGINS.join(', ')}`);
    });
  })
  .catch((err) => {
    console.error('FATAL: database initialization failed:', err);
    process.exit(1);
  });