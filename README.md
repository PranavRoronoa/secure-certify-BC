# SecureCertify

A self‑hosted platform for **issuing, sharing and verifying** academic and
professional certificates. A PDF or image of a certificate is trivial to forge
and slow to check the traditional way (emailing the issuer). SecureCertify gives
every certificate a **cryptographic fingerprint** taken at issuance, an **opaque
verification token** anyone can check without an account, a **hash‑linked ledger
anchor**, and a **student‑controlled sharing** model — plus **advisory AI/OCR
extraction** that assists (but never decides) verification.

> **Authoritative vs. advisory.** The verdict shown to a user is computed
> server‑side from the certificate record, the SHA‑256 integrity check, the
> ledger and the lifecycle. The AI service and the ML analyser are **advisory
> only** — they extract text and flag anomalies; they never assert authenticity,
> validity, or revocation.

---

## Features

- **Role‑based accounts** — student, certificate provider, interviewer, administrator
- **Certificate issuance** with hardened uploads (type allowlist, magic‑byte
  validation, 10 MB cap, server‑generated storage paths)
- **SHA‑256 fingerprinting** computed at issuance and recomputed on every verification
- **QR verification** using opaque, unguessable tokens — verifiable by anyone, no account
- **Hash‑linked ledger anchoring** of certificate fingerprints
- **Student‑controlled sharing** with per‑permission grants (`view`, `verify`,
  `download`), optional expiry and revocation
- **Certificate revocation** reported through every verification path
- **Full lifecycle** — editable metadata, computed verdicts
  (`VALID` / `EXPIRED` / `REVOKED` / `SUPERSEDED`), supersession and a
  per‑certificate event audit trail. QR verification reports `DRAFT` for an
  unissued record, and `FILE_INTEGRITY_MISMATCH` or `FILE_MISSING` in place of
  `VALID` / `EXPIRED` when the stored file fails its check
- **AI‑assisted upload verification** — a Python service extracts structured
  fields (OCR + optional vision‑language model); the server matches them against
  the authoritative record
- **AI certificate assistant** — a chat interface over a configurable Hugging
  Face model, answering from the signed‑in user's own records through five
  server‑authorized tools (see [docs/AI_CHATBOT.md](docs/AI_CHATBOT.md))
- **Advisory ML fraud analysis** (optional, in‑process) and administrator user management

---

## System Architecture

The browser talks only to the **frontend** (Nginx). Nginx serves the static SPA
and reverse‑proxies API paths to the **backend** over a private Docker network,
so the browser is always same‑origin (no CORS round‑trips) and only the frontend
port is published to the host. The backend owns all business logic and is the
sole writer to MongoDB and the uploads volume; it calls the **AI service** over
HTTP for advisory field extraction.

```mermaid
flowchart TD
    U["Browser (SPA)"] -->|"http://localhost:8081"| FE

    subgraph net["Docker network: securecertify-net"]
        FE["frontend<br/>Nginx + React build<br/>:80"]
        BE["backend<br/>Node/Express API<br/>:3001"]
        AI["ai-service<br/>Python/FastAPI<br/>:8000"]
        DB[("mongodb<br/>MongoDB 7<br/>:27017")]
        FE -->|"proxy /api /auth /storage"| BE
        BE -->|"advisory extract<br/>http://ai-service:8000/extract"| AI
        BE -->|"mongodb://mongodb:27017"| DB
        BE --- V[["uploads-data volume"]]
        DB --- MV[["mongo-data volume"]]
    end
```

**Communication rules**

| From → To            | Address (inside Docker)                     | Purpose                    |
| -------------------- | ------------------------------------------- | -------------------------- |
| Browser → frontend   | `http://localhost:8081`                     | SPA + proxied API          |
| frontend → backend   | `http://backend:3001`                       | Nginx reverse proxy        |
| backend → mongodb    | `mongodb://…@mongodb:27017/…?authSource=admin` | Data persistence        |
| backend → ai-service | `http://ai-service:8000`                    | Advisory field extraction  |

No container uses `localhost` to reach another — only **service names**.

---

## Tech Stack

- **Frontend:** React 18, TypeScript, Vite 5, Tailwind CSS, shadcn/ui (Radix),
  React Router, TanStack Query/Table, served by **Nginx**
- **Backend:** Node.js 20, Express 5, Mongoose 8, JSON Web Tokens, Multer
  (uploads), `ws` (realtime), bcryptjs
- **AI service:** Python 3.11, FastAPI, Uvicorn, PyMuPDF (PDF), Pillow, optional
  EasyOCR + CPU PyTorch, optional Hugging Face hosted vision‑language model
- **ML analyser (optional):** Python, in‑process (spawned by the backend); not
  bundled in the Docker backend image (degrades to "unavailable")
- **Database:** MongoDB 7
- **Infra:** Docker, Docker Compose

---

## Project Structure

```
secure-certify-main/
├── docker-compose.yml         # Full stack: frontend, backend, ai-service, mongodb
├── .env.example               # Compose/backend/mongo/ai env template
├── .dockerignore              # Backend + frontend build-context excludes
├── package.json               # Root: backend runtime deps + frontend toolchain
├── server/                    # Node/Express API
│   ├── Dockerfile             # Backend image (build context = repo root)
│   ├── index.js               # App entry, CORS, /health, route mounting
│   ├── db.js                  # MongoDB connection + query helpers
│   ├── routes/                # auth, data, storage, certificateAccess, …
│   ├── services/              # aiExtraction, mlInference, ledger, ocr, realtime…
│   ├── middleware/ · models/ · utils/
├── frontend/                  # React + Vite SPA
│   ├── Dockerfile             # Multi-stage build → Nginx (context = repo root)
│   ├── nginx.conf             # SPA fallback + reverse proxy to backend
│   ├── .env.example           # VITE_API_URL template
│   └── src/                   # pages/, components/, lib/, integrations/
├── ai-service/                # Python FastAPI extraction service
│   ├── Dockerfile             # CPU image; OCR tier via INSTALL_OCR build arg
│   ├── .dockerignore · .env.example
│   ├── main.py                # /health and /extract endpoints
│   ├── models/ · services/ · schemas/
├── ml/                        # Optional in-process fraud analyser (not Dockerized)
├── blockchain/ · supabase/    # Auxiliary assets
└── uploads/                   # Local dev upload dir (a volume in Docker)
```

---

## Prerequisites

- **Docker Engine** 24+ and the **Docker Compose** plugin (`docker compose`)
- **Git**
- *(Optional)* a **Hugging Face token** (`HF_TOKEN`) to enable the hosted
  vision‑language model in the AI service. Without it, the service uses OCR +
  a text heuristic and degrades gracefully.

Local (non‑Docker) development additionally needs Node.js 20+ and Python 3.11+.

---

## Environment Variables

Create your env file from the template and edit the secrets:

```bash
cp .env.example .env
```

Then generate a strong JWT secret and paste it into `.env`:

```bash
node -e "console.log(require('crypto').randomBytes(48).toString('base64url'))"
```

Key variables (see `.env.example` for the full annotated list):

| Variable | Used by | Description |
| --- | --- | --- |
| `MONGO_INITDB_ROOT_USERNAME` / `MONGO_INITDB_ROOT_PASSWORD` | mongodb, backend | Root DB credentials |
| `MONGO_DB_NAME` | mongodb, backend | Database name |
| `JWT_SECRET` | backend | **Required.** Signs JWTs |
| `CORS_ORIGINS` | backend | Allowed browser origin(s). **Must match the published frontend URL** (default `http://localhost:8081`) |
| `AI_SERVICE_DISABLED` / `AI_CONFIDENCE_THRESHOLD` / `AI_SERVICE_TIMEOUT_MS` | backend | AI integration tuning |
| `HF_TOKEN` / `HF_MODEL_NAME` / `AI_VLM_DISABLED` | ai-service | Hosted VLM config |
| `AI_INSTALL_OCR` | ai-service (build) | `1` bakes EasyOCR + CPU torch into the image |
| `HF_API_KEY` / `HF_MODEL` | backend (chatbot) | Chat model key and id. Falls back to `HF_TOKEN` |
| `CHAT_TOOL_MODE` / `CHAT_RATE_LIMIT_MAX` | backend (chatbot) | Tool protocol (`auto`/`native`/`json`) and per-user request cap |
| `FRONTEND_PORT` | compose | Host port for the SPA (default `8081`) |
| `VITE_API_URL` | frontend (build) | Leave **empty** for the Nginx same‑origin proxy |

> The AI service also reads `ai-service/.env.example`. In Docker these are passed
> via Compose; a standalone AI service can use its own `.env`.

> ⚠️ **Keep `CORS_ORIGINS` and `FRONTEND_PORT` consistent.** If you change the
> published frontend port, update `CORS_ORIGINS` to the same origin, or the
> backend will reject the browser's requests.

---

## Getting Started

```bash
git clone <repository-url>
cd secure-certify-main
cp .env.example .env
# edit .env — set JWT_SECRET (and a strong Mongo password)
docker compose up --build
```

First build takes a few minutes (npm + pip installs). When it finishes, all four
containers report healthy.

### Running the Application

- **Frontend (SPA):** <http://localhost:8081>
- **Backend API:** internal only — reached through the frontend proxy at
  `http://localhost:8081/api`, `/auth/v1`, `/storage`. To expose it directly for
  debugging, uncomment the loopback `ports:` block under `backend` in
  `docker-compose.yml` (`127.0.0.1:3001:3001`).
- **AI service:** internal only (`http://ai-service:8000` on the Docker network).
  Health from the host: `docker compose exec backend curl -s http://ai-service:8000/health`
- **MongoDB:** internal only. To inspect from the host, uncomment its `ports:` block.

Verify health:

```bash
docker compose exec backend curl -s http://localhost:3001/health
```

---

## Docker Commands

```bash
# Build all images
docker compose build

# Build one service
docker compose build backend        # backend | frontend | ai-service

# Start (detached)
docker compose up -d

# Start + rebuild changed images
docker compose up --build

# Stop (keep containers)
docker compose stop

# Restart a service
docker compose restart backend

# View logs
docker compose logs -f              # all
docker compose logs -f backend      # one service

# List containers / status
docker compose ps

# Rebuild from scratch (no cache)
docker compose build --no-cache

# Remove containers + network (volumes kept)
docker compose down

# Remove containers + volumes (DELETES DB + uploads)
docker compose down -v
```

To bake in local OCR (larger image):

```bash
AI_INSTALL_OCR=1 docker compose build ai-service
```

---

## API Documentation

Base path via the proxy is `http://localhost:8081`. Authenticated routes take
`Authorization: Bearer <access_token>`.

**Auth** (`/auth/v1`)

| Method | Path | Description |
| --- | --- | --- |
| POST | `/auth/v1/signup` | Create an account, returns a session token |
| POST | `/auth/v1/login` | Log in, returns a session token |
| POST | `/auth/v1/logout` | Invalidate the current token |
| GET | `/auth/v1/session` | Resolve the current session |

**Data & storage**

| Method | Path | Description |
| --- | --- | --- |
| POST | `/api/query` | Generic table query (Supabase‑style builder) |
| POST | `/storage/v1/object/:bucket/*` | Upload a certificate file |

**Certificates & verification** (`/api`)

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/verify/:token` | **Public** QR/token verification |
| POST | `/api/certificate-verification/upload` | AI‑assisted upload verification |
| POST | `/api/certificates/share` · `/revoke-access` | Manage sharing grants |
| GET | `/api/certificates/my-shares` · `/my-access` | List grants |
| GET | `/api/certificates/:id/download` | Stream the file (authorized) |
| GET | `/api/certificates/:id/verify-integrity` | Recompute SHA‑256 |
| GET | `/api/certificates/:id/analysis` · `/events` · `/details` | Advisory analysis, audit trail, details |
| POST | `/api/certificates/:id/revoke` · PATCH `/:id` | Revoke / edit metadata |
| POST | `/api/certificates/:id/blockchain/anchor` · `/supersede` · `/reconcile` | Ledger operations |
| GET | `/api/certificates/:id/blockchain/verify` | Verify ledger anchor |
| POST | `/api/certificates/:id/ipfs/publish` · GET `/api/ipfs/status` | Optional IPFS |
| GET | `/api/providers/dashboard` · `/certificates` · `/audit` · `/students/:uid` | Provider views |
| GET | `/api/admin/users` | Administrator user list |

**Health**

| Method | Path | Description |
| --- | --- | --- |
| GET | `/health` | Backend liveness + DB connectivity (200/503) |

---

## AI Certificate Assistant

`POST /api/chat` — an authenticated chat endpoint that answers questions about
the caller's own certificates using a configurable Hugging Face model.

The model can only name one of five fixed actions
(`get_my_certificates`, `get_certificate_status`, `verify_certificate`,
`get_application_status`, `get_certificate_download_information`). Identity comes
from the verified JWT, never from the request or the model; a certificate the
caller cannot see is indistinguishable from one that does not exist. Configure
with `HF_API_KEY` (falls back to `HF_TOKEN`), `HF_MODEL` and the `CHAT_*`
variables; `GET /health` reports state without the key.

Full design, security rules, configuration and tests:
**[docs/AI_CHATBOT.md](docs/AI_CHATBOT.md)**.

```bash
npm run test:chat      # no database or key required
npm run test:chat:e2e  # needs MongoDB; no network or key required
```

---

## AI Service Documentation

FastAPI service that reads a certificate and returns structured text fields.

**Endpoints**

- `GET /health` — reports which capabilities are available (`pdf`, `ocr`, `vlm`).
- `POST /extract` — multipart `file` (+ optional `request_id`, `model_name`);
  returns a schema‑validated envelope with `fields`, `confidence`, `status`
  (`ok` / `degraded` / `error`), `warnings` and `suspicious_observations`.

**Pipeline:** validate → (PDF → page images | image) → OCR → optional VLM →
heuristic merge → confidence → schema‑valid JSON.

**Capability tiers**

- **Default image (lightweight, CPU):** FastAPI + PyMuPDF + hosted VLM +
  text heuristic. Set `HF_TOKEN` to enable the hosted vision‑language model
  (no local model download needed). Without OCR/VLM the service returns a
  `degraded` result — never a crash.
- **`AI_INSTALL_OCR=1`:** adds EasyOCR with **CPU‑only** PyTorch for on‑box OCR
  (no GPU/CUDA). Much larger image.

**Contract:** the extractor may only return the field allow‑list; it can never
return authenticity/validity/revocation keys. Both the Python schema and the
Node bridge (`server/services/aiExtraction.js`) enforce this and discard any
over‑reaching response.

---

## Database

- **Engine:** MongoDB 7 (`mongodb` service).
- **Connection:** the backend connects with
  `mongodb://<user>:<pass>@mongodb:27017/<db>?authSource=admin` (service‑name
  DNS, built from env — never `localhost`).
- **Persistence:** the `mongo-data` named volume holds `/data/db`; certificate
  files persist in the `uploads-data` volume at `/app/uploads`.
- **Exposure:** not published to the host by default. Uncomment its `ports:`
  block in `docker-compose.yml` for local inspection.
- **Reset:** `docker compose down -v` deletes both volumes (all data).

> The root user is seeded **only on first initialization** of an empty
> `mongo-data` volume. If you change `MONGO_INITDB_ROOT_PASSWORD` after the
> volume already exists, connections fail with *Authentication failed* — either
> use the original password or reset with `docker compose down -v`.

---

## Troubleshooting

| Symptom | Cause / Fix |
| --- | --- |
| `bind: address already in use` (8081/3001) | Another process owns the port. Change `FRONTEND_PORT` in `.env` (and keep `CORS_ORIGINS` in sync), or stop the other process. |
| Backend logs `Origin not allowed by CORS` (HTTP 500) | `CORS_ORIGINS` doesn't match the browser origin. Set it to the exact published frontend URL. |
| Mongo `Authentication failed` | The `mongo-data` volume was initialized with a different password. Use that password or `docker compose down -v` to reset. |
| Backend unhealthy / crash‑loops | Usually DB auth or a missing `JWT_SECRET`. Check `docker compose logs backend`. |
| AI `/health` shows `ocr:false, vlm:false` | Expected on the lightweight image with no `HF_TOKEN`. Set `HF_TOKEN` and/or build with `AI_INSTALL_OCR=1`. |
| Frontend 502 on API calls | Backend not healthy yet, or renamed. Nginx proxies to `backend:3001`; confirm the service name and health. |
| ML analysis always "unavailable" | Intentional — the `ml/` analyser is not bundled in the Docker backend image; the rule‑based/AI checks are unaffected. |
| Uploaded files vanish after `down -v` | `-v` removes the `uploads-data` volume. Omit `-v` to keep data. |

---

## Production Deployment (VPS)

1. **Provision** a Linux VPS with Docker + Compose; open ports 80/443 only.
2. **Clone & configure:**
   ```bash
   git clone <repository-url> && cd secure-certify-main
   cp .env.example .env
   ```
   Set a strong `JWT_SECRET`, a strong `MONGO_INITDB_ROOT_PASSWORD`, and
   `CORS_ORIGINS=https://certify.example.com`.
3. **TLS / reverse proxy.** Put a TLS‑terminating proxy (Caddy, Traefik, or a
   host Nginx with Let's Encrypt) in front of the `frontend` container, or
   extend `frontend/nginx.conf` with a 443 server block and mounted certs. Point
   your domain at the VPS. With a separate TLS proxy, set `TRUST_PROXY_HOPS=2`
   in `.env`; otherwise every visitor shares one rate limit.
4. **Build & run:**
   ```bash
   docker compose up -d --build
   ```
5. **Keep services internal.** Leave MongoDB, the backend and the AI service
   unpublished (defaults). Only the frontend (behind TLS) faces the internet.
6. **Operate.** `restart: unless-stopped` restarts containers on failure/reboot.
   Back up the `mongo-data` and `uploads-data` volumes regularly.

---

## Security Center (post-quantum + blockchain)

Coordinators can sign certificates with ML-DSA-65, record their fingerprints on
a blockchain and verify them at `/dashboard/security`. Setup, demonstration,
configuration and limits: [docs/SECURITY_CENTER.md](docs/SECURITY_CENTER.md).

---

## Security Notes

- **Secrets** live in `.env` (git‑ignored) and are injected via Compose — never
  hard‑coded. `JWT_SECRET` and DB passwords must be strong and unique per
  environment. Rotating `JWT_SECRET` invalidates existing sessions.
- **Minimal exposure.** Only the frontend port is published; MongoDB, backend
  and AI service stay on the private `securecertify-net` network.
- **Non‑root containers.** Backend runs as `node`, the AI service as `appuser`.
- **CORS** is an allowlist keyed to the exact frontend origin(s).
- **Uploads** are validated (type allowlist, magic bytes, 10 MB cap) and stored
  under server‑generated paths; the AI/ML layers are advisory and cannot assert
  authenticity.
- **Images** use multi‑stage builds, production‑only backend deps, and CPU‑only
  Python (no GPU/CUDA) to stay lean.

---

## Contributing

1. Fork and branch from `main` (`git checkout -b feat/your-change`).
2. Keep changes focused; match the existing code style and comment density.
3. Run the app with `docker compose up --build` and verify affected flows.
4. Open a pull request describing the change and its verification.

---

## License

No license file is currently present in this repository. Add one (e.g. `LICENSE`
with MIT/Apache‑2.0) before public distribution. Until then, treat the code as
**all rights reserved** by its authors.
