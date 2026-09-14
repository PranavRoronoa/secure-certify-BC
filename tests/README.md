# SecureCertify — security regression tests

Permanent regression coverage for the B1–B15 security hardening. These suites
exist so that later work — AI, IPFS, Ethereum, UI — cannot silently undo a
security fix. Run them before and after any change to `server/`.

```bash
npm test                              # all 15 suites
node tests/run-security.cjs b7 b11    # only the named suites
```

Exit code is 0 only when every assertion passes.

## What is covered

| Suite | Finding | Guards against |
|-------|---------|----------------|
| `b1`     | Column allowlist | `SELECT *` handing `qr_token` / OCR text to a view-only interviewer |
| `b2`     | Revocation vs download | A revoked certificate still being downloadable via an old grant |
| `b3`     | Least-privilege approval | Approving an access request silently granting Download |
| `b45`    | Password + email identity | Server-side password policy; `ABC@x.com` vs `abc@x.com` as two accounts |
| `b5idx`  | Email uniqueness index | The concurrent-signup race the app check alone cannot close |
| `b6`     | `student_uid` migration | The server booting without database-level UID uniqueness |
| `b7`     | Role update scoping | An unscoped `UPDATE user_roles` rewriting every account's role |
| `b8`     | CORS allowlist | Wildcard `Access-Control-Allow-Origin`; suffix-match bypasses |
| `b9`     | Rate limits + OCR timeout | Unbounded request volume; OCR pinning a core forever |
| `b10`    | Access-request guards | Request spam, self-requests, requests against non-students |
| `b11`    | One live grant per pair | Revoking one of two live grants leaving access standing |
| `b12`    | CSPRNG identifiers | Identifiers derived from `Math.random()` |
| `b13`    | Logout durability | A logout undone by a server restart; unbounded blacklist growth |
| `b14`    | Secret hygiene | Supabase credentials returning to the working tree |
| `b15`    | Public verification | SHA-256 fingerprints leaking from the unauthenticated QR route |

## How they run

Each suite runs in **its own child process**. They are not independent
in-process: several stub modules into `require.cache`, one freezes
`Math.random`, and one boots a copy of the server. Sharing a process would let
them contaminate each other.

Suites that need a writable sandbox copy `server/` and `database.sqlite`
somewhere disposable. The runner creates one temporary directory per run under
the OS temp directory and deletes it afterwards. **Nothing is written inside
the repository, and the live `database.sqlite` is never modified** — several
suites assert that explicitly by comparing the file byte-for-byte before and
after.

Suites were authored to run from the project root, so each begins with a
one-line relocation shim repointing `__dirname` at the project root. Assertion
bodies are byte-identical to the originals.

## Integration drivers (`tests/integration/`)

`e2e.mjs`, `e2e2.mjs` and `e2e3.mjs` drive real HTTP against a **running**
server — signup, issuance, sharing, approval, revocation, role isolation. They
are deliberately **not** part of `npm test`, because they need a live server
and they create data.

Never point them at the real database. Run them against a sandbox copy:

```bash
# 1. build a throwaway replica
mkdir /tmp/sc && cp -r server uploads database.sqlite .env /tmp/sc/
# 2. start it there
cd /tmp/sc && node server/index.cjs
# 3. in another shell, from the project root
node tests/integration/e2e2.mjs      # request approval + revocation
node tests/integration/e2e3.mjs      # role isolation
```

`e2e.mjs` covers auth, certificate lifecycle, public verification and sharing.
One of its cases (`4.17`) fails by design when its interviewer has already been
direct-shared with — `/certificates/share` writes an `approved` audit row, and
B10 allows one request per interviewer/student pair. `e2e2.mjs` re-tests that
path with a fresh interviewer. This is documented behaviour, not a regression.

## If a suite fails

Read the finding column above first: the failure names which security property
broke. Run that suite alone for full output:

```bash
node tests/run-security.cjs b7
```

Treat a failure as a real regression until proven otherwise. Two known-benign
causes of *count* changes:

- **`b8` grows or shrinks** when `CORS_ALLOWED_ORIGINS` changes — it enumerates
  the configured allowlist, so adding an origin adds assertions.
- **`b14` depends on `.env`** — it asserts no `VITE_SUPABASE_*` variables and a
  present `JWT_SECRET`.
