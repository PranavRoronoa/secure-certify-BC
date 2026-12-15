# Security Intelligence & Verification Center

Post-quantum signatures and blockchain records for certificates, added alongside
the existing verification features. Coordinators (`student_admin`) open it at
`/dashboard/security`. Providers see a signature panel on each certificate's
**Security** tab.

## What each cryptographic operation does

| Operation | Algorithm | Purpose | Hides content? |
| --- | --- | --- | --- |
| Hashing | SHA-256 (FIPS 180-4) | Detects any change to a file | No |
| Signature | ML-DSA-65 (FIPS 204) | Shows which issuer key approved that hash | No |
| Key establishment | ML-KEM-768 (FIPS 203) | Optional offline recovery copy of signing keys | Seals keys only |
| Encryption at rest | AES-256-GCM | Protects signing-key seeds in MongoDB | Yes |

ML-DSA and ML-KEM come from [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum),
pinned to 0.7.1. The library has not been independently audited. Weigh that
before relying on it in production.

## Architecture and data flow

```
Provider issues certificate (existing flow)
  └─ file stored off-chain in uploads/, SHA-256 taken (existing)
       └─ if the issuer is approved:
            OCR result recorded (advisory)
            ML-DSA sign {type, v, alg, documentRef, sha256, issuerId, keyFingerprint, signedAt}
            store signature + key reference        → security_attestations
            send hash, signature digest, key fingerprint
                                                   → DocumentAttestationRegistry
            status: SUBMITTING → PENDING → CONFIRMED | FAILED

Verification (always on the server)
  recompute SHA-256 → verify ML-DSA with the registered public key
  → check the issuer and key are trusted → read the chain record
  → check revocation, expiry, supersession → verdict + audit event
```

| Part | Location |
| --- | --- |
| Contract | `blockchain/contracts/DocumentAttestationRegistry.sol` |
| Services | `server/services/security/` |
| API | `server/routes/security.js` (`/api/security/*`) |
| Models | `server/models/{IssuerKey,DocumentAttestation,SecurityAuditEvent,SecurityAlert}.js` |
| UI | `frontend/src/pages/security/`, `components/SecuritySummary.tsx`, `components/provider/SignaturePanel.tsx` |

**Trust.** A valid signature is not enough. The key must be in the trust registry
(`security_issuer_keys`), which only a coordinator changes. Rotating a key
retires the old one, and documents it signed still verify. Revoking a key makes
them `UNTRUSTED_ISSUER`.

**On-chain data.** A hash of the internal document reference, the file hash, a
digest of the signature and the key fingerprint. No files, names or personal data.
Records are write-once.

**Verdicts.** `AUTHENTIC`, `TAMPERED`, `INVALID_SIGNATURE`, `RECORD_CONFLICT`,
`UNTRUSTED_ISSUER`, `REVOKED`, `SUPERSEDED`, `EXPIRED`, `UNCONFIRMED`. A
certificate is never `AUTHENTIC` while the chain cannot be read.

**The older ledger stays.** The existing local hash-chain ledger and
`CertificateRegistry` are unchanged and are a separate record, which the screens
call the "ledger". A certificate can therefore show "Not on ledger" (no ledger
anchor) and also "Signature confirmed on chain" (this feature's registry).

## Run it locally

Needs Node 20.19 or later and MongoDB.

```bash
npm install
```

```bash
npm --prefix blockchain ci
```

Create the master key (writes `secrets/pqc-master.key`, git-ignored; never overwrites):

```bash
npm run security:init
```

Start the development chain and leave it running:

```bash
npm run chain:node
```

In a second terminal, deploy the contracts:

```bash
npm run chain:deploy
```

Then start (or restart) the backend with `npm run server`, and the frontend as usual.

Back up the master key. Without it, or the recovery key, stored signing keys
cannot be used.

### First use

1. Sign in as coordinator, open **Security Center → Post-quantum**, and approve
   each provider.
2. Certificates that provider issues from now on are signed and registered
   automatically. Sign older ones from **Verify documents** (coordinator) or the
   certificate's **Security** tab (provider).

### Live demonstration

Open **Live demonstration** and create a test document. It is signed by a
separate demonstration issuer and left out of real statistics.

1. **Authentic:** download the original and upload it unchanged → `AUTHENTIC`.
2. **Modified:** download the modified copy (one byte differs) and upload it →
   `TAMPERED`, with an alert.
3. **Bad signature:** choose *Alter the signature* or *Use an unregistered key*
   → `INVALID_SIGNATURE`, with a recorded security event.

## Configuration

All optional for local development.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PQC_MASTER_KEY` | unset | 32 bytes, base64. Takes precedence over the key file |
| `PQC_MASTER_KEY_FILE` | `secrets/pqc-master.key` | Master key file |
| `PQC_RECOVERY_PUBLIC_KEY` | unset | ML-KEM-768 public key for recovery copies |
| `SECURECERTIFY_CHAIN_NETWORK` | `localhost` | Network name |
| `SECURECERTIFY_CHAIN_RPC_URL` | `http://127.0.0.1:8545` | JSON-RPC endpoint |
| `SECURECERTIFY_CHAIN_DEPLOYMENT` | `blockchain/deployments/<network>.json` | Contract address and ABI |
| `SECURECERTIFY_CHAIN_SIGNER_KEY_FILE` | unset | Registrar private key. Required outside `localhost`/`hardhat` |
| `SECURECERTIFY_CHAIN_CONFIRMATIONS` | `1` | Confirmations before `CONFIRMED` |
| `SECURITY_DEMO_ENABLED` | unset | `true` allows demonstrations outside a development chain |

### Offline recovery (optional)

Use a directory outside the project:

```bash
node server/scripts/securityInit.js --recovery ~/securecertify-recovery
```

Move `recovery-secret.key` offline and set `PQC_RECOVERY_PUBLIC_KEY`. Keys
created before that have no recovery copy; rotate them to get one. To recover,
set the **new** master key, then run
`node server/scripts/recoverSigningKeys.js <path to recovery-secret.key>`.

### Docker

`docker-compose.yml` passes these variables to the backend. It does not include
a blockchain service, and the backend image does not contain the deployment
record. Supply a chain the container can reach, mount its deployment record and
registrar key, and point the variables at them. This path has not been run.

## API

All under `/api/security`, authenticated and rate limited. Coordinator only,
except that a provider may read, sign and register **their own** certificates.
Refusals are audited.

| Method and path | Purpose |
| --- | --- |
| `GET overview`, `pqc`, `blockchain`, `documents`, `audit`, `alerts` | Dashboard data |
| `POST issuers/:userId/approve`, `issuers/:userId/rotate`, `keys/:keyId/revoke` | Key management |
| `GET blockchain/records/:documentRef` | Read a record from the chain |
| `GET documents/:id` | Attestation and history |
| `POST documents/:id/hash`, `sign`, `register`, `verify-signature`, `verify` | Document operations |
| `GET audit/integrity` | Check the audit hash chain |
| `POST alerts/:id/acknowledge` | Close an alert |
| `GET/POST demo/documents`, `GET …/:ref/file`, `POST …/:ref/verify`, `…/:ref/invalid-signature` | Demonstration |

The public QR and upload verification responses gained a `security` block with
no hashes or transaction IDs. Their existing `result` field is unchanged, so
integrators who need the signature check must read `security` too.

## Limits to know about

- **Development chain.** Hardhat forgets everything on restart. Run
  `npm run chain:deploy` again; affected documents show `RECORD_MISSING` and can
  be registered again (audited).
- **Quantum resistance** comes from the ML-DSA signature. Blockchain
  transactions themselves are signed with ECDSA.
- **Server-side custody.** The server holds issuer keys. A coordinator can
  trigger signing under an approved issuer's key; the audit trail records who did.
- **Audit trail.** Edits to entries are detected. Removal of the newest entries
  is not, unless you record the head hash elsewhere.
- **OCR** is advisory and never blocks signing.
- **Production** needs a permissioned network with a persistent node, a secrets
  manager for the master and registrar keys, and TLS.

## Tests

```bash
npm run test:security-center
```

It starts its own chain, server and throwaway database. MongoDB must be running
(`TEST_MONGO_URI`, default `mongodb://127.0.0.1:27017`).

Results on 13 December 2026:

| Suite | Result |
| --- | --- |
| Security Center (`npm run test:security-center`) | 70 passed, 0 failed |
| Contracts (`npx hardhat test` in `blockchain/`) | 77 passing |
| Existing smoke test (`npm test`) | 143 passed, 0 failed |
| Chat tests (`npm run test:chat`) | 172 passed, 0 failed |

After the 13 December 2026 redesign, the screens were checked in a browser on a
copy of the frontend: every route loaded for each role at desktop and phone
widths, plus the three demonstrations, public QR verification and the provider
panel. The frontend type check passed with no errors.
