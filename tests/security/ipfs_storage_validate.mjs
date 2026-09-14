/* ESM stub: inert mock for the retired CommonJS require.cache mechanism
   described in the header. Not used by any live import; present solely so
   the historical stub/cache code parses in ESM. */
const require = { cache: Object.create(null), resolve: (spec) => String(spec) };
/*
 * ARCHIVED - security regression documentation (Phase 0A -> Phase 6C, now
 * per-workspace superceding tests/smoke.js).
 *
 * Ported mechanically from CommonJS to ES modules so the repository contains
 * no .cjs anywhere. This file is NOT executable against the current
 * SecureCertify server:
 *   - it was written for the retired single-file CommonJS/SQLite server
 *     (server/*.cjs, backend/, database.sqlite, the sqlite3 driver), which no
 *     longer exists;
 *   - it stubbed modules into the CommonJS require.cache, a mechanism ES
 *     modules do not have;
 *   - several APIs it exercised (chainAdapter, ledger, ocr, ipfsStorage,
 *     mlInference) are now async and live in server/services/.
 * The living equivalents of these invariants run under `npm test`
 * (tests/smoke.js) against the real Express + MongoDB server.
 */
// --- relocation shim ------------------------------------------------------
const __dirname = path.resolve(import.meta.dirname, '..', '..');
// -------------------------------------------------------------------------

/*
 * Phase 4E validation harness — IPFS storage layer.
 *
 * The point of this suite is that IPFS publication is HARD TO DO BY ACCIDENT.
 * A CID cannot be recalled, so the assertions that matter are the refusals:
 * disabled by default, no publication without authorization, no publication
 * without explicit per-request consent, and no path from any existing feature
 * into this module.
 *
 * Part A - disabled by default; nothing publishes automatically
 * Part B - CID validation is structural, not a regex glance
 * Part C - the three gates: enabled, authorized, consented
 * Part D - upload/fetch against a LOCAL MOCK Kubo API (no public IPFS)
 * Part E - unavailable / error states, no silent fallback
 * Part F - local storage, AI and public verification are untouched
 * Part G - no secrets in source or in responses
 *
 * Writes nothing: database.sqlite and uploads/ are compared byte-for-byte.
 */
import fs from 'fs';
import http from 'http';
import path from 'path';
import crypto from 'crypto';

const PROJECT = __dirname;
const SERVER = path.join(PROJECT, 'backend');
const UPLOADS = path.join(PROJECT, 'uploads');

const ipfs = await import(path.join(SERVER, 'services', 'ipfsStorage.js'));

let pass = 0; let fail = 0;
function check(label, condition, detail) {
  if (condition) { pass++; console.log('  PASS  ' + label); }
  else { fail++; console.log('  FAIL  ' + label + (detail ? '  ' + detail : '')); }
}
function section(name) { console.log('\n=== ' + name + ' ==='); }

const sha256File = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const dbPath = path.join(PROJECT, 'database.sqlite');
const dbBefore = fs.existsSync(dbPath) ? sha256File(dbPath) : null;
const uploadsBefore = fs.existsSync(UPLOADS)
  ? fs.readdirSync(UPLOADS, { recursive: true }).sort().join('|') : '';

// A real certificate already in uploads. Nothing is written there.
function findSample() {
  const dir = path.join(UPLOADS, 'certificates');
  if (!fs.existsSync(dir)) return null;
  for (const owner of fs.readdirSync(dir)) {
    const ownerDir = path.join(dir, owner);
    if (!fs.statSync(ownerDir).isDirectory()) continue;
    for (const f of fs.readdirSync(ownerDir)) return path.join(ownerDir, f);
  }
  return null;
}
const SAMPLE = findSample();

// Valid, well-known CIDs used only as fixtures.
const CID_V0 = 'QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG';
const CID_V1 = 'bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi';

// ---- a local mock of the Kubo HTTP API -----------------------------------
// Exercises the module's real HTTP client without any public IPFS
// infrastructure and without installing a node. It is bound to 127.0.0.1 on an
// ephemeral port and shut down at the end.
function startMockKubo() {
  const received = { adds: 0, lastBody: null, pins: [], authHeaders: [] };
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      received.authHeaders.push(req.headers.authorization || null);
      if (req.url.startsWith('/api/v0/version')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ Version: '0.29.0-mock' }));
      }
      if (req.url.startsWith('/api/v0/add')) {
        received.adds += 1;
        received.lastBody = body;
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ Name: 'certificate', Hash: CID_V1, Size: String(body.length) }) + '\n');
      }
      if (req.url.startsWith('/api/v0/cat')) {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        return res.end(Buffer.from('mock-ipfs-content'));
      }
      if (req.url.startsWith('/api/v0/pin/rm')) {
        received.pins.push(req.url);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        return res.end(JSON.stringify({ Pins: [CID_V1] }));
      }
      res.writeHead(404); res.end('{}');
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve({ server, received, port: server.address().port }));
  });
}

(async () => {
  // ---- Part A: off by default --------------------------------------------
  section('A. IPFS is off by default and nothing publishes automatically');

  delete process.env.SECURECERTIFY_IPFS_ENABLED;
  check('IPFS is disabled unless explicitly enabled', ipfs.isEnabled() === false);
  check('the backend reports itself disabled', ipfs.describeBackend().enabled === false);
  check('it states that encryption is NOT implemented',
    ipfs.describeBackend().encryptionImplemented === false);
  check('it carries an explicit privacy warning',
    /public|permanent/i.test(ipfs.describeBackend().privacyWarning || ''));
  check('it documents what encryption would require',
    Array.isArray(ipfs.ENCRYPTION_REQUIREMENT) && ipfs.ENCRYPTION_REQUIREMENT.length >= 4);

  const st = await ipfs.status();
  check('status() reports disabled without contacting anything',
    st.enabled === false && st.reachable === false);

  for (const value of ['', 'false', 'TRUE_ISH', '1', 'yes']) {
    process.env.SECURECERTIFY_IPFS_ENABLED = value;
    check(`"${value}" does not enable IPFS`, ipfs.isEnabled() === false);
  }
  process.env.SECURECERTIFY_IPFS_ENABLED = 'true';
  check('only the exact string "true" enables it', ipfs.isEnabled() === true);
  process.env.SECURECERTIFY_IPFS_ENABLED = 'TRUE';
  check('enabling is case-insensitive on the exact word', ipfs.isEnabled() === true);
  delete process.env.SECURECERTIFY_IPFS_ENABLED;

  // The decisive structural claim: nothing else in the server reaches this
  // module, so there is no automatic publication path.
  const importers = fs.readdirSync(SERVER)
    .filter((f) => f.endsWith('.cjs'))
    .filter((f) => /require\(['"]\.\/ipfsStorage\.cjs['"]\)/.test(
      fs.readFileSync(path.join(SERVER, f), 'utf-8')));
  check('exactly one module imports ipfsStorage (the route file)',
    importers.length === 1 && importers[0] === 'certificateAccess.cjs', importers.join(','));

  const accessSrc = fs.readFileSync(path.join(SERVER, 'routes', 'certificateAccess.js'), 'utf-8');
  const publishCalls = (accessSrc.match(/ipfs\.publishCertificate\(/g) || []).length;
  check('publishCertificate is called from exactly one place', publishCalls === 1, String(publishCalls));
  check('the only caller is the explicit publish route',
    /ipfs\/publish', requireAuth/.test(accessSrc));
  for (const file of ['data.cjs', 'authorize.cjs', 'storage.cjs', 'blockchain.cjs',
    'chainAdapter.cjs', 'certificateChainSync.cjs', 'mlInference.cjs', 'ocr.cjs']) {
    check(`${file} does not touch IPFS`,
      !/ipfsStorage/.test(fs.readFileSync(path.join(SERVER, file), 'utf-8')));
  }

  // ---- Part B: CID validation --------------------------------------------
  section('B. CID validation is structural');

  check('a real CIDv0 validates', ipfs.validateCid(CID_V0).valid === true);
  check('it is identified as version 0 sha2-256',
    ipfs.validateCid(CID_V0).version === 0 && ipfs.validateCid(CID_V0).multihash === 'sha2-256');
  check('a real CIDv1 validates', ipfs.validateCid(CID_V1).valid === true);
  check('it is identified as version 1', ipfs.validateCid(CID_V1).version === 1);

  const bad = [
    ['empty', ''],
    ['null', null],
    ['a number', 12345],
    ['a plain word', 'notacid'],
    ['a v0 of the wrong length', 'Qm' + 'a'.repeat(10)],
    ['a v0 with non-base58 characters', 'Qm0OIl' + 'A'.repeat(40)],
    ['a v0 that is not a sha2-256 multihash', 'Qm' + '1'.repeat(44)],
    ['a v1 with uppercase base32', 'B' + 'A'.repeat(50)],
    ['a v1 with characters outside base32', 'b189!' + 'a'.repeat(20)],
    ['an implausibly long string', 'b' + 'a'.repeat(400)],
    ['a bare sha256 hex digest', 'a3f1c9e2'.repeat(8)],
  ];
  for (const [label, value] of bad) {
    check(`${label} is rejected`, ipfs.validateCid(value).valid === false, JSON.stringify(value).slice(0, 40));
  }
  check('every rejection explains itself',
    bad.every(([, v]) => typeof ipfs.validateCid(v).reason === 'string'));
  check('assertValidCid throws with a typed code', (() => {
    try { ipfs.assertValidCid('nope'); return false; }
    catch (e) { return e.code === 'IPFS_INVALID_CID'; }
  })());

  // ---- Part C: the three gates -------------------------------------------
  section('C. publication requires enabled + authorized + consent');

  const attempt = async (args) => {
    try { await ipfs.publishCertificate(args); return 'PUBLISHED'; }
    catch (e) { return e.code; }
  };

  delete process.env.SECURECERTIFY_IPFS_ENABLED;
  check('disabled: refuses even with authorization and consent',
    await attempt({ filePath: SAMPLE, authorized: true, consentToPublicDisclosure: true }) === 'IPFS_DISABLED');

  process.env.SECURECERTIFY_IPFS_ENABLED = 'true';
  check('enabled but unauthorized: refused',
    await attempt({ filePath: SAMPLE, authorized: false, consentToPublicDisclosure: true }) === 'IPFS_NOT_AUTHORIZED');
  check('authorization must be exactly true, not merely truthy',
    await attempt({ filePath: SAMPLE, authorized: 'yes', consentToPublicDisclosure: true }) === 'IPFS_NOT_AUTHORIZED');
  check('missing authorization is refused',
    await attempt({ filePath: SAMPLE, consentToPublicDisclosure: true }) === 'IPFS_NOT_AUTHORIZED');

  check('authorized but no consent: refused',
    await attempt({ filePath: SAMPLE, authorized: true }) === 'IPFS_CONSENT_REQUIRED');
  check('consent must be exactly true, not merely truthy',
    await attempt({ filePath: SAMPLE, authorized: true, consentToPublicDisclosure: 'yes' }) === 'IPFS_CONSENT_REQUIRED');
  check('consent=false is refused',
    await attempt({ filePath: SAMPLE, authorized: true, consentToPublicDisclosure: false }) === 'IPFS_CONSENT_REQUIRED');

  check('a path outside uploads is refused',
    await attempt({ filePath: dbPath, authorized: true, consentToPublicDisclosure: true }) === 'IPFS_PATH_REJECTED');
  check('a traversal out of uploads is refused',
    await attempt({ filePath: path.join(UPLOADS, '..', 'database.sqlite'), authorized: true, consentToPublicDisclosure: true }) === 'IPFS_PATH_REJECTED');
  check('a sibling directory with the same prefix is refused',
    await attempt({ filePath: UPLOADS + '-evil/x.png', authorized: true, consentToPublicDisclosure: true }) === 'IPFS_PATH_REJECTED');
  check('a missing file is refused',
    await attempt({ filePath: path.join(UPLOADS, 'certificates', 'nope.png'), authorized: true, consentToPublicDisclosure: true }) === 'IPFS_FILE_MISSING');
  check('no file path is refused',
    await attempt({ authorized: true, consentToPublicDisclosure: true }) === 'IPFS_BAD_INPUT');

  check('the route demands consent before publishing',
    /consentToPublicDisclosure === true/.test(accessSrc));
  check('the route spells out the consequences to the caller',
    /cannot be undone/i.test(accessSrc) && /PLAINTEXT/.test(accessSrc));
  check('the route uses the narrow owner/provider/admin rule',
    /can publish this certificate to IPFS/.test(accessSrc));

  // ---- Part D: real HTTP against a local mock ----------------------------
  section('D. upload, fetch and unpin against a local mock Kubo API');

  const mock = await startMockKubo();
  const savedUrl = process.env.SECURECERTIFY_IPFS_API_URL;
  process.env.SECURECERTIFY_IPFS_API_URL = `http://127.0.0.1:${mock.port}`;

  try {
    const nodeStatus = await ipfs.status();
    check('status() reaches the node and reports its version',
      nodeStatus.reachable === true && nodeStatus.version === '0.29.0-mock');

    if (!SAMPLE) {
      check('a sample certificate exists in uploads', false, 'none found');
    } else {
      const published = await ipfs.publishCertificate({
        filePath: SAMPLE, certificate: { id: 'cert-x' },
        authorized: true, consentToPublicDisclosure: true,
      });
      check('publication returns a valid CID', ipfs.validateCid(published.cid).valid === true);
      check('it reports the object as pinned', published.pinned === true);
      check('it reports the byte count', published.bytes === fs.statSync(SAMPLE).size);
      check('it records a provenance sha256 of the published bytes',
        published.sha256 === sha256File(SAMPLE));
      check('it carries an irreversibility warning',
        /cannot be recalled/i.test(published.warning || ''));
      check('the API actually received one upload', mock.received.adds === 1);

      // The uploads path contains the provider's account id, so the internal
      // filename must not travel with the object.
      const bodyText = mock.received.lastBody.toString('latin1');
      check('the original filename is not sent to IPFS',
        !bodyText.includes(path.basename(SAMPLE)), path.basename(SAMPLE));
      check('the provider account directory is not sent to IPFS',
        !bodyText.includes(path.basename(path.dirname(SAMPLE))));
      check('the file bytes themselves were sent',
        mock.received.lastBody.length >= fs.statSync(SAMPLE).size);
    }

    const fetched = await ipfs.fetchByCid(CID_V1);
    check('fetch returns content for a valid CID', fetched.content.toString() === 'mock-ipfs-content');
    check('fetch reports a digest of what it received',
      fetched.sha256 === crypto.createHash('sha256').update('mock-ipfs-content').digest('hex'));
    check('fetch validates the CID before contacting the node', await (async () => {
      try { await ipfs.fetchByCid('not-a-cid'); return false; }
      catch (e) { return e.code === 'IPFS_INVALID_CID'; }
    })());
    check('fetch enforces a size cap', await (async () => {
      try { await ipfs.fetchByCid(CID_V1, { maxBytes: 4 }); return false; }
      catch (e) { return e.code === 'IPFS_TOO_LARGE'; }
    })());

    const unpinned = await ipfs.unpin(CID_V1);
    check('unpin succeeds', unpinned.unpinned === true);
    check('unpin is honest that it does not make the content private again',
      /does not delete|not make the certificate private/i.test(unpinned.caveat || ''));

    // ---- credentials -----------------------------------------------------
    process.env.SECURECERTIFY_IPFS_API_TOKEN = 'test-token-not-a-real-secret';
    await ipfs.status();
    const sentAuth = mock.received.authHeaders.filter(Boolean);
    check('a configured credential is sent as a bearer header',
      sentAuth.some((h) => h === 'Bearer test-token-not-a-real-secret'));
    const describedWithToken = ipfs.describeBackend();
    check('describeBackend reports THAT a credential exists',
      describedWithToken.credentialConfigured === true);
    check('describeBackend never echoes the credential value',
      !JSON.stringify(describedWithToken).includes('test-token-not-a-real-secret'));
    delete process.env.SECURECERTIFY_IPFS_API_TOKEN;
    check('with no token configured, none is reported',
      ipfs.describeBackend().credentialConfigured === false);
  } finally {
    // closeAllConnections() before close(): the module's fetch client keeps its
    // sockets alive, and close() alone only stops the listener. Leaving them
    // open holds the event loop and, on Windows, races libuv's handle teardown
    // at exit.
    mock.server.closeAllConnections();
    mock.server.close();
    if (savedUrl === undefined) delete process.env.SECURECERTIFY_IPFS_API_URL;
    else process.env.SECURECERTIFY_IPFS_API_URL = savedUrl;
  }

  // ---- Part E: unavailable and error states ------------------------------
  section('E. unavailable states are explicit, with no silent fallback');

  process.env.SECURECERTIFY_IPFS_API_URL = 'http://127.0.0.1:1';
  const down = await ipfs.status();
  check('an unreachable node is reported, not hidden',
    down.enabled === true && down.reachable === false && down.code === 'IPFS_UNAVAILABLE');
  check('publication against an unreachable node fails explicitly',
    await attempt({ filePath: SAMPLE, authorized: true, consentToPublicDisclosure: true }) === 'IPFS_UNAVAILABLE');
  check('fetch against an unreachable node fails explicitly', await (async () => {
    try { await ipfs.fetchByCid(CID_V1); return false; }
    catch (e) { return e.code === 'IPFS_UNAVAILABLE'; }
  })());
  check('failure never returns a fabricated CID',
    await attempt({ filePath: SAMPLE, authorized: true, consentToPublicDisclosure: true }) !== 'PUBLISHED');
  delete process.env.SECURECERTIFY_IPFS_API_URL;
  delete process.env.SECURECERTIFY_IPFS_ENABLED;

  // ---- Part F: nothing existing changed ----------------------------------
  section('F. local storage, AI and public verification are untouched');

  check('resolveSafeFilePath remains the application serving path',
    /resolveSafeFilePath/.test(accessSrc));
  check('the download route does not consult IPFS',
    !/ipfs/i.test((accessSrc.match(/router\.get\('\/certificates\/:id\/download'[\s\S]{0,2000}/) || [''])[0]));
  check('the AI bridge still reads a local path',
    /filePath/.test(fs.readFileSync(path.join(SERVER, 'services', 'mlInference.js'), 'utf-8')));
  check('SHA-256 integrity is still computed from local bytes',
    /computeFileHash/.test(fs.readFileSync(path.join(SERVER, 'fileAccess.cjs'), 'utf-8')));

  // The public QR route's payload is an explicit allow-list; a CID must not
  // have crept into it.
  const publicBlock = (accessSrc.match(/res\.json\(\{\s*data: \{\s*result,[\s\S]*?\n    \}\);/) || [''])[0];
  check('the public verification payload was located for inspection', publicBlock.length > 0);
  check('public verification does not expose an IPFS CID',
    !/ipfs/i.test(publicBlock), publicBlock.slice(0, 80));
  check('public verification still withholds the SHA-256',
    /publicIntegrity/.test(publicBlock) && !/storedHash|computedHash/.test(publicBlock));

  // ---- Part G: no secrets -------------------------------------------------
  section('G. no secrets in source');

  const moduleSrc = fs.readFileSync(path.join(SERVER, 'services', 'ipfsStorage.js'), 'utf-8');
  check('the module reads its API URL from the environment',
    /process\.env\.SECURECERTIFY_IPFS_API_URL/.test(moduleSrc));
  check('the module reads its credential from the environment',
    /process\.env\.SECURECERTIFY_IPFS_API_TOKEN/.test(moduleSrc));
  check('no bearer token literal is embedded',
    !/Bearer\s+[A-Za-z0-9_\-.]{12,}/.test(moduleSrc));
  for (const pattern of [/sk_live/, /-----BEGIN [A-Z ]*PRIVATE KEY-----/, /api[_-]?key\s*[:=]\s*['"][^'"]{12,}/i]) {
    check(`no secret matching ${pattern} in the module`, !pattern.test(moduleSrc));
  }
  check('the module never logs a credential', !/console\.(log|error|warn)\([^)]*TOKEN/i.test(moduleSrc));
  check('the default API URL is loopback, not a public service',
    /127\.0\.0\.1/.test(moduleSrc) && !/pinata|infura|web3\.storage|nft\.storage/i.test(moduleSrc));

  // ---- nothing persistent was touched ------------------------------------
  section('the suite touched no persistent state');

  check('database.sqlite is byte-for-byte unchanged',
    fs.existsSync(dbPath) ? sha256File(dbPath) === dbBefore : true);
  check('uploads/ is unchanged',
    (fs.existsSync(UPLOADS) ? fs.readdirSync(UPLOADS, { recursive: true }).sort().join('|') : '') === uploadsBefore);
  check('IPFS is disabled again at the end of the run', ipfs.isEnabled() === false);

  console.log('\n----------------------------------------');
  console.log('  ' + pass + ' passed, ' + fail + ' failed');
  console.log('----------------------------------------\n');
  // exitCode rather than exit(): this is the only suite that opens real
  // sockets, and calling exit() while the fetch client still holds a pooled
  // connection trips a libuv handle-teardown assertion on Windows. Releasing
  // the pool and letting the loop drain exits cleanly with the same status.
  const dispatcher = globalThis[Symbol.for('undici.globalDispatcher.1')];
  if (dispatcher && typeof dispatcher.destroy === 'function') await dispatcher.destroy();
  process.exitCode = fail === 0 ? 0 : 1;
})().catch((e) => { console.error('HARNESS ERROR', e); process.exit(1); });
