# SecureCertify — ML module

Isolated Python environment and module architecture for the certificate
**fraud-analysis** work.

**This is wired into the running application, and it is one advisory model,
not four.** `server/mlInference.cjs` spawns `ml/analyze.py` as a child process
from `server/certificateAccess.cjs`, and the resulting envelope is merged into
`server/certificateAnalysis.cjs`'s rule-based result as a summarised `ai`
field (§5). Two of the five candidate stages are actually served in that path
— the frozen Phase 2B XGBoost classifier and the Phase 2A Isolation Forest —
and both are trained artifacts on disk, not stubs. EfficientNet-B0 (Phase 2C)
and evidence fusion (Phase 2D/2H) were trained and evaluated but are **not**
served; see §3's production-status table for exactly why and what each
non-served stage's `analyze()` raises instead. The Node/Express + React
application otherwise behaves exactly as it did before this module existed:
every failure mode here degrades to `model_status: "unavailable"`, never to a
thrown error.

---

## 1. Environment

**CPython 3.14.2** (`C:\Users\HP\AppData\Local\Programs\Python\Python314`), the
`py` launcher default, in `ml/.venv` (`include-system-site-packages = false`).

Two interpreters exist on this machine: 3.14.2 and 3.11.5 (Anaconda base). 3.14
was chosen because the current scientific stack has already moved past 3.11 —
`numpy` 2.5.2 and `scipy` 1.18.1 both declare `requires_python >= 3.12` and
publish no cp311 wheel, and `xgboost` is capped at 3.2.0 on 3.11 versus 3.4.1
elsewhere. The 3.11 is also *Anaconda base*, and a venv layered on conda base
stays coupled to that installation's DLLs on Windows — the usual source of
`numpy`/OpenCV import failures. Isolation is the point here.

> **Do not pin the interpreter to 3.14.1.** `torchvision` and `networkx` both
> declare `requires_python != 3.14.1`. 3.14.2 is fine.

**Installed (Phase 1E)** — the versions Phase 1A predicted, exactly:

| Package | Installed | Import |
|---|---|---|
| torch | **2.14.0+cpu** | `torch` |
| torchvision | **0.29.0+cpu** | `torchvision` |
| opencv-python | **5.0.0** | `cv2` |
| pillow | **12.3.0** | `PIL` |
| scikit-learn | **1.9.0** | `sklearn` |
| xgboost | **3.4.1** | `xgboost` |

CPU build: `torch.cuda.is_available()` is `False`, 8 threads. EfficientNet-B0
constructs from `torchvision.models.efficientnet_b0(weights=None)` — 5.3M
parameters, architecture only — and Phase 2C fine-tuned it from a **locally
supplied** ImageNet checkpoint, SHA-256-verified before use
(`train_visual.py`); `torch.hub`'s own download path is deliberately disabled
during training so nothing can silently fetch weights over the network. The
resulting artifact is `data/models/visual.pt` — trained, evaluated, and not
served (§3.1).

Transitively: `numpy` 2.5.2, `scipy` 1.18.1, `joblib` 1.6.0, `threadpoolctl`
3.6.0, `sympy` 1.14.0, `mpmath` 1.3.0, `networkx` 3.6.1, `filelock` 3.32.5,
`fsspec` 2026.7.0, `jinja2` 3.1.6, `markupsafe` 3.0.3, `cloudpickle` 3.1.2,
`narwhals` 2.25.0, `typing_extensions` 4.16.0, `setuptools` 84.0.0.

---

## 2. The rule that governs everything here

**This module is advisory. It answers one question — "does this document look
unusual?" — and it is not permitted to answer any other.**

It may never determine, assert, or influence:

| Question | Who owns it |
|---|---|
| Does the file match its fingerprint? | `server/fileAccess.cjs` (SHA-256) |
| Is the certificate valid / issued / revoked? | `certificates.status`, `revoked_at` |
| May this user see it? | `server/authorize.cjs`, `server/grants.cjs` |
| Is it anchored on the ledger? | `server/blockchain.cjs` |

This is enforced, not merely documented. `contract.assert_advisory_only()` runs
on **every** response envelope before it leaves `analyze()` and raises if the
response carries `verified`, `valid`, `integrity`, `sha256`, `revoked`,
`status`, `authorized`, `blockchain_status`, `qr_token` or similar. A future
contributor who adds a verdict field gets an exception, not a silent security
regression.

A second guard: **when no model is loaded, scores are `null`, never `0`.** A
zero would read as "we checked and it's fine". The band `UNKNOWN` exists for
the same reason and is distinct from `LOW`.

---

## 3. Module structure

```
ml/
  DATASET.md                       dataset strategy + feature-schema design
  analyze.py                       CLI boundary — JSON stdin → JSON stdout
  securecertify_ml/
    __init__.py                    public surface: analyze()
    inference.py                   THE entry point + risk banding
    contract.py                    request/response schema + advisory guard
    errors.py                      typed error / unavailable states
    preprocessing/__init__.py      stage 1 — load, deskew, normalise, path containment
    features/__init__.py           stage 2 — engineered feature vector
    features/schema.py             versioned feature schema (48 features, v1.0.0)
    visual/__init__.py             stage 3 — CNN manipulation detection
    anomaly/__init__.py            stage 4 — unsupervised outlier scoring
    classifier/__init__.py         stage 5 — structured-feature classifier
    artifacts/__init__.py          stage 6 — model artifact discovery + provenance
    dataset/manifest.py            manifest schema v1.1.0 + deterministic splits
    dataset/loaders.py             provenance gate, in-place archive scanning
    dataset/sidtd.py               SIDTD annotation -> taxonomy mapping
    dataset/templates.py           50 fictional template families, 12 archetypes
    dataset/render.py              deterministic rendering + field boxes
    dataset/tamper.py              11 controlled manipulations
    dataset/generate.py            genuine pages + their lineage of children
  data/models/                     trained artifacts (gitignored): classifier,
                                    anomaly, visual, fusion + fusion_weighted
  .venv/                           (gitignored)
```

Every stage in `securecertify_ml/` is implemented — `preprocessing`,
`features`, `visual`, `anomaly`, `classifier`, `artifacts` all have working
code behind them, and `data/models/` holds a trained artifact for each of
classifier, anomaly, visual and fusion. What is **not** implemented is
*serving* two of them: `visual.analyze()` and `fusion.analyze()` each raise
`NotImplementedError` deliberately, because serving either needs Stage 1
preprocessing inside the request path, which does not exist (§3.1 explains
why). `visual.score_paths()` and fusion's offline `predict_one()` work fine
and are what Phases 2C/2D/2G/2H trained and evaluated against. Only
`classifier` and `anomaly` are wired into `inference.analyze()`.

### 3.1 Production status (Phases 2A–2H)

The numbers below are measured, not estimated, and come from
`ml/data/results/*.json` and `ml/securecertify_ml/inference.py`. All of it was
trained and evaluated on the 6,000-sample synthetic corpus (§1 of
[DATASET.md](DATASET.md)) — synthetic manipulations from this project's own
generator, not real forgeries.

| Phase | What it did | Outcome |
|---|---|---|
| **2A** | Built the 6,000-sample corpus (3,000 genuine incl. 1,500 `benign_recompression`, 3,000 forged across 10 tamper classes, 50 template families) and trained an Isolation Forest over `ANOMALY_FEATURES` (genuine-only). | **Served**, as a second, unfused number. `roc_auc` 0.53–0.57 across splits — weak, expected of an unsupervised model on synthetic tampering, kept because it doesn't inherit the synthesis bias the classifier does. |
| **2B** | Trained XGBoost over the 45-feature fusion view (6-candidate grid, selected on validation PR-AUC). | **Served — this is the production classifier.** `test` ROC-AUC 0.683 / PR-AUC 0.715; `unseen_template` ROC-AUC 0.650 / PR-AUC 0.690. Frozen: every later phase compares against this exact artifact and none has replaced it. |
| **2C** | Trained EfficientNet-B0 on 224×224 page renders. | **Not served.** Train ROC-AUC 0.70 but `test`/`unseen_template` ROC-AUC only 0.578/0.565 — a large train/generalisation gap — and its validation-calibrated thresholds land at **3.6× their target false-positive rate on test**. Even if Stage 1 preprocessing existed to serve it, this generalisation gap is a second, independent reason it isn't in the request path. |
| **2D** | Averaged calibrated XGBoost + CNN + Isolation Forest scores (equal weights). | **Measured and rejected.** Did not beat frozen Phase 2B XGBoost on `unseen_template`; blending diluted the strongest model rather than adding signal. |
| **2E** | Implemented the 18 `future_derived` image-forensic features (`imaging.py`). | **Implemented, on by default in feature extraction — but inert on this corpus.** Every numeric feature has genuine-vs-forged Cohen's *d* < 0.23; the corpus's whole-page re-encoding erases the local compression discontinuity these features look for (details in DATASET.md §2.5). Verified to leave the frozen classifier and anomaly scores bit-identical. |
| **2F** | Built an opt-in "realism" capture mode so a tampered region gets its own local JPEG history before page-wide delivery. | **Built, tested, no signal.** A paired 1,000/1,000-sample pilot found no feature reaching \|d\| ≥ 0.20 in either arm. Kept in the code, off by default, because the mechanism is right — what's missing is genuine content with its own acquisition history, not a code fix. |
| **2G** | Refit XGBoost (`classifier_v2`) on the same 45 features now that the 18 image-forensic ones are non-constant. | **Measured and rejected.** `test` PR-AUC +0.012 but `unseen_template` PR-AUC **−0.026**, below the 0.02 material-gain bar, with recall dropping at every fixed-FPR operating point. Phase 2B artifact kept unchanged; verified byte-identical after the comparison run. |
| **2H** | Weighted evidence fusion (`fusion_v2`) over the three frozen base models, ablating the equal-Phase-2D weights. | **Measured and rejected.** Best arm on `unseen_template` (`xgb_cnn`, PR-AUC 0.694) still falls short of frozen XGBoost's 0.690 by less than the 0.02 material-gain bar; the selected equal-weight arm is **−0.004** vs. frozen XGBoost. No fusion ships. |

**The known risk-band overshoot.** `HIGH_RISK_THRESHOLD` (0.852455) and
`MEDIUM_RISK_THRESHOLD` (0.723111) are Phase 2B's validation-calibrated
targets for 1% and 5% false-positive rates. They do not hold at those rates on
held-out data:

| split | threshold | target FPR | realized FPR | overshoot | recall |
|---|---|---|---|---|---|
| test | 0.852455 (HIGH) | 1% | 2.4% | 2.4× | 0.186 |
| test | 0.723111 (MEDIUM) | 5% | 8.3% | 1.7× | 0.312 |
| unseen_template | 0.852455 (HIGH) | 1% | 2.0% | 2.0× | 0.178 |
| unseen_template | 0.723111 (MEDIUM) | 5% | 7.2% | 1.4× | 0.268 |

A "HIGH" flag costs roughly a 2–2.4% false-positive rate in practice, not the
1% it was calibrated for, and catches under a fifth of this generator's
forgeries. These are advisory bands feeding a human review, not calibrated
guarantees — `RISK_BAND_PROVENANCE` in `inference.py` carries these same
numbers so a caller can inspect them at runtime.

**Feature schema v1.0.0** — 48 features in a fixed order. The schema's own
availability tags are unchanged since Phase 1 (28 `available_now`, 20
`future_derived`), but Phase 2E implemented extraction for 18 of those 20 in
`features/imaging.py` — so 46 of 48 are actually computed today. The
remaining 2 (`visual_cnn_score`, `anomaly_iforest_score`) are upstream model
outputs, not image measurements, and stay unpopulated because no fusion is
served (§3.1). A model artifact must carry the schema fingerprint it was trained against, and
`artifacts.verify()` refuses to load it otherwise, so a stale model reports
`unavailable` rather than returning plausible wrong numbers. Full design,
including the synthetic-tampering taxonomy, split rules, leakage checks and
evaluation metrics: **[DATASET.md](DATASET.md)**.

Stage order and rationale:

1. **Preprocessing** — deskew, denoise, normalise. Works on a copy in memory,
   **never** rewrites the uploaded file: the stored SHA-256 describes the bytes
   on disk, and a preprocessing step that touched them would silently
   invalidate the fingerprint. The hash is always computed from the original
   bytes before anything here runs.
2. **Feature extraction** — OCR confidence and field presence (from
   `server/ocr.cjs`, passed in the request), page geometry, compression
   artifacts. A feature that cannot be computed is **omitted, not zero-filled**;
   zero is a legitimate value for most of them.
3. **Visual analysis** — a small CNN for splice boundaries and cloned regions.
   Deliberately built **last**: most expensive, least interpretable, easiest to
   fool.
4. **Anomaly detection** — IsolationForest / LOF. Answers "is this unlike the
   others this institution issues", which is attainable, unlike "is this
   forged", which needs labelled forgeries this project will not have. The trap
   is that rarity is not fraud — a rare course or an old template scores high.
5. **Structured classification** — XGBoost over the feature vector, with a
   readable logistic-regression baseline first. Intended primary signal:
   trains on modest data, runs in milliseconds, explains itself.
6. **Artifacts** — discovery, versioning, provenance. Each model carries a JSON
   sidecar recording the feature schema it was trained against; loading a model
   whose schema no longer matches `features.FEATURE_NAMES` yields silently
   wrong scores, the worst failure available to this module, so the loader
   refuses on mismatch.

---

## 4. The entry point

One function. Everything else is an implementation detail behind it.

```python
from securecertify_ml import analyze
result = analyze(payload)     # -> dict
```

`analyze()` is **total: it does not raise.** Bad request, missing file, absent
model, unexpected exception — all come back as a valid response envelope with
`model_status` and `error` set. A caller that receives a dict can always render
it and never has to interpret a traceback.

### Request

```json
{
  "schema_version": "1.0",
  "request_id": "opaque, echoed back",
  "certificate": { "id": "uuid", "file_type": "png", "certificate_name": "..." },
  "file": { "path": "<absolute, resolved by Node>", "sha256": "<64 hex>", "size_bytes": 0 },
  "ocr": { "status": "completed", "data": { "overallConfidence": 0.91 } },
  "context": { "owner_full_name": "..." },
  "options": { "timeout_ms": 30000 }
}
```

`certificate.id` and `file.path` are required. `file.sha256` is **reference
only** — it ties a stored result to the exact bytes analysed. Python never
recomputes it and never reports whether it matches.

`context.owner_full_name` is the one database-derived value, passed in by Node
exactly as it already is for the rule-based layer. This module never opens the
database.

### Response

```json
{
  "schema_version": "1.0",
  "request_id": "...",
  "model_status": "ready | unavailable | degraded | error",
  "advisory": true,
  "authoritative": false,
  "risk_level": "UNKNOWN | LOW | MEDIUM | HIGH",
  "scores": {
    "fraud_probability": null,
    "anomaly_score": null,
    "confidence": null
  },
  "indicators": [
    { "code": "...", "severity": "LOW|MEDIUM|HIGH",
      "source": "preprocessing|structural|visual|anomaly|classifier",
      "message": "...", "evidence": null }
  ],
  "model": {
    "name": null, "version": null, "artifact_sha256": null, "trained_at": null,
    "pipeline_stages": [],
    "runtime": { "python": "3.14.2", "implementation": "CPython", "platform": "win32" }
  },
  "error": { "code": "...", "message": "...", "recoverable": false },
  "generated_at": "ISO-8601 UTC",
  "duration_ms": 0,
  "disclaimer": "..."
}
```

| Field | Meaning |
|---|---|
| `model_status` | `ready` all stages ran · `degraded` some ran · `unavailable` none could · `error` request failed |
| `risk_level` | `UNKNOWN` when there is no signal — **never collapse to `LOW`** |
| `scores` | `null` unless a model actually produced them |
| `indicators` | Why the score is what it is. An indicator explains; it never concludes |
| `model.artifact_sha256` | Provenance of the *model*. Unrelated to certificate integrity |
| `error.recoverable` | Whether retrying the same request could ever succeed |

Score → band: `>= 0.852455` HIGH, `>= 0.723111` MEDIUM, else LOW — Phase 2B's
validation-calibrated thresholds, not placeholders (§3.1 has the realized
false-positive rates, which run above these targets). Named constants
`HIGH_RISK_THRESHOLD` / `MEDIUM_RISK_THRESHOLD` in `inference.py`.

### Error codes

`MODEL_UNAVAILABLE` · `DEPENDENCY_MISSING` · `UNSUPPORTED_FORMAT` ·
`FILE_NOT_FOUND` · `FILE_OUTSIDE_ROOT` · `INVALID_REQUEST` · `TIMEOUT` ·
`INTERNAL`

Error messages are user-facing and carry no paths, tracebacks, or internals.

---

## 5. Node ↔ Python boundary

**This is live.** `server/certificateAccess.cjs` calls `analyzeWithModel()`
from `server/mlInference.cjs` (which spawns `ml/analyze.py`) alongside its
existing call to `analyzeCertificate()` in `server/certificateAnalysis.cjs`,
passing the resulting envelope in as `aiEnvelope`. `certificateAnalysis.cjs`
**merges** it into the rule-based result as a summarised `ai` field — it does
not delegate to it, and the rule-based findings are computed exactly as
before regardless of what the model returns. If Python is unavailable, slow,
or returns `model_status: "unavailable"`, the rule-based result stands on its
own, unaffected — `mlInference.cjs` never throws, only returns a "no signal"
envelope.

The call is a **short-lived child process over stdin/stdout**, not an HTTP
service:

```bash
python ml/analyze.py < request.json          # JSON in, JSON out
python ml/analyze.py --selftest              # contract demo, no input
```

```
exit 0  a response envelope was written (an error envelope counts — the
        analysis ran and reported honestly)
exit 2  stdin was not valid JSON; no envelope could be produced
```

Why a child process rather than FastAPI/Flask:

- **No new attack surface.** A local HTTP service would be a second,
  unauthenticated entry point beside an Express app whose authorization was
  hardened at length. A stdin/stdout child inherits the caller's trust boundary
  instead of creating one.
- **Bounded blast radius.** A wedged or memory-hungry model dies with its
  process. `server/ocr.cjs` already caps OCR at 30s for the same reason, and
  the route is already rate-limited (`analysisLimiter`, 20 per 5 min per user).
- **Crash isolation.** Untrusted files get parsed by large C/C++ libraries
  (OpenCV, libjpeg). A segfault there must not take the API down.

Node is responsible for: resolving the file path via `resolveSafeFilePath()`,
setting `SECURECERTIFY_ML_FILE_ROOT` to the uploads root, imposing a wall-clock
timeout, and treating any non-zero exit or unparseable stdout as
"analysis unavailable". Python re-checks path containment itself
(`preprocessing.resolve_and_check`, using `commonpath` so `/uploads-evil` does
not pass for a root of `/uploads`) — defence in depth, because this process
may one day be invoked by something other than that route.

**No database schema change is needed.** The existing
`certificate_ai_status` / `certificate_ai_analysis` / `certificate_ai_analyzed_at`
columns already store a JSON blob, and the response envelope above fits them as
they stand.

---

## 6. Using it

```bash
# from secure-certify-main/
ml/.venv/Scripts/python.exe ml/analyze.py --selftest
ml/.venv/Scripts/python.exe -m compileall -q ml/analyze.py ml/securecertify_ml

# recreate the venv if lost (it is gitignored)
py -3.14 -m venv ml/.venv

# reinstall dependencies (already done — §1's versions are what Phase 1E installed)
ml/.venv/Scripts/python.exe -m pip install torch torchvision opencv-python pillow scikit-learn xgboost
```

`ml/.venv/`, `__pycache__/`, and the model-output directories (`ml/data/models/`,
`ml/outputs/`, `ml/data/`) are gitignored; see `../.gitignore`.
