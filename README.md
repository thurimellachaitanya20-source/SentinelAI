# SentinelAI

**An AI-assisted Security Operations (SOC) platform for log ingestion, separated rule + synthetic ML detection, alert triage, incident correlation, evidence-grounded investigation, and incident reporting.**

> **Project Status & Safety Boundaries:**
> - **Status:** **Locally verified and demo-ready** within its stated single-analyst scope. SentinelAI is **not** production-hardened, multi-user authenticated, or validated against real-world network traffic.
> - **Network Binding:** Always bind the backend strictly to **`127.0.0.1`** (never `0.0.0.0`). There is no login, RBAC, or multi-tenant isolation.
> - **Synthetic Runtime ML:** Live NIDS inference (`rf_nids_v1`) runs on a model trained solely on **synthetic flows** (`ml/artifacts/nids_rf_v1.joblib`) and does not represent real-world NIDS accuracy.
> - **Isolated Offline `CIC-IDS2017` Experiment:** Separate `ml/scripts/` and `ml/artifacts/*_cicids2017*` files benchmark a two-file Friday-afternoon subset (`BENIGN`, `DDoS`, `PortScan`) offline only; they are **never loaded** by runtime detection.
> - **Local-First & Human-in-the-Loop:** Threat Intel defaults to local RFC 5737 test indicators (`TI_PROVIDER=local`), Copilot defaults to deterministic template grounding (`COPILOT_PROVIDER=local_grounded`), and SentinelAI **never** executes autonomous IP blocking or account changes.

---

## Core Capabilities

- **CSES Log Ingestion & Validation (`POST /api/v1/ingest/upload`):** Parses UTF-8 `.csv`, `.jsonl`, and `.ndjson` logs (up to `10 MB`) into the Common Security Event Schema (`NormalizedEvent`), surfacing up to `50` line-level validation errors per `IngestionBatch` with safe DB rollback.
- **Separated Detection Paths (`POST /api/v1/detect/run`):**
  - **Authentication Rules (`rule_auth`):** Deterministic sliding-window rules (`RULE_AUTH_PRIVILEGED_FAILURE`, `RULE_AUTH_BRUTE_FORCE`, `RULE_AUTH_COMPROMISE_SUSPECTED`).
  - **Synthetic Network-Flow ML (`ml_nids`):** `RandomForestClassifier` (`rf_nids_v1`) scoring flows with `dedup_key` idempotency and strict 5-feature schema/range validation.
- **Human-Only Analyst Alert Review (`GET /api/v1/alerts/{id}`, `PATCH /api/v1/alerts/{id}/review`):** Analysts review alerts as `Needs Review`, `True Positive`, or `False Positive` (requiring rationale up to 2,000 characters for TP/FP), backed by atomic application-level review history (`alert_review_history`), no-op detection, disposition filters, and full-set disposition counts.
- **Incident Correlation & Explainable Triage Scoring (`POST /api/v1/incidents/correlate`):** Deterministic 15-minute anchor-window correlation (`ip:<src_ip>`, fallback `user:<username>`, fallback singleton) with closed-incident immutability and a `0–100` heuristic triage priority score (`risk_breakdown`).
- **Threat Intelligence & MITRE ATT&CK Context:** Local-default Threat Intel (`TI_PROVIDER=local`, 24-hour `threat_intel_cache`) with opt-in `abuseipdb` (non-global IPs blocked), plus evidence-verified MITRE ATT&CK mapping (`T1110`, `T1078`, `T1046`).
- **Evidence-Grounded SOC Copilot & Exports:** Deterministic TF-IDF playbook retrieval + verified PostgreSQL citations (`local_grounded`, opt-in `gemini` with fallback) and Markdown/JSON incident report downloads.

---

## Architecture & Technologies

```mermaid
flowchart LR
  UI["React 18 + Vite + TypeScript UI<br/>(localhost:5173)"] -->|REST JSON| API["FastAPI Modular Monolith<br/>(127.0.0.1:8000)"]

  subgraph Backend["backend/app/ Services"]
    direction TB
    Ingest["Ingestion & CSES Parsers"]
    Detect["rule_auth + ml_nids (rf_nids_v1)"]
    Review["Analyst Alert Review & Audit History"]
    Correlate["15m Anchor Correlator & 0-100 Scorer"]
    Enrich["TI Cache + MITRE ATT&CK + Grounded Copilot"]
    Report["Markdown / JSON Reporting"]
  end

  API --> Backend
  Backend -->|"SQLAlchemy 2.0 + Alembic (0005)"| DB[("PostgreSQL 16+")]
  Playbooks["data/rag_docs/ + data/threat_intel/"] --> Enrich
  OfflineML["ml/scripts/ (Synthetic Training &<br/>Isolated CIC-IDS2017 Benchmark)"] -.->|"Generates gitignored .joblib<br/>(runtime loads rf_nids_v1 only)"| Detect
```

### Tech Stack
- **Backend:** Python 3.11+ (verified on 3.15.2), FastAPI, Uvicorn, SQLAlchemy 2.0, Alembic (`0005_add_alert_review_audit`), Pydantic v2, `psycopg` v3, scikit-learn, joblib
- **Database:** PostgreSQL 16+
- **Frontend:** React 18, TypeScript, Vite (`Overview`, `Incidents`, `Alerts`, `Batches`, `Events`, `Upload & Pipeline`)

### Repository Layout
```text
SentinelAI/
├── backend/
│   ├── app/
│   │   ├── api/            # FastAPI routers (health, ingest, events, detect, incidents, copilot, dashboard)
│   │   ├── db/             # SQLAlchemy models, session management, Alembic migrations (0001–0005)
│   │   ├── schemas/        # Pydantic request/response contracts
│   │   └── services/       # Ingestion, detection, review, correlation, TI, MITRE, Copilot, reporting
│   ├── tests/              # Pytest unit/stubbed API suite + opt-in PostgreSQL integration test
│   └── requirements.txt
├── frontend/
│   ├── src/                # React panels, typed API client, pure helper utilities
│   └── tests/              # Node built-in unit tests for frontend helper logic
├── ml/
│   ├── scripts/            # Synthetic NIDS trainer + isolated CIC-IDS2017 preprocessing/eval scripts
│   └── artifacts/          # Tracked schemas/metrics JSONs (.joblib models are gitignored)
├── data/
│   ├── synthetic/          # Tracked synthetic test logs (demo_attack_scenario.jsonl, sample_auth.jsonl, etc.)
│   ├── rag_docs/           # Curated Markdown playbooks for Copilot TF-IDF retrieval
│   └── threat_intel/       # Local RFC 5737 synthetic threat feed & MITRE ATT&CK catalog
└── docs/                   # Demo guides, rehearsal script, presentation notes, verified UI screenshots
```

---

## Verified UI Previews

*Captured from local end-to-end verification (`http://localhost:5173` → `127.0.0.1:8000` on `sentinelai_test`) using synthetic RFC 5737 test inputs (`198.51.100.77`, `203.0.113.10`):*

![Upload and Pipeline view showing active synthetic NIDS detector banner and row validation error surfacing](docs/screenshots/upload-pipeline.png)

![Incident inspection view showing 90/100 heuristic risk breakdown, RFC 5737 Threat Intel feed, and MITRE ATT&CK tags](docs/screenshots/incident-triage.png)

---

## Windows Setup & Running Locally

### Prerequisites
- **Python 3.11+** (tested locally with Python `3.15.2`; CI runs Python `3.13`)
- **Node.js 22.18+** (`Node.js 24+ LTS` recommended; tested locally on `v26.13.1`) — required for native TypeScript stripping in `node --test` (`npm test`)
- **PostgreSQL 16+** running locally on Windows

### 1. Create Database & `.env`
Create the primary PostgreSQL database in `psql`:
```sql
CREATE DATABASE sentinelai;
```
Copy `.env.example` to `.env` at the repository root and update your local PostgreSQL password (never commit `.env`; both `backend` `Settings`/`alembic` and `frontend` Vite `envDir: ".."` load from the root `.env`):
```powershell
copy .env.example .env
```
Key defaults in `.env.example`:
- `DATABASE_URL=postgresql+psycopg://postgres:postgres@localhost:5432/sentinelai`
- `CORS_ORIGINS=http://localhost:5173`
- `VITE_API_BASE_URL=http://localhost:8000`
- `TI_PROVIDER=local` (`abuseipdb` optional with `ABUSEIPDB_API_KEY`)
- `COPILOT_PROVIDER=local_grounded` (`gemini` optional with `GEMINI_API_KEY`)

### 2. Backend Setup, Synthetic Model Generation & Migrations
Because `.joblib` artifacts are gitignored, generate the synthetic runtime model once on a fresh clone:
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\alembic.exe upgrade head
cd ..
.\backend\.venv\Scripts\python.exe ml\scripts\generate_synthetic_flows.py
.\backend\.venv\Scripts\python.exe ml\scripts\train_nids_rf.py
```
*(Existing databases from earlier revisions at `0004_add_threat_intel_cache` must run `.\.venv\Scripts\alembic.exe upgrade head` to reach `0005_add_alert_review_audit`.)*

Start the backend strictly on loopback (`127.0.0.1`):
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```
- Interactive Swagger docs: `http://127.0.0.1:8000/docs`
- Health check: `GET http://127.0.0.1:8000/health`

### 3. Frontend Setup & Startup
In a second terminal:
```powershell
cd frontend
npm install
npm run dev
```
Open **http://localhost:5173** and confirm the header badges show **API: `healthy`** and **DB: `connected`**.

---

## Short Demo Walkthrough (Synthetic Data)

For a disposable demo database without touching `sentinelai`, see [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md). Using the included synthetic SSH scenario (`data/synthetic/demo_attack_scenario.jsonl`, RFC 5737 IP `203.0.113.10`):

1. **Upload & Pipeline:** Open **Upload & Pipeline**, select `Source Type = auth`, choose `data/synthetic/demo_attack_scenario.jsonl`, and click **Upload & Analyze** (ingests 6 events, runs `rule_auth` detection, and correlates alerts).
2. **Alerts & Analyst Review:** Open **Alerts** to inspect full-set disposition counts (`Needs Review`, `True Positive`, `False Positive`), filter by `Detector`, `Severity`, or `Disposition`, click **Review**, mark an alert `True Positive` with a rationale, and click **Save Review** to record an application-level review history entry.
3. **Incidents & Risk Breakdown:** Open **Incidents**, click **Inspect** on `Correlated activity from 203.0.113.10`, and review the additive `0–100` heuristic score (`severity_points`, `volume_points`, `confidence_points`, `ti_bonus_points`, `corroboration_points`).
4. **Threat Intel & MITRE ATT&CK:** Click **Enrich Threat Intel** (matches the local RFC 5737 test feed) and **Map MITRE ATT&CK** (maps `T1110: Brute Force` and `T1078: Valid Accounts` based on verified events).
5. **AI SOC Copilot:** Ask *"Why does this incident have this risk score, and what should I verify next?"* and expand **Verified Citations** to trace claims back to stored IDs and playbooks.
6. **Triage & Export:** Set status to `investigating`, save analyst triage notes, and download **Export Markdown** or **Export JSON**.

---

## Testing & Verification Commands

### Backend Unit & Stubbed API Tests (No Live DB Required)
On a fresh clone where `ml/artifacts/*.joblib` has not yet been created, generate `ml/artifacts/nids_rf_v1.joblib` first using the tracked synthetic training CSV:
```powershell
.\backend\.venv\Scripts\python.exe ml\scripts\train_nids_rf.py
```
Then run the offline suite:
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
- **Observed result (with `SENTINELAI_TEST_DATABASE_URL` unset):** `71 passed, 1 skipped` (includes offline Alembic head verification, streaming upload limits, model path/schema checks, and loopback/CORS boundary tests; `test_real_postgresql_pipeline_roundtrip` is skipped).
- **Coverage boundary:** Core API and pipeline tests (`test_ingest.py`, `test_detection.py`, `test_correlation.py`, `test_e2e_pipeline.py`, etc.) run against in-memory SQLAlchemy stubs rather than a live PostgreSQL server; `test_real_ml_pipeline.py` uses isolated synthetic CSV fixtures.

### Opt-In Live PostgreSQL Integration Test (`*_test` DB Only)
Create a dedicated `sentinelai_test` database, run `alembic upgrade head` against it, and set `SENTINELAI_TEST_DATABASE_URL`:
```powershell
$env:SENTINELAI_TEST_DATABASE_URL = "postgresql+psycopg://postgres:<password>@localhost:5432/sentinelai_test"
cd backend
.\.venv\Scripts\python.exe -m pytest tests/test_postgres_integration.py -v
```
- Enforces an explicit `*_test` database name guard (refuses to run against `sentinelai` or `sentinelai_demo`).
- **Current status:** Not yet re-run after the latest security-hardening changes (skipped during offline verification); previously passed (`2 passed`) at `v1.0.0-demo` against migrated `sentinelai_test`.

### Frontend Unit Tests & Production Build
```powershell
cd frontend
npm test
npm run build
```
- **`npm test`:** Runs built-in `node --test` on `tests/p1_ui_helpers.test.ts` (`8 passed`: pagination, query parameter encoding, upload validation, alert review rationale validation, and sanitized/timed-out Markdown/JSON report download helpers).
- **`npm run build`:** Runs `tsc -b && vite build`. Rendered React DOM behavior is verified via TypeScript compilation, Vite bundling, and manual local browser E2E testing rather than React Testing Library.

### Automated CI (`.github/workflows/ci.yml`)
On every push or pull request to `main` (and weekly on Mondays), GitHub Actions runs four isolated jobs without touching any local developer `.env` or database:
- **`backend-tests` (Python `3.13`):** Installs `backend/requirements.txt`, generates the synthetic runtime model (`python ml/scripts/train_nids_rf.py`), and runs `pytest -v` in `backend/` without a database.
- **`postgres-integration` (Python `3.13` + ephemeral `postgres:16`):** Spins up an isolated `sentinelai_ci_test` PostgreSQL container, generates the synthetic model, runs `alembic upgrade head` (`0001` → `0005`), and executes `pytest tests/test_postgres_integration.py -v`.
- **`frontend-checks` (Node.js `24`):** Runs `npm ci`, `npm test`, and `npm run build` in `frontend/`.
- **`dependency-audit`:** Runs `pip-audit` on resolved Python dependencies and `npm audit --omit=dev --audit-level=moderate` on `frontend/package-lock.json` (plus a non-blocking full `npm audit` report for `devDependencies`).

### Dependency Review & Update Process
1. **Review Advisories:** Check `pip-audit` and `npm audit` CI output for package name, resolved version, CVE/GHSA ID, severity, runtime vs. dev-only scope, and whether SentinelAI reaches the affected code path.
2. **Validate Before Upgrading:** Test compatible patch/minor updates in an isolated environment and re-run `pytest`, `npm test`, and `npm run build`.
3. **Gate Major Upgrades:** Treat breaking major upgrades (such as `vite` `5.x` → `8.x` for `devDependencies`) as separate reviewed changes rather than blind upgrades.

---

## ML Models: Synthetic Runtime vs. Offline CIC-IDS2017 Experiment

| Aspect | Active Runtime Model (`rf_nids_v1`) | Experimental `CIC-IDS2017` (`rf_cicids2017_*`) |
|---|---|---|
| **Runtime Status** | **Active** in `POST /api/v1/detect/run` | **Isolated, offline only** (blocked from live inference) |
| **Dataset** | Generated synthetic CSV (`4,500` train / `1,500` test) | Two Friday-afternoon `MachineLearningCVE` CSVs (`DDoS`, `PortScan`) |
| **Features** | **5** (`flow_duration`, `total_fwd_packets`, `total_bwd_packets`, `dst_port`, `src_port`) | **4** (`flow_duration`, `total_fwd_packets`, `total_bwd_packets`, `dst_port`) |
| **Duration Unit** | Seconds-scale synthetic distribution | Microseconds (`MachineLearningCVE` unit) |
| **Metrics Snapshot** | Synthetic test split (`1.0` F1 in `ml/artifacts/metrics.json`; synthetic only) | Holdout split (`89,231` rows after exact dedup & `227` quarantined conflict vectors): Binary `0.9834` acc / `0.9965` ROC-AUC; Multiclass `0.9841` acc / `0.9836` macro-F1 |
| **Key Limitation** | Does not reflect real network traffic | Covers only 2 attack classes; CSV omits `Flow ID`, IPs, `Source Port`, `Timestamp`, so stratified splits cannot prevent correlated capture-session leakage |

---

## Known Limitations & Safety Boundaries

1. **Single-Analyst Loopback Scope:** No user authentication, session management, or RBAC; `AlertReviewHistory` records timestamps and rationale deltas without inventing user accounts. Always keep Uvicorn on `127.0.0.1`.
2. **No Live Packet/Agent Collectors:** Ingests batch `.csv`, `.jsonl`, and `.ndjson` uploads (`<= 10 MB`), not streaming syslog/Kafka/agent telemetry.
3. **No Autonomous Response:** SentinelAI supports analyst triage and documentation; it does not block IPs, disable users, or alter firewall rules.
4. **Heuristic & Candidate Outputs:** The `0–100` incident risk score is a deterministic triage priority score (not a calibrated probability), and MITRE ATT&CK tags provide candidate context rather than proof of compromise.
5. **External Providers Opt-In:** AbuseIPDB and Gemini are disabled unless configured (`TI_PROVIDER=abuseipdb`, `COPILOT_PROVIDER=gemini`); external calls enforce timeouts, global-IP filtering, sanitization, and local fallbacks.
6. **Application-Level Review History Only:** `alert_review_history` is maintained by the FastAPI review endpoint, not enforced by database triggers or restricted SQL roles. The database does not block direct `UPDATE`/`DELETE` statements, deleting an alert cascades (`ON DELETE CASCADE`) to its history, and the history is not protected against database administrators, direct database access, or compromised database credentials.
7. **Trusted Local Joblib Artifacts (No Cryptographic Verification):** Runtime ML loading restricts `ML_MODEL_PATH` to `ml/artifacts/nids_rf_v1.joblib` and validates co-located `feature_schema.json` / `metrics.json` metadata and `RandomForestClassifier` shape before inference, but `joblib` artifacts are still treated as trusted local pickle inputs without cryptographic signatures or hash pinning.

---

## Further Documentation

- [PROJECT_STATUS.md](PROJECT_STATUS.md) — Complete component status matrix, migration history, limitations, and release checklist
- [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md) — Disposable `sentinelai_demo` setup and step-by-step walkthrough
- [docs/DEMO_REHEARSAL.md](docs/DEMO_REHEARSAL.md) — 5-minute click-by-click demo script and panel Q&A
- [docs/PRESENTATION_NOTES.md](docs/PRESENTATION_NOTES.md) — Pre-demo checklist, core talking points, and future scope
