# SentinelAI

**SentinelAI: An AI-Powered Security Operations Platform for Intelligent Threat Detection and Incident Analysis**

> **Release Scope & Safety Notes:**
> - Bind the backend strictly to **`127.0.0.1`** (never `0.0.0.0`). SentinelAI is a local single-analyst application without multi-user authentication or RBAC.
> - Default runtime ML inference (`rf_nids_v1`) uses **synthetic data only** (`ml/artifacts/nids_rf_v1.joblib`) and does not represent real-world production NIDS accuracy.
> - Separate experimental `CIC-IDS2017` scripts and artifacts exist under `ml/` and gitignored `data/raw/cicids2017/` for offline subset benchmarking only; they are **not integrated** into live runtime detection.
> - Threat-intelligence enrichment defaults to local RFC 5737 test indicators (`TI_PROVIDER=local`) and Copilot defaults to deterministic template grounding (`COPILOT_PROVIDER=local_grounded`). SentinelAI provides human-in-the-loop triage support and never performs autonomous blocking.

---

## Architecture & Data Flow

SentinelAI is built as a Windows-friendly modular monolith:
- **Backend (`backend/app/`):** Python, FastAPI, Uvicorn, SQLAlchemy 2.0, Alembic
  - `POST /api/v1/ingest/upload` → parses `.csv` / `.jsonl` / `.ndjson` logs (max 10 MB) into CSES (`NormalizedEvent`) and `IngestionBatch`
  - `GET /api/v1/ingest/batches`, `GET /api/v1/events` → paginated read views with filter support
  - `POST /api/v1/detect/run`, `GET /api/v1/detect/model`, `GET /api/v1/alerts`, `GET /api/v1/alerts/{id}`, `PATCH /api/v1/alerts/{id}/review` → separated `rule_auth` engine + `ml_nids` detector (`rf_nids_v1`) with `dedup_key` idempotency, disposition filtering/full-set counts, and human-only Analyst Alert Review with append-only audit history
  - `POST /api/v1/incidents/correlate`, `GET/PATCH /api/v1/incidents`, `GET /api/v1/incidents/{id}` → deterministic 15-minute anchor-window correlation, `0–100` heuristic triage risk scoring, status/notes updates
  - `POST /api/v1/incidents/{id}/enrich`, `/mitre`, `/copilot`, `GET .../report?format=markdown|json` → local/opt-in TI (24h cache), evidence-verified MITRE ATT&CK mapping, citation-verified SOC Copilot, Markdown/JSON report exports
  - `GET /api/v1/dashboard/summary`, `GET /health` → exact PostgreSQL counts (including `alerts_by_disposition`) & `SELECT 1` health check
- **Database:** PostgreSQL 16+ (primary store; current Alembic head `0005_add_alert_review_audit`)
- **Frontend (`frontend/`):** React 18, Vite, TypeScript (`Overview`, `Incidents`, `Alerts`, `Batches`, `Events`, `Upload & Pipeline`)
- **Offline ML (`ml/`):** Synthetic NIDS training scripts + isolated experimental `CIC-IDS2017` preprocessing/evaluation scripts

---

## Local Setup & Startup (Windows)

### Prerequisites
- Python 3.11+ (verified locally with Python `3.15.2`)
- Node.js 18+ (`npm` included; built-in `node --test` used for frontend helper tests)
- PostgreSQL 16+ running locally

### 1. Create Database & Configure `.env`
Create your primary PostgreSQL database:
```sql
CREATE DATABASE sentinelai;
```
Copy `.env.example` to `.env` and set your PostgreSQL credentials without committing `.env`:
```powershell
copy .env.example .env
```
Key variables in `.env.example`:
- `DATABASE_URL` (`postgresql+psycopg://postgres:<password>@localhost:5432/sentinelai`)
- `CORS_ORIGINS` (e.g., `http://localhost:5173`)
- `VITE_API_BASE_URL` (e.g., `http://localhost:8000`, or `http://localhost:8001` if running demo on `8001`)
- `TI_PROVIDER=local` (`abuseipdb` opt-in with `ABUSEIPDB_API_KEY`)
- `COPILOT_PROVIDER=local_grounded` (`gemini` opt-in with `GEMINI_API_KEY`)

### 2. Backend Setup, Synthetic ML Artifacts & Migrations
```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
.\.venv\Scripts\alembic.exe upgrade head
cd ..
.\backend\.venv\Scripts\python.exe ml\scripts\generate_synthetic_flows.py
.\backend\.venv\Scripts\python.exe ml\scripts\train_nids_rf.py
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```
*(Note: `ml/artifacts/*.joblib` is gitignored, so `generate_synthetic_flows.py` + `train_nids_rf.py` must be run once on a fresh clone. Existing databases at `0004_add_threat_intel_cache` must run `.\.venv\Scripts\alembic.exe upgrade head` to reach `0005_add_alert_review_audit` before running the updated backend against them.)*

### 3. Frontend Setup & Startup
```powershell
cd frontend
npm install
npm run dev
```
Open `http://localhost:5173` and verify header badges show **API: `healthy`** and **DB: `connected`**. For the guided demo walkthrough using a disposable `sentinelai_demo` database, see [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md).

---

## Supported Log Formats & Limitations
- **Upload formats:** `.csv`, `.jsonl`, `.ndjson` (UTF-8, max `10 MB`, up to `50` line-level validation errors surfaced per batch).
- **CSES fields:** `timestamp` (required), `event_action` (required), `source_type` (`nids_flow`, `auth`, `linux_sys`, `windows_sec`, `firewall`), `source_name`, `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `username`, `hostname`, `outcome`, `ml_features`, `raw_log`.
- **CSV numeric extraction:** Extra finite numeric columns map into `ml_features`; non-finite (`NaN`/`Infinity`) values are omitted so PostgreSQL `JSONB` stays valid.

---

## Model Schemas & Artifacts

### Runtime Model (`synthetic_only`, active in `/api/v1/detect/run`)
- **Artifact:** `ml/artifacts/nids_rf_v1.joblib` + `ml/artifacts/feature_schema.json` + `ml/artifacts/metrics.json`
- **Features (5):** `["flow_duration", "total_fwd_packets", "total_bwd_packets", "dst_port", "src_port"]` (`flow_duration` in seconds-scale synthetic units)
- **Validation:** `NidsMLDetector` validates non-negative finite flow counts, `0–65535` ports, `feature_schema.json`, and `n_features_in_ == 5` (blocking accidental 4-feature experimental model loading).

### Experimental CIC-IDS2017 Pipeline (Isolated, Offline Only)
- **Scripts:** `ml/scripts/preprocess_cicids2017.py` and `ml/scripts/train_eval_cicids2017.py`
- **Data location (gitignored):** `data/raw/cicids2017/`
- **Separate artifacts:** `ml/artifacts/feature_schema_cicids2017.json`, `nids_rf_cicids2017_{binary,multiclass}.joblib`, `metrics_cicids2017*.json`, `preprocess_{summary,conflicts}_cicids2017.json`
- **Features (4):** `["flow_duration", "total_fwd_packets", "total_bwd_packets", "dst_port"]` (`flow_duration` in microseconds; `src_port` absent in `MachineLearningCVE`).
- **Known experimental limits:** Evaluated only on two Friday-afternoon CSVs (`BENIGN`, `DDoS`, `PortScan`) with exact deduplication and `quarantine` conflict handling (`227` conflicting vectors excluded). Because `MachineLearningCVE` omits `Flow ID`, IPs, `Source Port`, and `Timestamp`, row-level stratified splits cannot prevent correlated capture-session leakage.

---

## Testing & Verification Commands

### Backend Unit & Stubbed API Tests (No Live DB Required)
```powershell
cd backend
.\.venv\Scripts\python.exe -m pytest -v
```
- **Limitation:** Core API/pipeline tests (`test_ingest.py`, `test_detection.py`, `test_correlation.py`, `test_e2e_pipeline.py`, etc.) use in-memory SQLAlchemy stubs rather than PostgreSQL, and `test_real_ml_pipeline.py` uses isolated synthetic CSV fixtures. When `SENTINELAI_TEST_DATABASE_URL` is unset, `59` unit/stub/fixture tests run (plus offline Alembic head verification) and the `1` live PostgreSQL integration test is skipped.

### Opt-In PostgreSQL Integration Test (Dedicated `*_test` DB Only)
Create a separate `sentinelai_test` database, migrate it (`alembic upgrade head`), and set `SENTINELAI_TEST_DATABASE_URL`:
```powershell
$env:SENTINELAI_TEST_DATABASE_URL = "postgresql+psycopg://postgres:<password>@localhost:5432/sentinelai_test"
cd backend
.\.venv\Scripts\python.exe -m pytest tests/test_postgres_integration.py -v
```
*(Refuses to run against `sentinelai` or `sentinelai_demo`; skipped cleanly when `SENTINELAI_TEST_DATABASE_URL` is unset.)*

### Frontend Helper Tests & Production Build
```powershell
cd frontend
npm test
npm run build
```
- **Limitation:** `npm test` runs Node unit tests on pure UI utilities (`pagination`, `queryParams`, `reportDownload`, `uploadValidation`, `alertReview`); rendered React DOM behavior was verified via TypeScript compilation (`tsc -b`), Vite build, and live end-to-end browser verification against `sentinelai_test`.

---

## Troubleshooting & Operational Notes
- **Port / CORS alignment:** Ensure `.env` `VITE_API_BASE_URL` matches the uvicorn port (`8000` default or `8001` in demo mode) and `CORS_ORIGINS` matches the Vite origin (`http://localhost:5173`).
- **`503 Database service temporarily unavailable`:** Verify Windows PostgreSQL service is running, `.env` `DATABASE_URL` is valid, and `alembic upgrade head` has been applied.
- **ML model unavailable warning:** Run `generate_synthetic_flows.py` and `train_nids_rf.py` to generate `ml/artifacts/nids_rf_v1.joblib`.

---

## Release Checklist & Feature Status Matrix
See [PROJECT_STATUS.md](PROJECT_STATUS.md) for the complete status breakdown (`COMPLETE`, `MOCKED / LOCAL-DEFAULT`, `EXPERIMENTAL`, `EXTERNAL-DEPENDENT`, `NOT IMPLEMENTED`), release checklist, and latest verified test results.
