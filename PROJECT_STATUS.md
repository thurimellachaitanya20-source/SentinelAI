# SentinelAI — Project Status & Release Readiness

**Last Updated:** 2026-12-05  
**Current State:** Complete Hardened Local Release (`v0.7.0-m7` + M8 UI/Audit, Analyst Alert Review Workflow, & Isolated Experimental CIC-IDS2017 Pipeline)

---

## 1. Feature & Component Status Matrix

| Area / Feature | Status | Details & Verification Basis |
|---|---|---|
| Health check & PostgreSQL pool (`GET /health`) | **COMPLETE** | `SELECT 1` readiness, safe `503` degraded JSON (`test_health.py`, browser E2E). |
| Log ingestion (`POST /api/v1/ingest/upload`) | **COMPLETE** | `.csv`/`.jsonl`/`.ndjson`, 10 MB limit, filename sanitization, stripped CSV headers, non-finite `ml_features` filtering, capped 50 line errors, DB rollback (`test_ingest.py`, browser E2E). |
| Paginated Batches & Events UI + APIs | **COMPLETE** | `GET /api/v1/ingest/batches`, `GET /api/v1/events`, `BatchesPanel.tsx`, `EventsPanel.tsx`, filter + pagination helpers (`test_ingest.py`, `p1_ui_helpers.test.ts`, browser E2E). |
| Auth rule engine (`rule_auth`) | **COMPLETE** | Deterministic `RULE_AUTH_PRIVILEGED_FAILURE`, `RULE_AUTH_BRUTE_FORCE`, `RULE_AUTH_COMPROMISE_SUSPECTED` (`test_detection.py`, browser E2E). |
| Synthetic NIDS ML detector (`ml_nids`) | **COMPLETE (SYNTHETIC DATA)** | `rf_nids_v1` (5 features, seconds unit), range + `n_features_in_` + `feature_schema.json` checks, `GET /api/v1/detect/model`, isolated from 4-feature CIC-IDS2017 (`test_detection.py`). |
| Analyst Alert Review & Audit History | **COMPLETE** | `needs_review` / `true_positive` / `false_positive` dispositions, required rationale (<=2000 chars) for TP/FP, `reviewed_at` tracking, atomic application-level `alert_review_history` with no-op skip, full-set `disposition_counts`, `alerts_by_disposition` dashboard bars (`test_detection.py`, `test_postgres_integration.py`, `p1_ui_helpers.test.ts`, browser E2E). |
| Alert correlation & heuristic risk score | **COMPLETE** | 15-minute anchor window, closed-incident immutability, `0–100` transparent breakdown (`test_correlation.py`, browser E2E). |
| Threat-intelligence enrichment (`TI_PROVIDER`) | **LOCAL-DEFAULT / OPT-IN EXTERNAL** | Defaults to `local` RFC 5737 feed (`is_synthetic_test: true`); optional `abuseipdb` enforces global-IP check, timeout, and no-cache fallback (`test_threat_intel.py`, browser E2E). |
| Evidence-based MITRE ATT&CK mapping | **COMPLETE** | Local catalog v1.0 (`T1110`, `T1078`, `T1046`), evidence verification & unmapped reasons (`test_mitre_mapping.py`, browser E2E). |
| Grounded SOC Copilot (`COPILOT_PROVIDER`) | **LOCAL-DEFAULT / OPT-IN EXTERNAL** | Defaults to deterministic `local_grounded` + TF-IDF playbooks; optional `gemini` enforces untrusted-text sanitization, strict JSON schema, citation verification, and fallback (`test_copilot.py`, browser E2E). |
| Dashboard summary & report downloads | **COMPLETE** | Exact SQL aggregates (`alerts_by_disposition` included) + Markdown/JSON fetch-based downloads with error handling (`test_reporting.py`, `p1_ui_helpers.test.ts`, browser E2E). |
| Security & reliability hardening | **COMPLETE (LOCAL SINGLE-ANALYST)** | `127.0.0.1` binding documented, defensive response headers (`nosniff`, `DENY`, `no-referrer`, `no-store`), NUL-byte (`0x00`) isolation, `source_name` length clamping, Markdown report inline sanitization, Gemini `x-goog-api-key` header transport, frontend `Content-Disposition` sanitization + timeout, global `SQLAlchemyError` `503` handler, least-privilege CORS, `Settings` range validation (`test_hardening.py`, `test_copilot.py`, `p1_ui_helpers.test.ts`). |
| Real-dataset `CIC-IDS2017` evaluation | **EXPERIMENTAL ONLY** | Separate scripts & artifacts (`BENIGN`, `DDoS`, `PortScan` Friday subset only; 4 features in microseconds; quarantined `227` conflict vectors; **not integrated** into live runtime). |
| Multi-user Auth / RBAC / Live Collectors | **NOT IMPLEMENTED** | Out of scope for local single-analyst v1; requires authentication design before any non-loopback deployment. |

---

## 2. Database & Migrations

- **Alembic Head:** `0005_add_alert_review_audit` (chain: `0001_initial_schema` → `0002_add_alerts_table` → `0003_add_incidents_tables` → `0004_add_threat_intel_cache` → `0005_add_alert_review_audit`).
- **Database Migration Status:**
  - `sentinelai_test`: Migrated to `0005_add_alert_review_audit` and verified end-to-end (integration tests + live browser E2E).
  - `sentinelai` and `sentinelai_demo`: Preserved untouched at `0004_add_threat_intel_cache`. Run `.\.venv\Scripts\alembic.exe upgrade head` against those databases before launching the updated backend code against them.
- **PostgreSQL Test Guard:** `backend/tests/test_postgres_integration.py` skips unless `SENTINELAI_TEST_DATABASE_URL` targets an explicit `*_test` database.

---

## 3. Known Limitations

1. **Test Stubs vs Live PostgreSQL:** Standard backend tests (`71` tests) run offline against in-memory SQLAlchemy session stubs (`1` live PostgreSQL roundtrip test skipped unless `SENTINELAI_TEST_DATABASE_URL` is set), while `test_postgres_integration.py` verifies real PostgreSQL schema/migrations/constraints against `sentinelai_test`.
2. **Frontend Test Framework:** Automated Node unit tests (`8` tests) cover pure utility modules (`pagination`, `queryParams`, `reportDownload`, `uploadValidation`, `alertReview`); DOM rendering is verified via `tsc -b`, Vite production build, and live browser E2E testing rather than React Testing Library.
3. **Synthetic Runtime ML:** `rf_nids_v1` trains on generated synthetic distributions and uses seconds-scale durations plus `src_port`.
4. **Experimental `CIC-IDS2017` Subset:** Covers only Friday-afternoon `DDoS` + `PortScan` + `BENIGN`. `MachineLearningCVE` omits `Flow ID`, IPs, `Source Port`, and `Timestamp`, so stratified holdout splitting after deduplication still cannot prevent correlated capture-session leakage.
5. **Single-Analyst Loopback Scope:** No login, session auth, or multi-tenant isolation; must bind strictly to `127.0.0.1` (and Alert Review audit rows record timestamps and disposition/rationale deltas without inventing user identity).
6. **Application-Level Review History Only:** `alert_review_history` is recorded by the application layer (`PATCH /api/v1/alerts/{id}/review`). The database does not prevent direct `UPDATE`/`DELETE` queries, deleting an alert cascades (`ON DELETE CASCADE`) to its history rows, and history is not protected against database administrators, direct database access, or compromised database credentials.
7. **Trusted Local Joblib Artifacts:** `NidsMLDetector` restricts `ML_MODEL_PATH` to `ml/artifacts/nids_rf_v1.joblib` and validates schema/metadata before loading, but `joblib` files remain trusted local pickle inputs without cryptographic integrity verification (no hash pinning or signatures).

---

## 4. Release Readiness Checklist

- [x] `.env.example` documents all required variables without secrets; `.env`, `data/raw/`, and `ml/artifacts/*.joblib` remain gitignored.
- [x] Synthetic `rf_nids_v1` (`nids_rf_v1.joblib`, `feature_schema.json`, `metrics.json`) untouched and verified.
- [x] Experimental `CIC-IDS2017` artifacts (`*_cicids2017*`) kept completely isolated and verified rejected by runtime 5-feature `NidsMLDetector`.
- [x] Alembic head (`0005_add_alert_review_audit`) verified offline and applied cleanly to `sentinelai_test`.
- [x] Offline backend test suite (`pytest`, `SENTINELAI_TEST_DATABASE_URL` unset) passes (`71 passed, 1 skipped`).
- [ ] Re-run `tests/test_postgres_integration.py` against `sentinelai_test` after latest Steps 1–5 hardening changes (previously `2 passed` at `v1.0.0-demo`).
- [x] Frontend TypeScript compilation, Vite production build, Node helper tests (`8 passed`), and live browser E2E walkthrough pass cleanly.
- [ ] Apply `alembic upgrade head` (`0005_add_alert_review_audit`) to `sentinelai` / `sentinelai_demo` when ready to upgrade those databases for live runtime use.

---

## 5. Final Completion Summary

- **Verification Posture:** SentinelAI is **locally verified and demo-ready within its stated scope**. It is **not** claimed to be deployed, production-ready, or validated on real-world production NIDS traffic.
- **Verified Automated & E2E Checks:**
  - Latest offline backend unit/stub/fixture suite (`SENTINELAI_TEST_DATABASE_URL` unset): `71 passed, 1 skipped` (`test_real_postgresql_pipeline_roundtrip` skipped).
  - Live PostgreSQL integration suite (`tests/test_postgres_integration.py` on `sentinelai_test`): Not re-run after latest Steps 1–5 hardening changes (previously `2 passed` at `v1.0.0-demo`).
  - Frontend Node utility tests (`npm test`): `8 passed, 0 failed`; TypeScript/Vite build (`npm run build`): passed cleanly.
  - Browser E2E verification (`http://localhost:5173` → `127.0.0.1:8000` on `sentinelai_test`): all workflows passed (health, Overview counts + disposition breakdown, auth/NIDS uploads & line errors, Alert Review dispositions/rationale/history/no-op/filter/refresh persistence, Threat Intel enrichment, MITRE ATT&CK mapping, Copilot citations, and Markdown/JSON report downloads).
- **Current Migration Revision & Explicit Limitations:**
  - `sentinelai_test` is migrated to `0005_add_alert_review_audit`; `sentinelai` and `sentinelai_demo` remain untouched at `0004_add_threat_intel_cache` and require a deliberate `alembic upgrade head` before running the updated backend against them.
  - Runtime ML inference uses only the synthetic 5-feature `rf_nids_v1` model (`seconds` duration scale).
  - `CIC-IDS2017` artifacts (`BENIGN`, `DDoS`, `PortScan` Friday subset, 4 features, `microseconds`) remain strictly offline/experimental and are not integrated into runtime detection.
  - SentinelAI is loopback-only (`127.0.0.1`) with no user login or RBAC.

---

## 6. Fresh-Clone Reproducibility, Demo Walkthrough & CI Status

- **Isolated Fresh-Clone Verification (2026-12-05):** Verified in a clean temporary Git clone (`0` pre-existing `.env`, `.venv`, `node_modules`, or `.joblib`) against an isolated temporary PostgreSQL 16 database (`sentinelai_fresh_clone_test`, dropped after cleanup):
  - Fresh `python -m venv .venv` + `pip install -r requirements.txt` succeeded.
  - `alembic.exe upgrade head` migrated cleanly from empty schema to `0005_add_alert_review_audit`.
  - `generate_synthetic_flows.py` + `train_nids_rf.py` produced runtime artifact `rf_nids_v1` (`ml/artifacts/nids_rf_v1.joblib`).
  - Fresh-clone checks passed: `65 passed, 1 skipped` (offline `pytest`), `2 passed` (`tests/test_postgres_integration.py`), `uvicorn` startup (`/health` -> `healthy`/`connected`, `/api/v1/detect/model` -> `rf_nids_v1 loaded`), and frontend `npm install`, `npm test` (`8 passed`), and `npm run build`.
- **Verified 3–5 Minute Demo Walkthrough (`data/synthetic/demo_attack_scenario.jsonl`, RFC 5737 `203.0.113.10`):**
  1. **Ingest events:** Upload `demo_attack_scenario.jsonl` (`source_type=auth`) → `6` normalized events persisted.
  2. **Inspect detections/alerts:** Run detection → `7` `rule_auth` alerts surfaced with full-set disposition counts.
  3. **Perform Analyst Review:** Submit `true_positive` + rationale → disposition persists with application-level `alert_review_history`.
  4. **Inspect incident details:** Correlate → `risk_score=90` heuristic breakdown, enrich RFC 5737 Threat Intel (`+20` pts), map MITRE ATT&CK (`T1110`, `T1078`), query Grounded Copilot (`local_grounded` + citations).
  5. **Export report:** Download sanitized Markdown (`incident-<id>.md`) or JSON (`incident-<id>.json`).
  - See [README.md](README.md), [docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md), and [docs/DEMO_REHEARSAL.md](docs/DEMO_REHEARSAL.md) for click-by-click steps.
- **GitHub Actions CI (`.github/workflows/ci.yml`):** Automated workflow runs `Backend Offline Tests` (Python `3.13`), `PostgreSQL Integration Test` (ephemeral `postgres:16` `sentinelai_ci_test`), and `Frontend Tests & Build` (Node `24`) on pushes and PRs to `main` (verified passing on commit `bf1f15d`).
