# SentinelAI — Final BTech Project Slide Deck Outline (10 Slides)

**Target Duration:** 5–7 minutes (Presentation) + 3–5 minutes (Live Demo)  
**Release Reference:** `SentinelAI v1.0.0 Demo` (`v1.0.0-demo`)

---

## Slide 1: Title & Project Overview
- **Title:** **SentinelAI: An AI-Assisted Security Operations (SOC) Platform for Threat Detection, Correlation, and Investigation**
- **Subtitle:** BTech Final Year Project — Modular Monolith on Windows (`FastAPI + PostgreSQL + React`)
- **One-Line Pitch:** Helps a SOC analyst turn raw security logs into prioritized, explainable incidents with human-in-the-loop review and evidence-grounded investigation reports.
- **Scope Badge:** Locally verified, single-analyst demo release (`127.0.0.1` loopback-only).

---

## Slide 2: Problem Statement & Project Objectives
- **Problems in Traditional / Naive SOC Tools:**
  1. **Alert Fatigue:** Individual failed logins or noisy flow logs create fragmented alerts without context.
  2. **Black-Box AI Risks:** Raw ML scores or ungrounded LLMs can hallucinate attack claims without linking back to real log evidence.
  3. **Lack of Auditability:** Manual triage decisions often lack structured rationale and change history.
- **Core Objectives:**
  - Normalize heterogeneous logs (`.csv`, `.jsonl`, `.ndjson`) into a single Common Security Event Schema (CSES).
  - Separate deterministic authentication rules from tabular ML network-flow detection.
  - Correlate related alerts into prioritized incidents with a transparent `0–100` heuristic score.
  - Keep humans in full control via **Analyst Alert Review** (audit trail), evidence-gated MITRE ATT&CK context, and a citation-verified Copilot.

---

## Slide 3: System Architecture & Data Flow
- **Visual Diagram (use Mermaid or slide boxes):**

```mermaid
flowchart LR
  UI["React 18 + Vite + TypeScript UI<br/>(localhost:5173)"] -->|REST JSON| API["FastAPI Backend<br/>(127.0.0.1:8000)"]
  API --> Ingest["Ingestion & CSES Parser"]
  API --> Detect["Separated Detectors<br/>(rule_auth + ml_nids)"]
  API --> Review["Analyst Alert Review<br/>& Audit History"]
  API --> Correlate["15m Anchor Correlator<br/>& 0-100 Scorer"]
  API --> Enrich["TI Cache + MITRE Mapper<br/>+ Grounded Copilot"]
  API --> Report["Markdown / JSON Export"]
  Ingest & Detect & Review & Correlate & Enrich & Report --> DB[("PostgreSQL 16+<br/>Alembic 0005")]
```

- **Key Architectural Choice:** Windows-native modular monolith (no Docker/Kafka/GPU dependency), making local setup and verification predictable and lightweight.

---

## Slide 4: Technology Stack
- **Backend:** Python 3.11+ (verified on 3.15.2 & CI 3.13), FastAPI, Uvicorn (`127.0.0.1`), SQLAlchemy 2.0, Alembic (`0005_add_alert_review_audit`), Pydantic v2, `psycopg` v3
- **Database:** PostgreSQL 16+ (`JSONB`, UUID primary keys, `UniqueConstraint` idempotency, foreign-key audit tables)
- **Machine Learning & NLP:** `scikit-learn` (`RandomForestClassifier`, `TfidfVectorizer`), `joblib`, `numpy`
- **Frontend:** React 18, TypeScript, Vite (`Overview`, `Incidents`, `Alerts`, `Batches`, `Events`, `Upload & Pipeline`)
- **Quality & CI:** `pytest`, Node built-in `node --test`, TypeScript `tsc -b`, GitHub Actions CI

---

## Slide 5: End-to-End SOC Workflow
1. **Ingest:** Upload `.csv`, `.jsonl`, or `.ndjson` (`<= 10 MB`) → validate CSES fields, isolate malformed/NUL rows (`<= 50` row errors reported per batch).
2. **Detect:** Run `rule_auth` + `ml_nids` with `dedup_key` idempotency so re-running never creates duplicate alerts.
3. **Review (Analyst Alert Review):** Triage alerts as `Needs Review`, `True Positive`, or `False Positive` with mandatory rationale for TP/FP and application-level `alert_review_history`.
4. **Correlate & Score:** Group alerts using a fixed 15-minute anchor window (`ip:<src_ip>` / `user:<username>`) and compute an explainable `0–100` heuristic triage priority score.
5. **Enrich & Investigate:** Apply local RFC 5737 Threat Intel (24h DB cache), evidence-verified MITRE ATT&CK mapping, and single-turn Grounded SOC Copilot.
6. **Export:** Download sanitized Markdown (`.md`) or structured JSON (`.json`) incident reports.

---

## Slide 6: Detection Approach — Implemented vs. Experimental ML
- **Why Two Detection Engines?**
  - **Authentication Rules (`rule_auth` — Implemented):** Temporal attack patterns (e.g., 5 failures in 5 min → `RULE_AUTH_BRUTE_FORCE`; 3 failures then login success in 10 min → `RULE_AUTH_COMPROMISE_SUSPECTED`; privileged failure → `RULE_AUTH_PRIVILEGED_FAILURE`).
  - **Synthetic NIDS ML (`ml_nids` / `rf_nids_v1` — Implemented Runtime):** `RandomForestClassifier` trained on 4,500 synthetic flows (1,500 test split) using **5 features** (`flow_duration` in seconds, `total_fwd_packets`, `total_bwd_packets`, `dst_port`, `src_port`).
- **Offline `CIC-IDS2017` Experiment (Isolated, Not Integrated):**
  - Separate scripts under `ml/scripts/` evaluated a two-file Friday-afternoon subset (`BENIGN`, `DDoS`, `PortScan`) using **4 features** (`src_port` absent; `flow_duration` in microseconds; `227` conflicting vectors quarantined).
  - Explicitly blocked from runtime loading via feature-schema validation (`n_features_in_ == 5`).

---

## Slide 7: Human-in-the-Loop Triage, Grounding & Security Hardening
- **Analyst Alert Review (`PATCH /api/v1/alerts/{id}/review`):**
  - Atomic DB transaction updates alert disposition + inserts `AlertReviewHistory` row; no-op submissions skip audit writes.
  - Alert dispositions intentionally do **not** overwrite correlated incident status or risk score automatically.
- **Grounded Copilot & Evidence-Gated MITRE:**
  - `local_grounded` (default): `TfidfVectorizer` retrieves curated Markdown playbooks (`data/rag_docs/`), while a deterministic synthesizer builds structured answers with backend-verified `record_id` citations.
  - MITRE `T1078` (`Valid Accounts`) maps **only** when a verified `login_success` event exists in PostgreSQL.
- **Security Hardening:** Loopback-only (`127.0.0.1`), least-privilege CORS, defensive response headers (`nosniff`, `DENY`, `no-referrer`, `no-store`), NUL-byte isolation, Markdown inline sanitization, and `x-goog-api-key` header transport if Gemini is opted in.

---

## Slide 8: Testing, Reproducibility & CI Verification
- **Backend Automated Tests (`pytest`):**
  - `71 passed, 1 skipped` offline (in-memory SQLAlchemy stubs, streaming upload limits, model path/schema hardening, Copilot, MITRE, loopback/CORS boundary checks, offline Alembic head check).
  - Live PostgreSQL integration test (`tests/test_postgres_integration.py`): skipped in offline runs / not yet re-run after latest hardening changes (previously `2 passed` on `sentinelai_test` at `v1.0.0-demo`).
- **Frontend Tests & Build:**
  - `8 passed` (`npm test` using `node --test` on TypeScript helper utilities) + `tsc -b && vite build` passed (`0` production `npm audit` vulnerabilities).
- **Fresh-Clone & Browser E2E Verification:**
  - Verified clean clone setup from scratch (fresh `.venv`, migrations `0001` → `0005`, synthetic model training, tests, startup) and full browser E2E walkthrough.
- **GitHub Actions CI (`.github/workflows/ci.yml`):**
  - Runs 3 isolated jobs on every push/PR to `main`: `Backend Offline Tests`, `PostgreSQL Integration Test` (`sentinelai_ci_test` container), and `Frontend Tests & Build`.

---

## Slide 9: Honest Limitations & Safety Boundaries
- **Not Production-Ready:** Built as a single-analyst local application; no user login, RBAC, or multi-tenant isolation. Must bind strictly to `127.0.0.1`.
- **Synthetic Runtime ML:** `rf_nids_v1` trains on synthetic distributions and does **not** represent real-world NIDS accuracy. Experimental `CIC-IDS2017` covers only 2 attack classes without session-level split keys (`Flow ID`/timestamps absent).
- **No Autonomous Blocking:** Never blocks IPs, alters firewall rules, or disables user accounts.
- **Heuristic & Candidate Outputs:** The `0–100` risk score is a triage priority heuristic (not a calibrated probability), and MITRE tags are analyst context rather than proof of compromise.
- **Batch Ingestion & Trusted Local ML Inputs:** Supports `.csv`, `.jsonl`, `.ndjson` uploads (`<= 10 MB`, `<= 50,000` records, `<= 65,536` chars/record). `joblib` model artifacts (`ml/artifacts/nids_rf_v1.joblib`) are trusted local inputs; metadata checks do not provide cryptographic integrity verification.
- **Application-Level Review History Only:** `alert_review_history` is not protected against direct SQL edits/deletes, DBAs, compromised credentials, or alert deletion (`ON DELETE CASCADE`).

---

## Slide 10: Conclusion & Future Scope
- **Summary:** Delivered a verified, reproducible, human-centric SOC investigation platform (`SentinelAI v1.0.0 Demo`) that balances automation with explainability, strict evidence grounding, and CI-backed reliability.
- **Future Scope (Beyond v1):**
  - Multi-user authentication and role-based access control (RBAC)
  - Live log/agent collectors (Syslog, Windows Event Log, Zeek/Suricata)
  - Persisted multi-turn Copilot conversation history
  - Controlled evaluation of real-world NIDS models on full multi-day datasets with session-aware splitting
- **Closing:** *"SentinelAI assists the analyst with evidence, prioritization, and auditability — while keeping final security decisions in human hands."*
