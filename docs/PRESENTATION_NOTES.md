# SentinelAI — Presentation Notes & Pre-Demo Checklist

## 1. 5-Minute Pre-Demo Checklist

1. Verify PostgreSQL 16 service (`postgresql-x64-16`) is running on Windows.
2. Verify `.env` has `TI_PROVIDER=local`, `COPILOT_PROVIDER=local_grounded`, and `DATABASE_URL` pointing to your intended database (`sentinelai` or a separate `sentinelai_demo`).
3. Confirm Alembic revision is `0005_add_alert_review_audit` (`.\.venv\Scripts\alembic.exe current`).
4. Start the backend bound strictly to `127.0.0.1`:
   ```powershell
   cd backend
   .\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
   ```
5. Start the frontend (`npm run dev` in `frontend/`) and open **http://localhost:5173**.
6. Confirm the header shows **API: `healthy`** and **DB: `connected`**.

---

## 2. Core Talking Points (Verified Capabilities Only)

- **Problem & Goal:** SentinelAI is an AI-assisted Security Operations platform that helps analysts ingest logs, detect suspicious activity, correlate alerts into incidents, prioritize with an explainable risk score, enrich with Threat Intelligence & MITRE ATT&CK context, investigate with a grounded Copilot, and export reports—while keeping final decisions in human hands.
- **Architecture:** Lightweight modular monolith (FastAPI + SQLAlchemy + PostgreSQL + React/Vite/TypeScript) running natively on Windows without Docker, Kafka, or local LLM weights.
- **Separated Detection Paths:**
  - **Network-Flow ML (`ml_nids`):** Offline `RandomForestClassifier` (`rf_nids_v1`) trained on **synthetic** network-flow data (`data/synthetic/nids_train_synthetic.csv`, 4,500 train / 1,500 test split). Events missing required flow features are skipped safely.
  - **Authentication Rules (`rule_auth`):** Deterministic sliding-window rules (`RULE_AUTH_BRUTE_FORCE`: 5 failures in 5 min; `RULE_AUTH_COMPROMISE_SUSPECTED`: 3 failures then success in 10 min; `RULE_AUTH_PRIVILEGED_FAILURE`: privileged account failure).
- **Human-Only Analyst Alert Review:** Analysts classify alerts (`Needs Review`, `True Positive`, `False Positive`) with required rationale for TP/FP decisions, backed by atomic application-level review history (`alert_review_history`), no-op skipping, and full-set disposition counts without altering incident risk scores automatically.
- **Deterministic Correlation & Heuristic Risk Score:** Fixed 15-minute anchor-window correlation (`ip:<src_ip>`, fallback `user:<username>`, fallback singleton) with `0–100` heuristic triage score (`severity_points`, `volume_points`, `corroboration_points`, `confidence_points`, `ti_bonus_points`). Explicitly **not** a calibrated probability.
- **Local-First Threat Intelligence:** Defaults to `TI_PROVIDER=local` with a 24-hour PostgreSQL cache (`threat_intel_cache`) and RFC 5737 synthetic test indicators (`is_synthetic_test=True`). Optional AbuseIPDB support is disabled by default and blocks all non-global IPv4/IPv6 addresses.
- **Evidence-Based MITRE ATT&CK Mapping:** Curated local catalog (`T1110`, `T1078`, `T1046`). `T1078` requires a verified `login_success` event; `RULE_AUTH_PRIVILEGED_FAILURE` alone stays unmapped; `T1046` requires `>= 3` distinct `dst_port` values from the same `src_ip`.
- **Grounded AI SOC Copilot:** Defaults to `COPILOT_PROVIDER=local_grounded` (deterministic template synthesis using retrieved DB records + `TfidfVectorizer` playbook retrieval) with exact backend-verified citations (`incident`, `alert`, `event`, `playbook`) and explicit `insufficient_evidence` flagging.

---

## 3. Honest Limitations & Future Scope

- **Synthetic-Only ML & TI:** `rf_nids_v1` is trained and evaluated on synthetic flow data only (`ml/artifacts/metrics.json`), and RFC 5737 Threat-Intel entries are synthetic test indicators—these do not represent real-world production NIDS accuracy or live threat feeds.
- **Local Single-Analyst Scope:** No user login/RBAC is implemented; the backend must remain bound to `127.0.0.1`.
- **No Autonomous Response:** SentinelAI does not block IPs, disable accounts, or modify firewall rules.
- **Future Scope (Beyond v1):** Multi-user authentication & RBAC, persisted Copilot chat history, live OS log collectors, and evaluation on approved real-world datasets.
