# SentinelAI — 5-Minute Live Demo Rehearsal Script

**Exact Local URLs:**
- **Frontend UI:** `http://localhost:5173`
- **Backend API (bind strictly to `127.0.0.1`):** `http://127.0.0.1:8000` (Swagger docs at `http://127.0.0.1:8000/docs`, health check at `http://localhost:8000/health`)

*(Note: Ensure `.env` points `DATABASE_URL` to `sentinelai_demo` and confirm `.\.venv\Scripts\alembic.exe current` is `0005_add_alert_review_audit` before launching Uvicorn with the updated backend.)*

---

## 0. 3–5 Minute Presentation Outline

1. **Problem (`0:30`):** Security teams face noisy alert queues, opaque ML/LLM tools that lack evidence grounding, and fragmented handoffs between detection, analyst triage, and incident reporting.
2. **Architecture (`0:45`):** Windows-native modular monolith — React 18 / TypeScript / Vite UI (`localhost:5173`) communicating over REST JSON with a FastAPI + SQLAlchemy 2.0 + Alembic (`0005_add_alert_review_audit`) backend bound strictly to `127.0.0.1:8000`, backed by PostgreSQL 16+. Defaults to local Threat Intel (`TI_PROVIDER=local`) and deterministic grounded Copilot (`COPILOT_PROVIDER=local_grounded`) with zero external API keys required.
3. **Live Workflow (`2:00`):** Batch log upload (`demo_attack_scenario.jsonl`, CSES normalization + row-level errors) → separated `rule_auth` + `ml_nids` detection → human-only **Analyst Alert Review** (`Needs Review` / `True Positive` / `False Positive`, rationale, application-level review history) → deterministic 15-minute anchor correlation + additive `0–100` heuristic score → RFC 5737 TI enrichment + evidence-gated MITRE ATT&CK (`T1110`, `T1078`) + citation-verified Copilot → sanitized Markdown/JSON export.
4. **ML Approach (`0:45`):** Active runtime `RandomForestClassifier` (`rf_nids_v1`) uses 5 synthetic flow features (`seconds` unit). A separate offline `CIC-IDS2017` Friday subset benchmark (`BENIGN`, `DDoS`, `PortScan`, 4 features in microseconds) exists strictly isolated under `ml/` and is blocked from runtime loading.
5. **Testing & CI (`0:30`):** Verified with offline `pytest` unit/stub tests (`71 passed, 1 skipped` offline; PostgreSQL integration test skipped in offline runs, previously `2 passed` on `sentinelai_test` at `v1.0.0-demo`), frontend Node tests (`8 passed`) + TypeScript/Vite build, fresh-clone & browser E2E verification, and 4-job GitHub Actions CI (`dependency-audit` added).
6. **Limitations & Safety Boundaries (`0:30`):** Single-analyst `127.0.0.1` loopback-only deployment, no user auth/RBAC, synthetic runtime ML (no real-world NIDS validation), heuristic triage scores / candidate MITRE context only, and zero autonomous blocking.

---

## 1. Click-by-Click 5-Minute Demo Sequence (Using Existing `sentinelai_demo` Data)

### Step 1: Health & Overview Dashboard (`0:00 – 1:00`)
- **Click / Action:** Open `http://localhost:5173` on the **Overview** tab.
- **Say:** *"SentinelAI is a lightweight, AI-assisted SOC platform built as a FastAPI, PostgreSQL, and React modular monolith. Here on Overview, the header confirms live backend and PostgreSQL health, and the summary cards show real database aggregates—not paginated counts."*
- **Expected Visible Result:** Header badges show **API: `healthy`** and **DB: `connected`**. Summary cards show **1** Ingestion Batch, **6** Normalized Events, **7** Detection Alerts, and **1** Correlated Incident (`investigating`, `critical`).

### Step 2: Alerts View & Analyst Review (`1:00 – 2:00`)
- **Click / Action:** Click the **Alerts** tab, filter by **Detector** (`rule_auth` / `ml_nids`), **Severity**, or **Disposition**, click **Review** on an alert, select `True Positive` with a short analyst rationale, and click **Save Review**.
- **Say:** *"We strictly separate network-flow ML detection (`ml_nids`) from authentication-log rule detection (`rule_auth`). For this SSH scenario, our rule engine detected five privileged failures, a 5-minute brute-force burst, and a suspected compromise after a successful login. Analysts record their disposition (`Needs Review`, `True Positive`, `False Positive`) and rationale, creating an application-level review history without altering incident risk scores automatically."*
- **Expected Visible Result:** Table lists **7** alerts (`1` critical `RULE_AUTH_COMPROMISE_SUSPECTED`, `1` high `RULE_AUTH_BRUTE_FORCE`, `5` medium `RULE_AUTH_PRIVILEGED_FAILURE`), full-set **Alert Disposition Counts** update immediately, and **Review Audit History** records the previous → new transition with timestamp and rationale.

### Step 3: Correlated Incident & Risk Breakdown (`2:00 – 2:45`)
- **Click / Action:** Click **Incidents** → click **Inspect** on *"Correlated activity from 203.0.113.10"*.
- **Say:** *"Our correlation engine grouped all 7 related alerts into a single incident using a fixed 15-minute anchor window so continuous alerts cannot stretch an incident forever. The 90/100 risk score is an explainable heuristic triage score—not a probability—showing exact points for severity, volume, confidence, and Threat Intel."*
- **Expected Visible Result:** Risk Breakdown shows **90/100** (`severity_points=40`, `volume_points=15`, `confidence_points=15`, `ti_bonus_points=20`, `corroboration_points=0`), clearly labeled *"triage priority score, not a probability"*.

### Step 4: Threat Intelligence & Evidence-Based MITRE Context (`2:45 – 3:30`)
- **Click / Action:** Review the **Threat Intelligence & MITRE Context** card in the detail view.
- **Say:** *"Threat Intelligence defaults to a local 24-hour cached feed using RFC 5737 synthetic test indicators (`203.0.113.10`), never touching external APIs unless opted in. MITRE mapping is strictly evidence-based: it maps T1110 and T1078 because a verified `login_success` event occurred, while leaving failed-login-only alerts unmapped."*
- **Expected Visible Result:** Indicator `203.0.113.10` shows **Reputation: `malicious`**, **Source: `local_synthetic_feed`**, **TI Bonus: `+20 pts`**, and the RFC 5737 synthetic disclaimer; MITRE displays **`T1078: Valid Accounts`** and **`T1110: Brute Force`**.

### Step 5: AI SOC Copilot & Report Export (`3:30 – 5:00`)
- **Click / Action:** In **AI SOC Copilot**, submit *"Why does this incident have this risk score, and what should I verify next?"* → expand **Verified Citations** → click **Export Markdown**.
- **Say:** *"Our Copilot defaults to `local_grounded`: it retrieves PostgreSQL evidence plus curated playbooks via TF-IDF, produces a structured answer with 18 backend-verified citations, and never blocks IPs automatically. Finally, analysts can export an evidence-grounded Markdown or JSON report."*
- **Expected Visible Result:** Shows `Provider: local_grounded`, 5 structured sections (Observed Evidence, Heuristic Risk Score, Threat Intel, MITRE Context, Suggested Human Verification Steps), **Verified Citations (18)**, and downloads `incident-<id>.md`.

---

## 2. Fallbacks If Something Fails During the Demo

- **Frontend (`localhost:5173`) shows "Backend Unreachable" or fails to start:**
  1. Check if Uvicorn is running on `127.0.0.1:8000` (`netstat -ano | findstr :8000`); restart `.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000` in `backend/`.
  2. If `localhost:5173` fails, demonstrate the exact same API responses directly via Swagger UI at **`http://127.0.0.1:8000/docs`**.
- **Backend health shows `DB: unavailable`:**
  1. Check Windows service `postgresql-x64-16` (`Get-Service postgresql-x64-16`) and start it if stopped.
  2. Verify `.env` `DATABASE_URL` points to `sentinelai_demo` (or `sentinelai`).

---

## 3. Five Likely Panel Questions & Truthful Answers

1. **What ML model are you using, and what dataset was it trained on?**
   *Answer:* An offline Scikit-learn `RandomForestClassifier` (`rf_nids_v1`) trained on 4,500 synthetic network-flow samples and evaluated on a separate 1,500-sample synthetic test split (`ml/artifacts/metrics.json`). We explicitly label these as synthetic-only results, not real-world NIDS accuracy.
2. **Why did you separate ML detection from authentication rule detection?**
   *Answer:* Network-flow features (`flow_duration`, packet counts, ports) fit tabular ML, whereas authentication attacks like 5 failed logins in 5 minutes or a login success after failures are deterministic temporal patterns better caught and explained by explicit rules.
3. **How is the 0–100 risk score calculated?**
   *Answer:* It is an additive, clamped heuristic triage score: max alert severity (`0–40`) + alert volume (`0–15`) + multi-detector corroboration (`0` or `10`) + max detector confidence (`0–15`) + Threat Intel bonus (`0–20`), stored transparently in `risk_breakdown`.
4. **How does your RAG Copilot avoid hallucinations and prompt injection?**
   *Answer:* In the default `local_grounded` mode, TF-IDF only retrieves curated Markdown playbooks while a deterministic synthesizer builds answers and citations strictly from retrieved PostgreSQL IDs. Untrusted event strings are sanitized, and if an optional Gemini provider is enabled, responses failing schema or citation checks fall back to `local_grounded`.
5. **Can SentinelAI automatically block an attacker's IP?**
   *Answer:* No. Automated blocking is intentionally out of scope in v1—SentinelAI provides evidence, triage prioritization, and human verification steps while keeping containment decisions with the analyst.
