# SentinelAI — 3–5 Minute Live Demo Script (Synthetic Data Only)

**Target Duration:** 3–5 minutes  
**Sample Data File:** `data/synthetic/demo_attack_scenario.jsonl` (uses RFC 5737 synthetic test IP `203.0.113.10`)  
**URLs:** Frontend `http://localhost:5173` | Backend `http://127.0.0.1:8000` (Swagger fallback: `http://127.0.0.1:8000/docs`)

---

## Pre-Demo Setup (Before Panel Enters)

1. Confirm PostgreSQL 16 service (`postgresql-x64-16`) is running on Windows.
2. Verify `.env` uses local-safe defaults (`TI_PROVIDER=local`, `COPILOT_PROVIDER=local_grounded`) and points `DATABASE_URL` to your disposable demo database (`sentinelai_demo`, or `sentinelai` if preferred — never mix with test DBs).
3. Confirm database migrations are at head (`0005_add_alert_review_audit`):
   ```powershell
   cd backend
   .\.venv\Scripts\alembic.exe current
   ```
   *(If at `0004_add_threat_intel_cache`, run `.\.venv\Scripts\alembic.exe upgrade head` once before starting Uvicorn.)*
4. Start Backend (Terminal 1 — **strictly `127.0.0.1`**):
   ```powershell
   cd backend
   .\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
   ```
5. Start Frontend (Terminal 2):
   ```powershell
   cd frontend
   npm run dev
   ```
6. Open **`http://localhost:5173`** and confirm the top-right badges show **`API: healthy`** and **`DB: connected`**.

---

## Step-by-Step Live Demo (`3:30 – 4:30`)

### Step 1: Ingest Synthetic Attack Logs (`0:00 – 0:50`)
- **UI Action:**
  1. Click the **`Upload & Pipeline`** tab.
  2. Point out the info banner: `Active NIDS ML Detector: rf_nids_v1 (loaded, origin=synthetic_only, ...)`.
  3. Set **Source Type** = `auth`.
  4. Click **Choose File** and select `data/synthetic/demo_attack_scenario.jsonl`.
  5. Click **Upload & Analyze**.
- **Expected Visible Result:**
  - **Pipeline Result** appears:
    - **Ingest:** `total=6, parsed=6, failed=0` (5 `login_failed` events + 1 `login_success` event from `203.0.113.10` targeting `admin`).
    - **Detect:** `evaluated=6, ml_alerts=0, rule_alerts=7` (separated auth rule engine fired; ML NIDS skipped auth logs cleanly).
    - **Correlate:** `incidents_created=1, alerts_linked=7` (or `incidents_updated=1` if re-run).
- **What to Say:** *"We upload a synthetic SSH log file. Ingestion, rule detection, and correlation run in sequence, generating 7 alerts and 1 correlated incident."*

---

### Step 2: Inspect Detections & Perform Analyst Alert Review (`0:50 – 1:50`)
- **UI Action:**
  1. Click the **`Alerts`** tab.
  2. Point out the full-set **Alert Disposition Counts** pills (`Needs Review`, `True Positive`, `False Positive`) and filter by **Detector** = `rule_auth`.
  3. Click **Review** on `Brute-force login failures from 203.0.113.10` (`RULE_AUTH_BRUTE_FORCE`).
  4. In the **Analyst Disposition Decision** form:
     - Set **Disposition** = `True Positive`
     - Enter **Analyst Rationale** = `"Verified 5 failed SSH logins followed by success in synthetic scenario."`
     - Click **Save Review**.
- **Expected Visible Result:**
  - Status banner confirms: `"Alert review and audit history saved."`
  - **Alert Disposition Counts** update immediately across the full dataset.
  - **Review Audit History (1)** displays: `Needs Review → True Positive — Rationale: "Verified 5 failed SSH logins..."` with a timestamp.
- **What to Say:** *"The analyst classifies the alert with a required rationale. SentinelAI records an application-level review history entry in PostgreSQL without automatically overwriting the incident score."*

---

### Step 3: Inspect Incident, Risk Breakdown, Threat Intel & MITRE (`1:50 – 3:00`)
- **UI Action:**
  1. Click the **`Incidents`** tab and click **Inspect** on `Correlated activity from 203.0.113.10`.
  2. Point out **Heuristic Risk Breakdown** (`70/100` before TI enrichment, labeled *triage priority score, not a probability*).
  3. Click **Enrich Threat Intel**.
  4. Click **Map MITRE ATT&CK**.
- **Expected Visible Result:**
  - **Threat Intel:** Indicator `203.0.113.10`, Reputation **`malicious`**, Source **`local_synthetic_feed`**, TI Bonus **`+20 pts`**, and explicit disclaimer: *"RFC 5737 synthetic test indicator — not real reputation intelligence."*
  - **Heuristic Risk Breakdown** updates to **`90/100`** (`severity_points=40`, `volume_points=15`, `confidence_points=15`, `ti_bonus_points=20`, `corroboration_points=0`).
  - **MITRE ATT&CK:** Displays **`T1078: Valid Accounts`** and **`T1110: Brute Force`** (because a verified `login_success` event exists in PostgreSQL).
- **What to Say:** *"Threat Intel stays local using RFC 5737 test indicators, raising the transparent heuristic triage score to 90/100. MITRE mapping only maps T1078 because a verified login success event was observed."*

---

### Step 4: Grounded SOC Copilot & Report Export (`3:00 – 4:15`)
- **UI Action:**
  1. Scroll to **AI SOC Copilot (Single-Turn Grounded Query)** and click **Ask Copilot** with the default question: *"Why does this incident have this risk score, and what should I verify next?"*
  2. Expand **Verified Citations** to show stored `incident`, `alert`, `event`, and `playbook` references.
  3. Scroll up to **Analyst Triage**, optionally set **Status** = `investigating`, add a short note, and click **Save Triage**.
  4. Click **Export Markdown** (or **Export JSON**).
- **Expected Visible Result:**
  - Copilot shows **`Provider: local_grounded`**, 5 structured sections, and verified backend citations.
  - Browser downloads `incident-<id>.md` containing observed alerts/events, heuristic score, TI/MITRE context, triage notes, and disclaimers.
- **What to Say:** *"The Copilot answers deterministically from database records and playbooks with verified citations—no hallucinations, no automatic IP blocking—and the analyst exports a complete Markdown report."*

---

## Quick Fallback If Live UI Has Issues
- If `http://localhost:5173` fails to load, open Swagger UI at **`http://127.0.0.1:8000/docs`** and execute `/health`, `/api/v1/ingest/upload`, `/api/v1/detect/run`, `/api/v1/alerts/{alert_id}/review`, `/api/v1/incidents/{incident_id}`, and `/api/v1/incidents/{incident_id}/report`.
