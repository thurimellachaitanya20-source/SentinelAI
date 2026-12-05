# SentinelAI Demo Guide (Windows, Local Only)

> **Security & Data-Safety Rules:**
> - Always bind the backend to **`127.0.0.1`** (never `0.0.0.0`). SentinelAI v1 is a local single-analyst application without user authentication.
> - Keep `TI_PROVIDER=local` and `COPILOT_PROVIDER=local_grounded` in `.env` for offline, zero-secret demos.
> - **Never** truncate, drop, or reset your primary `sentinelai` database for a demo. Use a separate disposable database (`sentinelai_demo`) if you want a clean reset.

---

## 1. Optional Disposable Demo Database (`sentinelai_demo`)

If you want a fresh database for a panel demonstration without touching `sentinelai`:

1. Create `sentinelai_demo` in `psql`:
   ```sql
   CREATE DATABASE sentinelai_demo;
   ```
2. Point `.env` temporarily to `sentinelai_demo` (`DATABASE_URL=postgresql+psycopg://postgres:<password>@localhost:5432/sentinelai_demo`) and run:
   ```powershell
   cd backend
   .\.venv\Scripts\alembic.exe upgrade head
   ```
3. To reset only the disposable demo database later (leaving `sentinelai` untouched):
   ```sql
   DROP DATABASE sentinelai_demo;
   CREATE DATABASE sentinelai_demo;
   ```
   Then rerun `.\.venv\Scripts\alembic.exe upgrade head`.

---

## 2. Pre-Demo Checks & Starting the Application Locally

Before starting the servers:
1. Confirm `.env` points to your intended database (`sentinelai` or disposable `sentinelai_demo`) with `TI_PROVIDER=local` and `COPILOT_PROVIDER=local_grounded`.
2. Confirm Alembic revision for `sentinelai_demo`:
   ```powershell
   cd backend
   .\.venv\Scripts\alembic.exe current
   ```
3. Confirm port `8000` is free (`netstat -ano | findstr :8000` returns nothing).

### Backend (Terminal 1)
```powershell
cd backend
.\.venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000
```

### Frontend (Terminal 2)
```powershell
cd frontend
npm run dev
```

Open **http://localhost:5173** in your browser. Confirm the header shows **API: `healthy`** and **DB: `connected`**.

---

## 3. End-to-End Synthetic Demo Walkthrough

1. **Upload & Pipeline:** Open the **Upload & Pipeline** tab.
   - Select `Source Type = auth`.
   - Choose `data/synthetic/demo_attack_scenario.jsonl` (uses RFC 5737 synthetic IP `203.0.113.10`).
   - Click **Upload & Analyze** (runs Ingest → Detect → Correlate).
2. **Alerts & Analyst Review:** Open **Alerts** to inspect full-set disposition counts (`Needs Review`, `True Positive`, `False Positive`), filter by `Detector`, `Severity`, or `Disposition`, click **Review** on an alert, select `True Positive` with a short rationale, and submit to verify persisted review status and audit history.
3. **Overview & Incidents:** Open **Overview** or **Incidents** to see the correlated incident for `ip:203.0.113.10` and click **Inspect**.
4. **Threat Intelligence:** Click **Enrich Threat Intel** (matches the local RFC 5737 synthetic test feed and adds `+20` TI bonus points, clearly labeled as synthetic test data).
5. **MITRE ATT&CK:** Click **Map MITRE ATT&CK** (evaluates verified failure burst and verified `login_success` event evidence).
6. **AI SOC Copilot:** Ask *"Why does this incident have this risk score, and what should I verify next?"* and expand **Verified Citations**.
7. **Analyst Triage & Report Export:** Update status to `investigating`, add triage notes, click **Save Triage**, and download **Export Markdown** or **Export JSON**.

---

## 4. Honest Limitations to Mention During Review

- `rf_nids_v1` is trained on synthetic network-flow data only and does not represent real-world NIDS accuracy.
- The `0–100` risk score is a heuristic triage priority score, not a calibrated probability.
- MITRE ATT&CK mappings are candidate analyst context, not proof that an attack occurred.
- SentinelAI does not perform autonomous IP blocking or account disabling.
