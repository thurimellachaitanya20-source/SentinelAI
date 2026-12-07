# SentinelAI — 5–7 Minute Presentation Speaking Script (Simple English)

*(Use this alongside `SLIDE_DECK_OUTLINE.md`. Total speaking time: ~6 minutes at a calm pace.)*

---

### Slide 1 — Introduction (`0:00 – 0:30`)
"Good morning/afternoon everyone. Our final-year project is **SentinelAI**, an AI-assisted Security Operations — or SOC — platform for threat detection, alert correlation, and incident investigation.

In simple terms, SentinelAI takes raw security logs, detects suspicious activity using both rules and machine learning, lets a security analyst review and document every alert, groups related alerts into prioritized incidents, and helps the analyst investigate and export an evidence-backed report."

---

### Slide 2 — Problem Statement & Objectives (`0:30 – 1:15`)
"Why did we build this? In a Security Operations Center, analysts face three common problems:
First, **alert fatigue** — a single brute-force attempt can generate dozens of separate log entries and alerts.
Second, **black-box AI** — many AI tools give a risk number or a chatbot summary without proving *which* log lines support that claim.
Third, **missing audit trails** — when an analyst marks an alert as a true positive or false positive, that decision and reasoning often aren't tracked cleanly.

So our goal was to build a transparent, local-first SOC platform where every risk score, MITRE ATT&CK tag, and AI Copilot answer is tied directly to stored database evidence, while keeping the human analyst in full control."

---

### Slide 3 & Slide 4 — Architecture & Technologies (`1:15 – 2:15`)
"Here is our architecture. SentinelAI is designed as a clean modular monolith that runs natively on Windows without heavy infrastructure like Docker or Kafka.

On the **frontend**, we built a React 18, TypeScript, and Vite dashboard with six views: Overview, Incidents, Alerts, Batches, Events, and Upload & Pipeline.
On the **backend**, we use Python and FastAPI bound strictly to `127.0.0.1`, talking to a **PostgreSQL 16** database through SQLAlchemy 2.0 and Alembic migrations.

Everything defaults to **local-first mode**: Threat Intelligence uses a local RFC 5737 synthetic test feed cached in PostgreSQL, and our SOC Copilot uses deterministic local grounding with TF-IDF playbook retrieval—so the entire system works reliably offline without paid API keys."

---

### Slide 5 — End-to-End SOC Workflow (`2:15 – 3:05`)
"Let's walk through the six-stage pipeline:
1. **Ingest:** An analyst uploads a `.csv`, `.jsonl`, or `.ndjson` log file up to 10 MB. Our parser normalizes valid rows into a Common Security Event Schema and safely isolates bad lines or invalid characters instead of crashing the batch.
2. **Detect:** Our detection engine runs two separate paths with deduplication keys so re-running never creates duplicate alerts.
3. **Analyst Alert Review:** The analyst reviews each alert as `Needs Review`, `True Positive`, or `False Positive`, writes a rationale, and records an application-level review history entry.
4. **Correlate & Score:** Uncorrelated alerts for the same IP or user within a 15-minute fixed anchor window are grouped into an incident with a transparent `0–100` heuristic score.
5. **Enrich & Investigate:** The analyst can enrich with Threat Intelligence, map evidence-verified MITRE ATT&CK techniques, and ask the grounded Copilot questions.
6. **Export:** Finally, the analyst downloads a sanitized Markdown or JSON incident report."

---

### Slide 6 — Detection Approach & ML Isolation (`3:05 – 4:00`)
"A key design decision in SentinelAI is **separating rule-based detection from machine learning**.

Authentication attacks — like five failed SSH logins in five minutes, or repeated failures followed by a successful login — are clear time-window patterns, so we handle them with deterministic rules in `rule_auth`.

Network flow logs, on the other hand, have numeric packet and duration features, so we score them with a Scikit-learn `RandomForestClassifier` (`rf_nids_v1`) trained on **synthetic** flow data with 5 features.

We also ran an **isolated offline experiment** on two Friday-afternoon `CIC-IDS2017` CSV files (`DDoS` and `PortScan`), which have only 4 features and use microseconds instead of seconds. Because those schemas differ and the subset is experimental, our runtime detector checks `feature_schema.json` and strictly blocks experimental 4-feature models from being loaded into live detection."

---

### Slide 7 — Human-in-the-Loop Review & Hardening (`4:00 – 4:45`)
"Let me highlight two important engineering safeguards:
First, **human-only Analyst Review**: changing an alert's disposition records an atomic row in `alert_review_history` with timestamps and rationale, skips duplicate no-op submissions, and never silently alters the correlated incident's status or risk score.
Second, **security hardening**: we enforce `127.0.0.1` binding, strict CORS, defensive HTTP headers, input size and NUL-byte checks, Markdown report sanitization against injection, and backend citation verification so the Copilot can never invent fake event IDs."

---

### Slide 8 — Testing & CI (`4:45 – 5:20`)
"We verified SentinelAI across multiple layers:
- **71 offline backend tests** pass using `pytest` without needing a live database (with the live PostgreSQL integration test skipped in offline mode, previously `2 passed` on `sentinelai_test` at `v1.0.0-demo`).
- **8 frontend helper unit tests** and the TypeScript/Vite production build pass cleanly with zero production `npm audit` vulnerabilities.
- We also verified a **fresh clone setup** from scratch, ran end-to-end browser UI testing, and configured a **GitHub Actions CI pipeline** that automatically runs backend tests, an isolated PostgreSQL 16 integration container, and frontend checks on every push to `main`."

---

### Slide 9 & Slide 10 — Limitations & Conclusion (`5:20 – 6:10`)
"To be completely transparent about scope and limitations:
1. SentinelAI v1 is a **single-analyst, loopback-only** application (`127.0.0.1`) — it does not include multi-user login or RBAC.
2. Live ML detection uses **synthetic training data only** and does not claim real-world production NIDS accuracy.
3. The `0–100` risk score is a triage priority heuristic, not a probability, and MITRE mappings are candidate analyst context, not proof of an attack.
4. SentinelAI **never** performs autonomous blocking — it supports human decision-making rather than replacing it.

In conclusion, SentinelAI demonstrates how rule engines, classical ML, grounded retrieval, and human auditability can work together cleanly in a reproducible, testable SOC platform. Thank you — I'd now like to walk you through a short live demonstration."
