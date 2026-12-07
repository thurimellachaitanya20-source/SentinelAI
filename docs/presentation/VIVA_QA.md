# SentinelAI — Likely Viva & Panel Q&A Guide

*Every answer below accurately reflects what is **implemented**, what is **experimental/offline-only**, and what is **intentionally out of scope** in `SentinelAI v1.0.0 Demo`.*

---

## 1. Architecture & System Design

**Q1: Why did you build SentinelAI as a modular monolith instead of microservices (Kafka, separate ML server, etc.)?**  
**A:** For a single-analyst Windows project, a FastAPI modular monolith with clear service boundaries (`ingestion`, `detection`, `correlation`, `enrichment`, `copilot`, `reporting`) backed by PostgreSQL avoids unnecessary operational overhead while keeping each module independently testable and replaceable.

**Q2: Why do you bind the backend strictly to `127.0.0.1` instead of `0.0.0.0`?**  
**A:** SentinelAI v1 is a local single-analyst workstation tool with no user authentication, login, or RBAC. Binding to `127.0.0.1` ensures it is never exposed to external machines on a local network.

**Q3: How do you prevent duplicate alerts or incidents if the analyst clicks "Detect" or "Correlate" twice?**  
**A:** Alerts use a deterministic `dedup_key` backed by a PostgreSQL `UniqueConstraint` (`uq_alerts_dedup_key`), and detection checks existing keys before inserting. Correlation checks `incident_alerts` so already-linked alerts are skipped cleanly (`already_correlated_skipped`).

---

## 2. Detection & Machine Learning

**Q4: What ML model is running in SentinelAI, and what data was it trained on?**  
**A:** The active runtime NIDS model (`rf_nids_v1`) is a Scikit-learn `RandomForestClassifier` trained on **4,500 synthetic network-flow rows** and evaluated on **1,500 synthetic test rows** (`ml/artifacts/metrics.json`). We explicitly label it as synthetic-only and do **not** claim real-world production NIDS accuracy.

**Q5: Why did you separate `rule_auth` from `ml_nids` instead of using one ML model for everything?**  
**A:** Network flows have numerical packet/duration features suited for tabular ML, whereas authentication attacks—like 5 failed logins in 5 minutes (`RULE_AUTH_BRUTE_FORCE`) or 3 failures followed by a success (`RULE_AUTH_COMPROMISE_SUSPECTED`)—are deterministic temporal sequences better caught and explained with explicit sliding-window rules.

**Q6: How does the `CIC-IDS2017` work relate to the live application?**  
**A:** The `CIC-IDS2017` scripts (`preprocess_cicids2017.py`, `train_eval_cicids2017.py`) are **strictly offline and experimental**. They benchmark only two Friday-afternoon CSV files (`BENIGN`, `DDoS`, `PortScan`) using 4 features in microseconds (`src_port` is absent in `MachineLearningCVE`). Runtime `NidsMLDetector` validates `feature_schema.json` and `n_features_in_ == 5`, so the 4-feature experimental models can never be accidentally loaded into live detection.

**Q7: What limitations did you find in `CIC-IDS2017` during your experiment?**  
**A:** Aside from covering only 2 attack classes in our subset, `MachineLearningCVE` CSVs omit `Flow ID`, IP addresses, `Source Port`, and `Timestamp`. While we deduplicated exact feature vectors and quarantined `227` conflicting vectors before splitting, row-level stratified splits still cannot prevent correlated capture-session leakage.

---

## 3. Analyst Review, Correlation & Scoring

**Q8: What does the Analyst Alert Review feature do, and why doesn't it auto-close incidents?**  
**A:** Analysts can classify each alert as `Needs Review`, `True Positive`, or `False Positive` (requiring a rationale up to 2,000 characters for TP/FP). Every actual change atomically updates the alert and records an application-level history row in `alert_review_history` (skipping no-op saves). We intentionally keep alert disposition decoupled from incident status/risk score so a single alert edit never silently alters incident-level triage state. Note that this is an application-level guarantee only—the database does not block direct SQL updates/deletes, deleting an alert cascades (`ON DELETE CASCADE`) to its history, and history is not protected against DBAs or compromised database credentials.

**Q9: Why does correlation use a fixed 15-minute anchor window instead of a sliding window?**  
**A:** A sliding window can be stretched indefinitely by continuous low-rate traffic from the same IP. Anchoring the 15-minute window to the incident's `first_seen` timestamp bounds incident duration deterministically, and closed incidents (`resolved` / `false_positive`) never absorb new alerts.

**Q10: Is the 0–100 risk score a machine-learning probability?**  
**A:** No. It is a transparent, additive **heuristic triage priority score** (`severity_points` 0–40 + `volume_points` 0–15 + `corroboration_points` 0/10 + `confidence_points` 0–15 + `ti_bonus_points` 0–20), stored with its exact component breakdown in `risk_breakdown`.

---

## 4. Threat Intel, MITRE & Grounded Copilot

**Q11: How do you ensure Threat Intelligence works safely without leaking internal IPs?**  
**A:** Threat Intel defaults to `TI_PROVIDER=local` using RFC 5737 synthetic test indicators (`203.0.113.10`, etc.) cached for 24 hours in PostgreSQL. Even if `abuseipdb` is opted in, `is_globally_routable_public_ip()` blocks all private, loopback, link-local, CGNAT, and RFC 5737/3849 test ranges from ever leaving the machine.

**Q12: How does MITRE ATT&CK mapping avoid false claims?**  
**A:** Mapping is strictly evidence-gated. For example, `T1078` (`Valid Accounts`) is mapped **only** if the linked `NormalizedEvent` confirms `event_action == "login_success"` and `outcome == "success"`. A `RULE_AUTH_PRIVILEGED_FAILURE` alert alone stays explicitly unmapped with an explanation.

**Q13: How does the AI SOC Copilot prevent hallucinations and prompt injection?**  
**A:** By default (`COPILOT_PROVIDER=local_grounded`), `TfidfVectorizer` retrieves only curated Markdown playbooks (`data/rag_docs/`), while a deterministic Python synthesizer formats the answer strictly from PostgreSQL records and attaches backend-verified citations. Untrusted log fields are sanitized (`sanitize_untrusted_text`), and if optional `gemini` is enabled, the API key is sent in the `x-goog-api-key` header and any response failing schema or citation-ID checks automatically falls back to `local_grounded`.

**Q14: Can SentinelAI automatically block an attacker IP or disable a user?**  
**A:** No. Automated response/blocking is intentionally out of scope. SentinelAI provides human-in-the-loop evidence and verification steps so containment decisions remain with the analyst.

---

## 5. Testing, Security & Reproducibility

**Q15: How did you test SentinelAI, and what is the difference between your offline tests and PostgreSQL tests?**  
**A:** Our **71 offline backend tests** use in-memory SQLAlchemy stubs so they run fast in any environment without a DB. Our **PostgreSQL integration tests** (`tests/test_postgres_integration.py`, skipped in offline runs and previously `2 passed` on `sentinelai_test` at `v1.0.0-demo`) run against a real migrated PostgreSQL `*_test` database (`sentinelai_test` locally, `sentinelai_ci_test` in GitHub Actions) to verify actual `JSONB`, UUIDs, constraints, and `alert_review_history` persistence. We also have **8 frontend helper tests**, TypeScript/Vite build checks, fresh-clone verification, and browser E2E testing.
