# General SOC Investigation Guidance

- **Risk Score Interpretation:** SentinelAI's `0-100` risk score is a heuristic triage priority score (combining severity, alert volume, multi-detector corroboration, detector confidence, and Threat Intelligence bonus), not a calibrated probability of compromise.
- **Threat Intelligence:** Local RFC 5737 indicators (`203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`) are synthetic test indicators only. An `unknown` reputation means no malicious evidence was found in the active feed.
- **MITRE ATT&CK Context:** Candidate mappings represent analyst context only; empty mappings indicate insufficient or non-conflicting evidence for a specific technique.
