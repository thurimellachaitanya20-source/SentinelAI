# Authentication Triage Playbook

- **Scope:** Failed authentication bursts (`RULE_AUTH_BRUTE_FORCE`), privileged account login failures (`RULE_AUTH_PRIVILEGED_FAILURE`), and login successes following failures (`RULE_AUTH_COMPROMISE_SUSPECTED`).
- **Human Verification Steps:**
  1. Confirm with the account owner or change-management log whether the source IP and login timestamps correspond to legitimate administrative activity.
  2. Review the exact `event_ids` in the incident to verify whether any `login_success` (`outcome="success"`) occurred after repeated failures.
  3. Check whether the targeted account (`username`) is a privileged or service account and inspect adjacent host/authentication logs before taking any containment action.
- **Boundary:** SentinelAI provides triage context only and never blocks IPs or disables accounts automatically.
