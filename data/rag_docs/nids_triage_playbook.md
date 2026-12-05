# Network-Flow (NIDS) Triage Playbook

- **Scope:** Suspicious network flows flagged by the offline `rf_nids_v1` model (`ml_nids`) and multi-port discovery patterns (`T1046`).
- **Human Verification Steps:**
  1. Inspect `src_ip`, `dst_ip`, `dst_port`, `flow_duration`, and packet counts (`total_fwd_packets`, `total_bwd_packets`) in the linked `normalized_events`.
  2. Determine whether the source IP is an authorized vulnerability scanner, monitoring probe, or unexpected external host.
  3. Verify whether multiple distinct destination ports were targeted from the same source IP before treating the activity as service discovery.
- **Boundary:** Model scores from `rf_nids_v1` are trained on synthetic flows and must be verified by an analyst.
