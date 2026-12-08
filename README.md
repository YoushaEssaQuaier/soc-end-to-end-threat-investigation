# SOC End-to-End Threat Investigation Pipeline

A structured SOC Tier 1 workflow integrating **Suricata** detection rules, **Splunk** correlation and false-positive tuning queries, **Wireshark** packet triage filters, and a **Python** correlation script with automated GitHub Actions validation.

## Architecture & Workflow
- **Suricata (`suricata/`)**: Custom detection rules (`custom_detection.rules`) and sample `EVE JSON` alerts (`sample_eve.json`) covering reconnaissance, authentication bursts, and outbound traffic anomalies.
- **Splunk (`splunk/`)**: SPL queries (`correlation_queries.spl`) for time-window grouping, CIDR scope separation, and allowlist tuning (`tuning_strategy.md`).
- **Wireshark (`wireshark/`)**: Display filters (`display_filters.txt`) and packet triage observations (`packet_analysis_findings.md`) for session and payload inspection.
- **Correlation & Reporting (`pipeline/`, `reports/`)**: Python script (`correlate_investigation.py`) that aggregates alerts per source IP and outputs a JSON summary alongside a structured triage report (`Tier1_Incident_Report.md`).

## Automated Validation
Every push to `main` triggers `.github/workflows/validate_pipeline.yml`, verifying all project files and executing `pipeline/correlate_investigation.py` on `suricata/sample_eve.json`.
