# Splunk Alert Tuning & False-Positive Reduction Strategy (SOC Tier 1)

## Core Tuning Principles
- **Scope Separation**: Separate internal administrative/testing traffic (`RFC1918` ranges) from external untrusted sources before escalating high-severity alerts.
- **Multi-Signal Correlation**: Prefer correlating multiple distinct detection signals within a defined time window over reacting to isolated single alerts.
- **Context & Allowlisting**: Use maintained lookup tables for authorized vulnerability scanners or known maintenance hosts while auditing exceptions regularly.

## Triage Workflow for Analysts
1. Verify source IP scope (`internal` vs. `external`) and whether the target asset is critical (`dest_ip`).
2. Check time span and event progression across stages rather than treating a single event in isolation.
3. Pivot to packet capture analysis in **Wireshark** when outbound anomalies or authentication bursts require payload verification.
