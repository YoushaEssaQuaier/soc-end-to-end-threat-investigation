# SOC Tier 1 Investigation & Triage Summary

## Overview
This report summarizes a multi-stage network activity investigation combining **Suricata** rule alerts, **Splunk** correlation and tuning logic, and **Wireshark** packet-level triage filters.

## Involved Entities
- **External Source IP**: `185.220.101.4`
- **Internal Target Host**: `10.10.5.20`
- **Internal Comparison Source**: `192.168.1.50`

## Cross-Layer Findings
1. **Suricata Detection (`suricata/custom_detection.rules`)**: Generated alerts for external scanning/authentication activity and outbound traffic patterns from the internal host.
2. **Splunk Correlation (`splunk/correlation_queries.spl`)**: Grouped events over time windows, separated internal (`RFC1918`) from external sources, and applied allowlist filtering to reduce noise.
3. **Wireshark Packet Triage (`wireshark/display_filters.txt`)**: Provided display filters to isolate the external IP, focus on `TCP/22` and web ports, and inspect outbound HTTP/DNS traffic.

## Recommended Triage Actions
- Confirm whether `185.220.101.4` is authorized or malicious using threat intelligence and firewall logs.
- Review host authentication and outbound connections on `10.10.5.20` during the observed window.
- Escalate confirmed suspicious sessions or indicators to incident response with packet captures and log extracts.
