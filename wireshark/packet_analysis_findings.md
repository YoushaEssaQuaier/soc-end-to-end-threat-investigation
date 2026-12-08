# Wireshark Packet Triage Summary (SOC Tier 1)

## Investigation Focus
- **Primary External IP**: `185.220.101.4`
- **Target Internal Host**: `10.10.5.20`
- **Key Areas Reviewed**: TCP connection patterns, authentication traffic (`TCP/22` and web ports), and outbound HTTP/DNS activity.

## Key Observations
- **Inbound Activity**: Repeated connection attempts from `185.220.101.4` toward `10.10.5.20`, followed by clustered login traffic.
- **Outbound Activity**: Subsequent connections initiated from `10.10.5.20` toward `185.220.101.4` with non-browser HTTP client headers, warranting host and session containment checks.
- **Triage Next Steps**: Follow TCP/HTTP streams in Wireshark on captured traffic, isolate affected sessions, and escalate confirmed indicators to incident response.
