import argparse
import ipaddress
import json
import os
from collections import defaultdict


def classify_address(raw_ip):
    try:
        ip_item = ipaddress.ip_address((raw_ip or "").strip())
        if ip_item.is_private:
            return "internal"
        if ip_item.is_global:
            return "external"
        return "special"
    except ValueError:
        return "invalid"


def load_eve_alerts(eve_path):
    grouped = defaultdict(
        lambda: {
            "ip_scope": "unknown",
            "alert_count": 0,
            "sids": set(),
            "signatures": set(),
            "targets": set(),
            "timestamps": [],
        }
    )

    with open(eve_path, mode="r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            record = json.loads(line)
            if record.get("event_type") != "alert":
                continue

            src = (record.get("src_ip") or "").strip()
            dst = (record.get("dest_ip") or "").strip()
            ts = (record.get("timestamp") or "").strip()
            alert_info = record.get("alert") or {}
            sid = alert_info.get("signature_id")
            sig = alert_info.get("signature") or "Unknown Alert"

            bucket = grouped[src]
            bucket["ip_scope"] = classify_address(src)
            bucket["alert_count"] += 1
            if sid is not None:
                bucket["sids"].add(sid)
            bucket["signatures"].add(sig)
            if dst:
                bucket["targets"].add(dst)
            if ts:
                bucket["timestamps"].append(ts)

    summary_list = []
    for src_ip, info in grouped.items():
        times_sorted = sorted(info["timestamps"])
        summary_list.append(
            {
                "src_ip": src_ip,
                "ip_scope": info["ip_scope"],
                "alert_count": info["alert_count"],
                "distinct_sids": sorted(info["sids"]),
                "signatures": sorted(info["signatures"]),
                "targets": sorted(info["targets"]),
                "first_seen": times_sorted[0] if times_sorted else None,
                "last_seen": times_sorted[-1] if times_sorted else None,
            }
        )

    summary_list.sort(key=lambda item: item["alert_count"], reverse=True)
    return summary_list


def main():
    cli_opts = argparse.ArgumentParser(
        description="Correlate Suricata EVE alerts across sources for SOC Tier 1 triage."
    )
    cli_opts.add_argument(
        "--eve", default="suricata/sample_eve.json", help="Path to Suricata EVE JSON file"
    )
    cli_opts.add_argument(
        "--out", default="investigation_summary.json", help="Output JSON report path"
    )
    parsed = cli_opts.parse_args()

    if not os.path.exists(parsed.eve):
        raise FileNotFoundError(f"EVE file not found: {parsed.eve}")

    findings = load_eve_alerts(parsed.eve)
    output_obj = {
        "source_file": parsed.eve,
        "total_sources_flagged": len(findings),
        "sources": findings,
    }

    with open(parsed.out, mode="w", encoding="utf-8") as out_fh:
        json.dump(output_obj, out_fh, indent=2)

    print(f"Correlated {len(findings)} source IP(s) -> {parsed.out}")
    for entry in findings:
        print(
            f"- {entry['src_ip']} [{entry['ip_scope']}] | alerts={entry['alert_count']} | sids={entry['distinct_sids']}"
        )


if __name__ == "__main__":
    main()
