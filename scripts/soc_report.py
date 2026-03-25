#!/usr/bin/env python3
"""
Post Office SOC — Daily Report Generator

Generates a formatted daily summary of SOC activity.
Designed for Splunk Free environments where scheduled reports
aren't available on the free license.

Usage:
    python soc_report.py                    # Default: last 24 hours
    python soc_report.py --hours 12         # Custom time window
    python soc_report.py --export csv       # Export to CSV
    python soc_report.py --splunk           # Query Splunk API (requires splunk-sdk)

Author: Daniel Asare
"""

import json
import csv
import sys
import os
from datetime import datetime, timedelta

# ─── Configuration ────────────────────────────────────────────
SPLUNK_HOST = "localhost"
SPLUNK_PORT = 8089
ANALYST_NAME = "Daniel Asare"
REPORT_TITLE = "THE POST OFFICE — SOC DAILY REPORT"

# ─── Sample Data (replace with Splunk API results when available) ─────
def get_sample_data(hours=24):
    """
    Returns sample SOC data for report generation.
    In production, this would be replaced by Splunk API queries.
    """
    return {
        "report_metadata": {
            "analyst": ANALYST_NAME,
            "siem": "Splunk Free 9.x",
            "generated": datetime.now().isoformat(),
            "period": f"Last {hours} hours",
            "period_start": (datetime.now() - timedelta(hours=hours)).isoformat(),
            "period_end": datetime.now().isoformat(),
        },
        "event_summary": {
            "total_events_indexed": 12847,
            "sourcetypes": {
                "WinEventLog:Security": 6203,
                "WinEventLog:Microsoft-Windows-Defender/Operational": 412,
                "linux_secure": 3104,
                "access_combined": 2441,
                "syslog (pfSense + Suricata)": 687,
            }
        },
        "alert_summary": {
            "total_alerts": 47,
            "by_severity": {
                "critical": 1,
                "high": 3,
                "medium": 12,
                "low": 31,
            }
        },
        "top_source_ips": [
            {"ip": "10.10.10.5", "events": 22, "context": "PO-DC01 (expected)"},
            {"ip": "192.168.1.100", "events": 8, "context": "External — SSH probe"},
            {"ip": "10.10.20.10", "events": 6, "context": "PO-SOC01 (expected)"},
            {"ip": "172.16.0.50", "events": 4, "context": "External — web scanner"},
            {"ip": "10.10.10.1", "events": 3, "context": "PO-FW01 (expected)"},
        ],
        "top_alert_types": [
            {"type": "SSH authentication failure", "count": 15, "sourcetype": "linux_secure"},
            {"type": "HTTP 404 — non-existent path", "count": 10, "sourcetype": "access_combined"},
            {"type": "ET SCAN Potential SSH Scan", "count": 5, "sourcetype": "syslog"},
            {"type": "Windows logon failure (4625)", "count": 4, "sourcetype": "WinEventLog:Security"},
            {"type": "ET WEB_SERVER Directory Traversal", "count": 2, "sourcetype": "syslog"},
        ],
        "open_tickets": [
            {"id": "SOC-2026-003", "severity": "Critical", "summary": "Unauthorized Domain Admin addition", "status": "Escalated to IR"},
        ],
        "closed_tickets": [
            {"id": "SOC-2026-001", "severity": "Medium", "summary": "SSH brute force — PO-SOC01", "status": "Closed"},
            {"id": "SOC-2026-002", "severity": "High", "summary": "Web application scanning", "status": "Closed"},
        ],
        "saved_searches_triggered": 2,
        "tuning_changes": [
            "TUNE-001: SSH brute force threshold adjusted from 5 to 10 failures in 5-min window",
        ],
        "recommendations": [
            "Monitor 192.168.1.100 IP range — possible coordinated scanning from same subnet",
            "SOC-2026-003 requires IR team follow-up — Domain Admin credential rotation pending",
            "Consider deploying WAF for HTTP scanning mitigation",
        ]
    }


def print_report(data):
    """Print formatted SOC daily report to console."""
    w = 60
    meta = data["report_metadata"]
    
    print("\n" + "=" * w)
    print(REPORT_TITLE.center(w))
    print("=" * w)
    print(f"  Analyst:    {meta['analyst']}")
    print(f"  SIEM:       {meta['siem']}")
    print(f"  Period:     {meta['period']}")
    print(f"  Generated:  {meta['generated'][:19]}")
    print("-" * w)

    # Event Summary
    print("\n  EVENT SUMMARY")
    print(f"  Total events indexed: {data['event_summary']['total_events_indexed']:,}")
    print()
    for src, count in data["event_summary"]["sourcetypes"].items():
        bar = "█" * (count // 200)
        print(f"    {src:<50} {count:>6}  {bar}")

    # Alert Summary
    alerts = data["alert_summary"]
    print(f"\n  ALERT SUMMARY ({alerts['total_alerts']} total)")
    severity_colors = {"critical": "!!!", "high": "!! ", "medium": "!  ", "low": "   "}
    for sev, count in alerts["by_severity"].items():
        marker = severity_colors.get(sev, "   ")
        bar = "█" * count
        print(f"    {marker} {sev:<12} {count:>4}  {bar}")

    # Top Source IPs
    print("\n  TOP SOURCE IPs")
    for entry in data["top_source_ips"]:
        print(f"    {entry['ip']:<20} {entry['events']:>4} events  ({entry['context']})")

    # Top Alert Types
    print("\n  TOP ALERT TYPES")
    for entry in data["top_alert_types"]:
        print(f"    {entry['type']:<45} {entry['count']:>3}  [{entry['sourcetype']}]")

    # Open Tickets
    print("\n  OPEN TICKETS")
    if data["open_tickets"]:
        for t in data["open_tickets"]:
            print(f"    [{t['severity']}] {t['id']}: {t['summary']} — {t['status']}")
    else:
        print("    None — all tickets resolved")

    # Closed Tickets
    print("\n  CLOSED THIS PERIOD")
    for t in data["closed_tickets"]:
        print(f"    [{t['severity']}] {t['id']}: {t['summary']}")

    # Tuning Changes
    if data["tuning_changes"]:
        print("\n  TUNING CHANGES")
        for change in data["tuning_changes"]:
            print(f"    • {change}")

    # Recommendations
    print("\n  RECOMMENDATIONS")
    for rec in data["recommendations"]:
        print(f"    → {rec}")

    print("\n" + "=" * w)
    print("  End of Report".center(w))
    print("=" * w + "\n")


def export_csv(data, filename="soc_daily_report.csv"):
    """Export alert summary to CSV."""
    with open(filename, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["Report Date", data["report_metadata"]["generated"]])
        writer.writerow(["Analyst", data["report_metadata"]["analyst"]])
        writer.writerow([])
        
        writer.writerow(["Alert Type", "Count", "Sourcetype"])
        for entry in data["top_alert_types"]:
            writer.writerow([entry["type"], entry["count"], entry["sourcetype"]])
        
        writer.writerow([])
        writer.writerow(["Source IP", "Events", "Context"])
        for entry in data["top_source_ips"]:
            writer.writerow([entry["ip"], entry["events"], entry["context"]])
        
        writer.writerow([])
        writer.writerow(["Ticket", "Severity", "Summary", "Status"])
        for t in data["open_tickets"] + data["closed_tickets"]:
            writer.writerow([t["id"], t["severity"], t["summary"], t["status"]])
    
    print(f"Report exported to {filename}")


def query_splunk(hours=24):
    """
    Query Splunk REST API for real data.
    Requires: pip install splunk-sdk
    
    This is a stretch goal — the sample data works fine for the portfolio.
    Uncomment and configure if you want live Splunk data.
    """
    try:
        import splunklib.client as client
        import splunklib.results as results
        
        service = client.connect(
            host=SPLUNK_HOST,
            port=SPLUNK_PORT,
            username="admin",
            password="YOUR_PASSWORD"  # Don't hardcode in production
        )
        
        # Example: get event count by sourcetype
        query = f'search index=* earliest=-{hours}h | stats count by sourcetype'
        job = service.jobs.create(query)
        
        while not job.is_done():
            pass
        
        reader = results.JSONResultsReader(job.results(output_mode="json"))
        for result in reader:
            if isinstance(result, dict):
                print(f"  {result.get('sourcetype', 'unknown')}: {result.get('count', 0)}")
        
        job.cancel()
        print("\nLive Splunk data retrieved successfully.")
        
    except ImportError:
        print("splunk-sdk not installed. Run: pip install splunk-sdk")
        print("Falling back to sample data.\n")
        return None
    except Exception as e:
        print(f"Splunk connection error: {e}")
        print("Falling back to sample data.\n")
        return None


# ─── Main ─────────────────────────────────────────────────────
if __name__ == "__main__":
    hours = 24
    export = None
    use_splunk = False
    
    # Parse simple CLI args
    args = sys.argv[1:]
    i = 0
    while i < len(args):
        if args[i] == "--hours" and i + 1 < len(args):
            hours = int(args[i + 1])
            i += 2
        elif args[i] == "--export" and i + 1 < len(args):
            export = args[i + 1]
            i += 2
        elif args[i] == "--splunk":
            use_splunk = True
            i += 1
        else:
            i += 1
    
    # Get data
    if use_splunk:
        query_splunk(hours)
    
    data = get_sample_data(hours)
    
    # Output
    print_report(data)
    
    if export == "csv":
        export_csv(data)
