# The Post Office — Security Operations Center Lab

> *"Every criminal leaves a trail. Every intrusion leaves a log."*

## Overview

This repository documents a Security Operations Center (SOC) lab environment built to simulate real-world security monitoring and incident response for a classified government task force. The lab replicates an enterprise SOC architecture using **Splunk** as the primary SIEM, **Suricata** IDS, **Microsoft Defender** for endpoint protection, and **pfSense** for perimeter security — with log aggregation from 6+ data sources.

All scenarios, investigations, and documentation follow SOC analyst workflows used in production environments. Built over a weekend sprint to develop hands-on proficiency with every tool and technique required for Security Operations Center roles.

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    THE POST OFFICE SOC                    │
│                                                          │
│  ┌──────────────┐    ┌──────────────┐    ┌────────────┐ │
│  │  PO-DC01     │    │  PO-SOC01    │    │  PO-FW01   │ │
│  │  Windows     │    │  Ubuntu      │    │  pfSense   │ │
│  │  Server 2022 │───▶│  Splunk Free │◀───│  Suricata  │ │
│  │              │    │  Nginx       │    │  IDS       │ │
│  │  AD / DNS    │    │  Python      │    │  Firewall  │ │
│  │  Defender    │    │              │    │            │ │
│  └──────┬───────┘    └──────┬───────┘    └─────┬──────┘ │
│         │                   │                   │        │
│    Universal           Local file            Syslog      │
│    Forwarder           monitoring            UDP 514     │
│    (port 9997)         (auth.log,                        │
│                         nginx logs)                      │
└─────────────────────────────────────────────────────────┘
```

## Data Sources Ingested by Splunk

| Source | Sourcetype | Host | Method |
|--------|-----------|------|--------|
| Windows Security Events | `WinEventLog:Security` | PO-DC01 | Universal Forwarder |
| Windows Defender | `WinEventLog:Microsoft-Windows-Defender/Operational` | PO-DC01 | Universal Forwarder |
| Linux Auth | `linux_secure` | PO-SOC01 | Local file monitor |
| Nginx Access | `access_combined` | PO-SOC01 | Local file monitor |
| Nginx Error | `nginx_error` | PO-SOC01 | Local file monitor |
| pfSense Firewall | `syslog` | PO-FW01 | Syslog UDP 514 |
| Suricata IDS | `syslog` | PO-FW01 | Syslog UDP 514 |

## Network Layout

| VLAN | Name | Subnet | Purpose |
|------|------|--------|---------|
| 10 | Command | 10.10.10.0/24 | SOC analyst workstation, management |
| 20 | Operations | 10.10.20.0/24 | Domain controller, internal servers |
| 30 | DMZ | 10.10.30.0/24 | Public-facing services (Nginx) |

## SPL Queries Reference

### Authentication Monitoring
```spl
# Failed logons by source IP — brute force detection
index=* sourcetype=WinEventLog:Security EventCode=4625
| stats count by Account_Name, Source_Network_Address
| sort -count

# Successful logons with logon type
index=* sourcetype=WinEventLog:Security EventCode=4624
| table _time, Account_Name, Logon_Type, Source_Network_Address

# SSH failures by source — Linux brute force
index=* sourcetype=linux_secure failed
| stats count by src_ip
| sort -count
```

### Privilege Escalation Detection
```spl
# New account creation
index=* sourcetype=WinEventLog:Security EventCode=4720
| table _time, Account_Name, Target_Account_Name

# Domain Admins group changes — critical alert
index=* sourcetype=WinEventLog:Security EventCode=4732 Group_Name="Domain Admins"
| table _time, Account_Name, Member_Name
```

### Web Application Monitoring
```spl
# HTTP 4xx/5xx errors by path — scanning detection
index=* sourcetype=access_combined status>=400
| stats count by uri_path, status, clientip
| sort -count

# Traffic timeline by response code
index=* sourcetype=access_combined
| timechart count by status
```

### IDS Alert Analysis
```spl
# Suricata alerts by signature
index=* sourcetype=syslog suricata
| stats count by alert.signature
| sort -count
```

## Investigations Conducted

| Ticket | Scenario | Severity | Status |
|--------|----------|----------|--------|
| [SOC-2026-001](tickets/SOC-2026-001.md) | SSH brute force against PO-SOC01 | Medium | Closed |
| [SOC-2026-002](tickets/SOC-2026-002.md) | Web application scanning / directory traversal | High | Closed |
| [SOC-2026-003](tickets/SOC-2026-003.md) | Unauthorized privilege escalation — Domain Admins | Critical | Escalated |

## Incident Response

| Document | Description |
|----------|-------------|
| [Incident Report](docs/incident_report.md) | Full 7-step IR exercise — compromised agent credentials, impossible travel, data exfiltration |

## SOC Documentation

| Document | Description |
|----------|-------------|
| [SOC Playbook](docs/soc_playbook.md) | Response procedures for brute force, web scanning, privilege escalation — with SPL queries |
| [Protocol Reference](docs/protocol_reference.md) | FTP, HTTP, SSH, SMB, LDAP, DNS — indicators and Wireshark analysis notes |
| [Alert Tuning Log](docs/tuning_log.md) | False positive identification and threshold adjustments |

## Scripts

| Script | Description |
|--------|-------------|
| [soc_report.py](scripts/soc_report.py) | Daily SOC summary report — alert counts, top sources, escalations |

## Technology Stack

- **SIEM:** Splunk Free 9.x (indexer + Universal Forwarders)
- **IDS:** Suricata with ET Open ruleset
- **Firewall:** pfSense with full syslog forwarding
- **Endpoint Protection:** Microsoft Defender (GPO-managed)
- **Packet Capture:** tcpdump + Wireshark
- **Domain Services:** Windows Server 2022 Active Directory
- **Web Server:** Nginx on Ubuntu 22.04
- **Automation:** Python 3, PowerShell
- **Version Control:** Git

## Security+ (SY0-701) Objectives Covered

| Domain | Coverage |
|--------|----------|
| 1.0 General Security Concepts | Control classification (1.1) |
| 2.0 Threats, Vulns & Mitigations | Threat actors (2.1), indicators (2.4), mitigation (2.5) |
| 3.0 Security Architecture | Firewalls, IDS/IPS, VLANs (3.2) |
| 4.0 Security Operations | SIEM (4.4), IDS/EDR (4.5), automation (4.7), IR (4.8), data sources (4.9) |
| 5.0 Program Mgmt & Oversight | SOC procedures (5.1), risk concepts (5.2) |

## Screenshots

*Added during lab build — Splunk dashboard, SPL query results, Wireshark captures, Suricata alerts*

---

**Author:** Daniel Asare
**Built:** March 2026
**Purpose:** SOC Analyst portfolio project — hands-on Splunk, IDS, packet capture, incident response
