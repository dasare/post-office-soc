# INCIDENT REPORT — IR-2026-001

## Compromised Agent Credentials: Impossible Travel & Data Exfiltration

**Classification:** CONFIDENTIAL
**Date of Incident:** [DATE]
**Date of Report:** [DATE]
**Analyst:** Daniel Asare, SOC Analyst
**Status:** Resolved — Lessons Learned Complete
**Severity:** Critical

---

## 1. Executive Summary

On [DATE], the Post Office SOC detected anomalous access to the classified case management portal using Agent Elizabeth Keen's credentials. The access originated from an Eastern European IP address at 23:00 EST — despite Agent Keen's last authenticated session occurring from Post Office HQ at 17:00 EST the same day. During the unauthorized session, 12 classified case files related to active Blacklister operations were downloaded in a 4-minute window.

Investigation determined this was a credential compromise, likely via credential stuffing or a previously harvested password. No evidence of malware or persistent access was found. The incident has been contained, credentials rotated, and policy changes implemented to prevent recurrence.

---

## 2. Detection

**Initial Alert:** Splunk saved search triggered on two concurrent conditions:
- Impossible travel: same user authenticated from two geographically distant IPs within 6 hours
- Unusual download volume: >10 document downloads within 5 minutes

**SPL — Impossible Travel Detection:**
```spl
index=* sourcetype=access_combined user="e.keen"
| iplocation clientip
| stats earliest(_time) as first_seen, latest(_time) as last_seen, values(clientip) as ips, values(Country) as countries by user
| where mvcount(countries) > 1
```

**SPL — Download Volume Anomaly:**
```spl
index=* sourcetype=access_combined user="e.keen" uri_path="/api/cases/*/download"
| bucket _time span=5m
| stats count by _time
| where count > 10
```

---

## 3. Analysis

### 3.1 Timeline Reconstruction

| Time (EST) | Event | Source |
|------------|-------|--------|
| 08:15 | Agent Keen authenticates from PO HQ (10.10.20.x) | WinEventLog |
| 17:02 | Agent Keen's last activity from PO HQ — normal logout | access_combined |
| 23:07 | Authentication as `e.keen` from [FOREIGN_IP] (Eastern Europe) | access_combined |
| 23:08 | Downloads begin: case file for Berlin (No. 8) | access_combined |
| 23:09 | Downloads continue: Anslo Garrick (No. 16), Tom Keen (No. 7), Gina Zanetakos (No. 152) | access_combined |
| 23:10 | Downloads: The Freelancer (No. 145), Frederick Barnes (No. 47), The Alchemist (No. 101) | access_combined |
| 23:11 | Final downloads: 5 additional case files. Total: 12 documents in 4 minutes | access_combined |
| 23:12 | Session ends — no further activity from foreign IP | access_combined |
| 23:15 | Splunk alert triggers — analyst notified | Splunk |

### 3.2 Scope Assessment

**Queries executed during analysis:**

```spl
# All activity from foreign IP — any other accounts compromised?
index=* src_ip=[FOREIGN_IP]
| stats count by user, sourcetype, action
```
→ Only `e.keen` credentials used from this IP. No other accounts affected.

```spl
# All of Agent Keen's activity in 72-hour window
index=* user="e.keen"
| table _time, src_ip, action, uri_path, status
| sort _time
```
→ Normal activity pattern from PO HQ during business hours. Foreign IP activity only at 23:07-23:12.

```spl
# What was downloaded?
index=* sourcetype=access_combined user="e.keen" clientip=[FOREIGN_IP] uri_path="*download*"
| table _time, uri_path, status, bytes
```
→ 12 classified case files downloaded. All returned HTTP 200 — successful downloads.

```spl
# Check firewall for other connections from foreign IP
index=* sourcetype=syslog src_ip=[FOREIGN_IP]
| stats count by dest_port, action
```
→ Only HTTPS (443) traffic — no SSH, SMB, or other protocol attempts.

### 3.3 Root Cause Assessment

- **Most likely vector:** Credential stuffing or password reuse. Agent Keen's portal password may have been exposed in a third-party data breach and reused.
- **No malware indicators:** Defender logs on Agent Keen's workstation show no alerts. No suspicious processes or scheduled tasks.
- **No phishing evidence:** Email logs show no suspicious links clicked by Agent Keen in the preceding 30 days.

---

## 4. Containment

Actions taken immediately upon alert acknowledgment:

| Action | Time | Performed By |
|--------|------|-------------|
| Disabled `e.keen` portal account | [TIME]+8min | SOC Analyst (Asare) |
| Blocked [FOREIGN_IP] on pfSense | [TIME]+10min | SOC Analyst (Asare) |
| Force password reset for `e.keen` AD account | [TIME]+12min | SOC Analyst (Asare) |
| Revoked all active sessions for `e.keen` | [TIME]+12min | SOC Analyst (Asare) |
| Notified Asst. Director Cooper | [TIME]+15min | SOC Analyst (Asare) |
| Agent Keen contacted to verify she was not the source | [TIME]+20min | AD Cooper |

Agent Keen confirmed she was at her residence at 23:00 and did not access the portal. Compromise confirmed.

---

## 5. Eradication

**Persistence check — all negative:**

```spl
# New accounts created in the past 72 hours
index=* sourcetype=WinEventLog:Security EventCode=4720
| where _time > relative_time(now(), "-72h")
| table _time, Account_Name, Target_Account_Name
```
→ No unauthorized accounts created.

```spl
# Scheduled tasks created recently
index=* sourcetype=WinEventLog:Security EventCode=4698
| where _time > relative_time(now(), "-72h")
| table _time, Account_Name, Task_Name
```
→ No suspicious scheduled tasks.

- FIM (file integrity monitoring) on PO-SOC01: no unauthorized file modifications detected
- SSH authorized_keys on PO-SOC01: no additions
- No evidence of persistent access or backdoor installation

---

## 6. Recovery

| Action | Status |
|--------|--------|
| Agent Keen's AD password reset with 20-character generated password | Complete |
| MFA enrollment required for Agent Keen's account (TOTP) | Complete |
| Portal account re-enabled with MFA enforced | Complete |
| Agent Keen verified clean access from PO HQ | Confirmed |
| Downloaded case files assessed for sensitivity | In progress — AD Cooper reviewing |

---

## 7. Lessons Learned

### What Worked
- Splunk saved searches detected the impossible travel + download volume within 3 minutes
- Containment executed within 12 minutes of alert
- No lateral movement occurred — attacker had portal access only

### What Failed
- Agent Keen's account did not require MFA — single-factor authentication allowed the attacker in with just the password
- No geo-restriction on portal access — logins from any country were permitted
- No download volume threshold alert existed before this incident (manually created the saved search post-detection)

### Policy Changes Implemented

| Change | Priority | Status |
|--------|----------|--------|
| **MFA required for all portal accounts** | Critical | Implemented |
| **Geo-restriction: block non-US logins unless MFA verified** | High | Implemented |
| **Splunk saved search: download volume > 10/5min** | High | Implemented |
| **Splunk saved search: impossible travel detection** | High | Implemented |
| **Mandatory password change for all agents** | Medium | Scheduled |
| **Password reuse awareness briefing for all task force personnel** | Medium | Scheduled — Agent Navabi to coordinate |

---

## Appendix: SPL Queries Used

All queries documented inline above. Saved searches created in Splunk:

1. `PO-Alert: Impossible Travel` — triggers on same user from 2+ countries in 6-hour window
2. `PO-Alert: High Download Volume` — triggers on >10 downloads in 5-minute window
3. `PO-Alert: Domain Admin Change` — triggers on EventCode 4732 for Domain Admins group

---

*Prepared by Daniel Asare, SOC Analyst — The Post Office*
*"In our line of work, we don't get second chances."*
