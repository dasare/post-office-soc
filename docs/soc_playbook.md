# Post Office SOC — Analyst Playbooks

**Classification:** UNCLASSIFIED // FOR OFFICIAL USE ONLY
**Version:** 1.0
**Author:** Daniel Asare, SOC Analyst
**Last Updated:** [DATE]

---

## Playbook 1: SSH Brute Force

### Trigger
Splunk saved search: `PO-Alert: SSH Brute Force`
```spl
index=* sourcetype=linux_secure failed
| stats count by src_ip
| where count > 10
```
Fires when a single source IP generates >10 failed SSH authentication attempts.

### Investigation Steps

1. **Identify scope:**
```spl
index=* sourcetype=linux_secure failed src_ip=[ALERT_IP]
| table _time, src_ip, user, dest
| sort _time
```
→ Which accounts were targeted? Which hosts? What's the timeline?

2. **Check for successful authentication:**
```spl
index=* sourcetype=linux_secure src_ip=[ALERT_IP] Accepted
| table _time, user, src_ip
```
→ **If results found: ESCALATE IMMEDIATELY.** Attacker got in.

3. **Cross-reference with firewall:**
```spl
index=* sourcetype=syslog src_ip=[ALERT_IP]
| stats count by dest_port, action
```
→ Is the attacker probing other services (HTTP, SMB, RDP)?

4. **Check fail2ban status:**
```bash
sudo fail2ban-client status sshd
```
→ Confirm IP was auto-banned.

### Response Actions

| Condition | Action |
|-----------|--------|
| All attempts failed, fail2ban blocked | Add to permanent block list. Close ticket. Severity: Medium |
| Successful auth detected | **Disable account immediately.** Isolate host. Escalate to IR. Severity: Critical |
| Multiple targets across hosts | Increase to High severity. Possible coordinated attack. Notify AD Cooper. |

---

## Playbook 2: Web Application Scanning

### Trigger
Splunk saved search: `PO-Alert: Web Scanning`
```spl
index=* sourcetype=access_combined status=404
| stats count by clientip
| where count > 20
```
Fires when a single IP generates >20 HTTP 404 responses (probing non-existent paths).

### Investigation Steps

1. **Identify probed paths:**
```spl
index=* sourcetype=access_combined clientip=[ALERT_IP] status=404
| stats count by uri_path
| sort -count
```
→ What are they looking for? Admin panels? Config files? Traversal attempts?

2. **Check for successful access:**
```spl
index=* sourcetype=access_combined clientip=[ALERT_IP] status=200
| table _time, uri_path, bytes
```
→ **If any 200 responses to sensitive paths: ESCALATE.**

3. **Correlate with IDS:**
```spl
index=* sourcetype=syslog suricata src_ip=[ALERT_IP]
| table _time, alert.signature, alert.severity
```
→ Did Suricata flag any signatures? (ET WEB_SERVER, directory traversal, SQLi attempt)

4. **Check data transfer volume:**
```spl
index=* sourcetype=access_combined clientip=[ALERT_IP]
| stats sum(bytes) as total_bytes
```
→ Large bytes = possible successful exfiltration.

### Response Actions

| Condition | Action |
|-----------|--------|
| All 404s, no successful access | Block IP on pfSense. Close ticket. Severity: Medium |
| Directory traversal or SQLi attempted | Block IP. Severity: High. Notify web team (Agent Mojtabai). |
| Successful 200 to sensitive path | **Block IP. Isolate web server. Escalate to IR.** Severity: Critical |

### Recommended Preventive Measures
- Deploy WAF in front of portal
- Ensure Nginx does not expose server version in headers
- Rate-limit requests per IP (limit_req in Nginx config)

---

## Playbook 3: Unauthorized Privilege Escalation

### Trigger
Splunk saved search: `PO-Alert: Domain Admin Change`
```spl
index=* sourcetype=WinEventLog:Security EventCode=4732 Group_Name="Domain Admins"
| table _time, Account_Name, Member_Name
```
Fires on ANY modification to the Domain Admins security group.

### Investigation Steps

1. **Identify the change:**
```spl
index=* sourcetype=WinEventLog:Security (EventCode=4720 OR EventCode=4732)
| where _time > relative_time(now(), "-1h")
| table _time, EventCode, Account_Name, Target_Account_Name, Group_Name, Member_Name
| sort _time
```
→ Was a new account created AND added to Domain Admins? That's the worst case.

2. **Verify authorization:**
- Check change management system for an approved ticket
- Contact the account that made the change — was it intentional?
- If the change was made by a service account or outside business hours: treat as compromised

3. **Check for lateral movement from the new admin account:**
```spl
index=* Account_Name="[NEW_ACCOUNT]"
| stats count by sourcetype, EventCode, dest, src_ip
```
→ Did the new account access any systems? Attempt any connections?

4. **Check for persistence:**
```spl
# Scheduled tasks
index=* sourcetype=WinEventLog:Security EventCode=4698
| where _time > relative_time(now(), "-24h")
| table _time, Account_Name, Task_Name

# Other group changes
index=* sourcetype=WinEventLog:Security (EventCode=4728 OR EventCode=4732 OR EventCode=4756)
| where _time > relative_time(now(), "-24h")
| table _time, Account_Name, Group_Name, Member_Name
```

### Response Actions

**This is ALWAYS treated as Critical until proven otherwise.**

| Action | Priority |
|--------|----------|
| Disable the newly added account | Immediate |
| Remove from Domain Admins | Immediate |
| Investigate the source account (who made the change) | Immediate |
| Check for other unauthorized changes in 24-hour window | Within 15 min |
| Escalate to IR team | Within 15 min |
| Notify Asst. Director Cooper | Within 30 min |
| Consider full Domain Admin credential rotation | IR team decision |

### Why This Is Always Critical

Domain Admin access = full control of the Active Directory environment. An attacker with DA credentials can:
- Access any file on any domain-joined machine
- Create additional backdoor accounts
- Modify Group Policy to disable security controls
- Access the SIEM and tamper with logs
- Exfiltrate any classified case file in the Post Office

There is no "low severity" scenario for unauthorized Domain Admin changes.

---

## Shift Handoff Template

```
POST OFFICE SOC — SHIFT HANDOFF
Date: [DATE]
Outgoing Analyst: [NAME]
Incoming Analyst: [NAME]

OPEN INCIDENTS:
- [Ticket #] — [Brief description] — [Current status]

NEW ALERTS REQUIRING FOLLOW-UP:
- [Description] — [Priority]

TUNING CHANGES MADE THIS SHIFT:
- [Rule/threshold adjusted] — [Reason]

NOTABLE OBSERVATIONS:
- [Anything unusual that doesn't warrant a ticket but should be on radar]

SYSTEMS STATUS:
- Splunk: [Running/Degraded/Down]
- Suricata: [Running/Degraded/Down]
- pfSense: [Running/Degraded/Down]
- Forwarders: [All reporting / Missing: ___]
```

---

*Post Office SOC — Standard Operating Procedures*
*"We don't get to choose the threats. We choose how fast we respond."*
