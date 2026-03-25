# Protocol Reference Guide — Post Office SOC

**Purpose:** Quick reference for SOC analysts when investigating network traffic. Each protocol documented with port numbers, normal behavior, indicators of compromise, and Wireshark filter syntax.

All observations verified via hands-on packet capture analysis (tcpdump + Wireshark).

---

## FTP — File Transfer Protocol

| Detail | Value |
|--------|-------|
| **Ports** | 21 (control), 20 (data — active mode) |
| **Encryption** | None — **all traffic including credentials transmitted in cleartext** |
| **Wireshark Filter** | `ftp` or `ftp-data` |

**Normal Behavior:** File transfers between authorized systems. Increasingly rare in modern environments — replaced by SFTP/SCP.

**Indicators of Compromise:**
- Any FTP traffic on a network that shouldn't have it — FTP should be disabled wherever possible
- Anonymous login attempts (`USER anonymous`)
- Large file transfers to/from external IPs
- Credentials visible in cleartext in packet capture (verified: username and password visible in Wireshark `ftp` filter)

**SOC Action:** If FTP is detected in the Post Office environment, investigate immediately — we do not use FTP. Any FTP traffic is unauthorized.

---

## HTTP / HTTPS — Hypertext Transfer Protocol

| Detail | Value |
|--------|-------|
| **Ports** | 80 (HTTP), 443 (HTTPS/TLS) |
| **Encryption** | HTTP: none. HTTPS: TLS encrypted |
| **Wireshark Filter** | `http` (unencrypted only — HTTPS payload not visible) |

**Normal Behavior:** Web requests to internal portal. Expected methods: GET, POST. Expected status codes: 200, 301, 304.

**Key Status Codes:**
- `200` — OK (successful request)
- `301/302` — Redirect
- `403` — Forbidden (access denied)
- `404` — Not Found (probing indicator if high volume)
- `500` — Internal Server Error (application issue)

**Indicators of Compromise:**
- High volume of 404s from single IP → web scanning (see Playbook 2)
- Directory traversal patterns: `../../etc/passwd`, `..%2f..%2f`
- SQL injection attempts in URI: `' OR 1=1--`, `UNION SELECT`
- Unusual POST requests to admin endpoints
- Large response bodies on unexpected paths → possible data exfiltration

**Wireshark Analysis:** Right-click any HTTP packet → Follow → HTTP Stream → view full request headers, body, and response. Verified: can see complete GET/POST requests, cookies, user-agents.

---

## SSH — Secure Shell

| Detail | Value |
|--------|-------|
| **Port** | 22 |
| **Encryption** | Full — payload encrypted after key exchange |
| **Wireshark Filter** | `ssh` |

**Normal Behavior:** Administrative access to Linux servers. Key-based authentication preferred. Sessions from known management IPs only.

**Indicators of Compromise:**
- Rapid failed authentication attempts → brute force (see Playbook 1)
- Successful auth from unexpected IP → compromised credentials
- SSH on non-standard port → possible evasion
- SSH from DMZ to internal network → lateral movement
- In auth.log: `Failed password for root from [IP]` repeated rapidly

**Wireshark Analysis:** Can see the SSH handshake (protocol version exchange, key exchange init) but payload is encrypted. Brute force is detected via auth.log analysis in Splunk, not packet inspection.

**SPL for SSH brute force:**
```spl
index=* sourcetype=linux_secure failed | stats count by src_ip | where count > 10
```

---

## SMB — Server Message Block

| Detail | Value |
|--------|-------|
| **Port** | 445 (also 137-139 for legacy NetBIOS) |
| **Encryption** | SMB3 supports encryption; SMB1/2 do not |
| **Wireshark Filter** | `smb` or `smb2` |

**Normal Behavior:** Windows file sharing between domain-joined machines. Expected: workstation → file server, DC replication traffic.

**Indicators of Compromise:**
- SMB traffic to/from unexpected hosts → **lateral movement** (attacker moving between systems)
- SMB from DMZ to internal network → serious compromise indicator
- High volume of SMB authentication failures → password spraying
- SMB to external IPs → data exfiltration or C2 communication
- Access to `ADMIN$` or `C$` shares → administrative access abuse

**Wireshark Analysis:** Verified: SMB negotiation visible in capture showing protocol version, dialect negotiation. Can identify source/destination and whether authentication succeeded.

**Why SMB Matters for SOC:**
SMB is the #1 protocol used for lateral movement in Windows environments. If you see SMB connections from a workstation to multiple servers in rapid succession — especially to `ADMIN$` shares — treat as potential compromise and investigate immediately.

---

## LDAP — Lightweight Directory Access Protocol

| Detail | Value |
|--------|-------|
| **Ports** | 389 (cleartext), 636 (LDAPS — TLS encrypted) |
| **Encryption** | LDAP: none. LDAPS: TLS |
| **Wireshark Filter** | `ldap` |

**Normal Behavior:** Active Directory queries — user lookups, group membership checks, authentication binds. Expected between domain-joined machines and DCs.

**Indicators of Compromise:**
- High-volume LDAP queries from a single source → AD enumeration (attacker mapping the domain)
- LDAP bind attempts with multiple different accounts → credential spraying via LDAP
- LDAP queries for sensitive groups (Domain Admins, Enterprise Admins) from non-admin workstations
- Cleartext LDAP (port 389) carrying authentication → credentials exposed (should use LDAPS 636)

**Wireshark Analysis:** Verified: LDAP bind requests and search operations visible in capture. Can see the base DN searched, filter applied, and attributes returned. Useful for identifying what an attacker was querying.

**SPL for LDAP anomalies:**
```spl
index=* sourcetype=WinEventLog:Security EventCode=4662
| stats count by Account_Name, Object_Name
| where count > 100
```

---

## DNS — Domain Name System

| Detail | Value |
|--------|-------|
| **Port** | 53 (UDP for queries, TCP for zone transfers) |
| **Encryption** | Standard DNS: none. DoH/DoT: encrypted |
| **Wireshark Filter** | `dns` |

**Normal Behavior:** Name resolution queries to internal DNS server or authorized external resolvers. Short query names, common domains.

**Indicators of Compromise:**
- **DNS Tunneling:** Unusually long subdomain names (>30 characters) → data encoded in DNS queries to exfiltrate information
  - Normal: `www.google.com` (15 chars)
  - Suspicious: `aGVsbG8gd29ybGQgdGhpcyBpcyBh.evil-domain.com` (45+ chars)
- **High query volume to single domain:** >50 queries/minute to one domain → possible C2 beaconing or tunneling
- **DNS to unauthorized resolvers:** Queries bypassing internal DNS → possible DNS-over-HTTPS evasion
- **TXT record queries at high volume:** Often used for C2 communication and data exfiltration
- **Zone transfer attempts (AXFR):** Should only come from authorized secondary DNS servers

**Wireshark Analysis:** Verified: DNS queries and responses visible. Can compare normal query lengths vs suspicious long-subdomain queries. High query volume to a single domain is visually obvious in the capture.

**SPL for DNS anomalies:**
```spl
index=* sourcetype=syslog dns
| rex field=_raw "query: (?<query_name>\S+)"
| eval query_length=len(query_name)
| where query_length > 50
| table _time, src_ip, query_name, query_length
```

---

## Quick Reference Matrix

| Protocol | Port | Encrypted? | #1 SOC Concern | Wireshark Filter |
|----------|------|-----------|----------------|-----------------|
| FTP | 21 | No | Cleartext credentials | `ftp` |
| HTTP | 80 | No | Scanning, traversal, injection | `http` |
| HTTPS | 443 | Yes | Certificate anomalies | `tls` |
| SSH | 22 | Yes | Brute force (detect via logs) | `ssh` |
| SMB | 445 | Partial | Lateral movement | `smb2` |
| LDAP | 389 | No | AD enumeration | `ldap` |
| LDAPS | 636 | Yes | Unusual bind patterns | `ldap` (if decrypted) |
| DNS | 53 | No | Tunneling, C2 beaconing | `dns` |

---

*Post Office SOC — Protocol Analysis Reference*
*All observations verified via hands-on tcpdump capture + Wireshark analysis*
