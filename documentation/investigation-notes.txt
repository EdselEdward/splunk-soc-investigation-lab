Finding: Suspicious authentication activity
Needs investigation

Observations
- Eight failed authentication attempts across two accounts.
- Three attempts targeted the privileged admin account.
- Five attempts targeted jsmith.
- No successful authentication was recorded from either suspicious source IP.

Assessment: The activity is consistent with possible brute-force or unauthorized login attempts. No successful authentication from the suspicious IPs was observed in the available dataset.

Recommended action: Investigate the source systems, review additional authentication logs, and monitor both accounts for further suspicious activity.



### Detection 1: Repeated Failed Login Attempts

**Objective:** Identify accounts experiencing three or more failed authentication attempts from the same source IP.

**SPL Query:**
```spl
index="security_lab" action="Failure"
| stats count as failed_attempts, earliest(_time) as first_attempt, latest(_time) as last_attempt, by username src_ip
| where failed_attempts >= 3
| convert ctime(first_attempt) ctime(last_attempt)
| sort - failed_attempts
```

**Findings:**
- jsmith: Five failed login attempts from 192.168.1.50 between 08:02 and 08:06.
- admin: Three failed login attempts from 203.0.113.45 between 08:15 and 08:17.

**Assessment:** Both accounts experienced repeated authentication failures. The activity warrants investigation for possible password-guessing attempts. No successful login from either identified source IP was observed in the available dataset.

**Recommended action:** Review additional authentication logs, investigate the source systems, and monitor both accounts for further suspicious activity.

**Additional Authentication Investigation – JSmith**

**Objective:** Determine whether the successful login was associated with the source IP responsible for repeated failed login attempts.

**Findings:**
- JSmith recorded six failed logon attempts (Event ID 4625).
- JSmith also recorded one successful logon (Event ID 4624).
- The successful logon originated from a different IP address than the failed attempts (`192.168.1.50`).
- The successful logon occurred before the cluster of failed attempts.

**Assessment:**
The activity is consistent with attempted password guessing against JSmith's account. However, no successful authentication from the IP responsible for the failed attempts was identified in the available dataset. There is insufficient evidence to conclude that the account was compromised.

**Recommended Actions:**
- Review the source IP responsible for the failed attempts.
- Confirm whether the successful login was legitimate.
- Monitor JSmith's account for further suspicious authentication activity.


## Detection 2: Password Spraying Investigation

**Objective:** Identify whether a single source IP attempted authentication against multiple user accounts.

**Detection query:**
```spl
index=security_lab action="Failure"
| stats count as failed_attempts
        dc(username) as unique_accounts
        values(username) as accounts
        by src_ip
| where unique_accounts >= 3
| sort - unique_accounts
```

**Findings:**
- Source IP: 192.0.2.80
- Failed authentication attempts: 5
- Unique accounts targeted: 5
- Accounts: admin, jsmith, kjoseph, mbrown, tthomas
- No successful logins were observed after the simulated spraying activity at 09:04.

**Assessment:** The activity is consistent with a password-spraying pattern. All five authentication attempts failed, and no subsequent successful authentication was identified in the available dataset.

**Recommended actions:**
1. Investigate the source IP and related activity.
2. Review authentication logs for the targeted accounts.
3. Verify MFA coverage and account security.
4. Monitor for additional suspicious authentication attempts.
5. Escalate according to the organization's incident response procedures if warranted.

**Dataset note:** This investigation used synthetic security events created for Splunk training purposes.


## Detection 3: Suspicious Outbound Data Transfer Investigation

**Objective:** Identify potentially suspicious outbound data transfers from an internal workstation.

**Detection query:**
```spl
index=security_lab dest_ip=*
| stats sum(bytes_out) as total_bytes_sent
        count as connections
        by src_ip dest_ip process
| sort - total_bytes_sent
```

**Findings:**
- Source workstation: WIN11-CLIENT
- Source IP: 192.168.1.25
- Destination IP: 198.51.100.25
- Destination port: 443 (HTTPS)
- Process: powershell.exe
- Connections: 3
- Total outbound data: 360 MB
- Activity occurred between 09:10 and 09:12.

**Assessment:**

The workstation transmitted approximately 360 MB of data to a single external destination over three connections within two minutes. PowerShell generated all three connections. This behavior is suspicious and warrants further investigation for possible data exfiltration.

The available dataset does not establish that data was successfully stolen or that the destination was malicious.

**Recommended actions:**
1. Investigate the PowerShell process and its execution history.
2. Review the destination and surrounding network activity.
3. Examine the user's authentication and activity logs.
4. Determine whether the transfer was authorized.
5. Escalate according to incident response procedures if malicious activity is confirmed.

**Dataset note:** This investigation used synthetic network events created for Splunk training purposes. The destination IP belongs to a reserved documentation address range.



## Detection 4: Low-and-Slow Password Spraying Investigation

**Objective:** Identify authentication attempts distributed across multiple user accounts over an extended period.

**Detection query:**
```spl
index=security_lab src_ip="192.0.2.150" action="Failure"
| stats count as failed_attempts
        dc(username) as accounts_targeted
        values(username) as accounts
        earliest(_time) as first_seen
        latest(_time) as last_seen
        by src_ip
| eval duration_hours=round((last_seen-first_seen)/3600,2)
| convert ctime(first_seen) ctime(last_seen)
| table src_ip failed_attempts accounts_targeted duration_hours first_seen last_seen accounts
```

**Findings:**
- Source IP: 192.0.2.150
- Failed login attempts: 15
- Unique accounts targeted: 15
- Attempts per account: 1
- First observed: December 8, 2026, 08:10
- Last observed: December 9, 2026, 07:00
- Activity duration: 22.83 hours

**Assessment:**

The source IP attempted to authenticate against 15 different accounts, with one failed attempt per account over approximately 23 hours. This pattern is consistent with a low-and-slow password spraying attack.

Distributing attempts across multiple accounts over an extended period may help an attacker avoid account lockout thresholds and conventional brute-force detection rules.

The available dataset does not establish that any account was successfully compromised.

**Recommended actions:**
1. Review authentication activity from the source IP.
2. Check whether any targeted accounts had successful logins during or after the attempts.
3. Investigate whether the source IP appears in other security logs.
4. Review account activity for unusual access or privilege changes.
5. Escalate according to incident response procedures if malicious activity is confirmed.

**Dataset note:** This investigation used synthetic authentication events created for Splunk training purposes. The source IP belongs to a reserved documentation address range.


## Detection 5: Behavioral Anomaly and Multi-Stage Threat Investigation

**Objective:** Identify unusual user behavior and investigate whether suspicious authentication activity is followed by potentially malicious endpoint and network activity.

**Detection query:**
```spl
index=security_lab username="arivera"
| sort 0 _time
| table _time host event_type username src_ip action EventCode process dest_ip dest_port bytes_out description
```

**Network investigation query:**
```spl
index=security_lab username="arivera" event_type="network"
| stats count as connections
        sum(bytes_out) as total_bytes
        values(process) as processes
        values(dest_ip) as destinations
        by username
| eval total_MB=round(total_bytes/1000000,2)
| table username connections total_MB processes destinations
```

**Findings:**
- User account: arivera
- Unusual successful login: December 10, 2026, at 02:11 AM
- Unfamiliar source IP: 203.0.113.77
- Previous normal login source: 192.168.1.40
- Subsequent activity included file-server access, PowerShell execution, and cmd.exe execution.
- Total network connections: 7
- Total outbound traffic: 359.20 MB
- PowerShell outbound traffic: 355 MB
- Suspicious destination: 198.51.100.77
- Other observed processes: chrome.exe and outlook.exe

**Assessment:**

The account exhibited behavior that deviated from its previous login pattern. A successful login occurred during unusual hours from an unfamiliar source IP, followed by file-server access and command execution.

Further investigation identified five PowerShell-associated outbound transfers totaling 355 MB to a single external destination. This activity is suspicious and consistent with a possible multi-stage security incident involving account compromise and data exfiltration.

The remaining 4.2 MB of network traffic was associated with Chrome and Outlook. The available evidence does not establish that the account was compromised or that data was successfully stolen.

**Recommended actions:**
1. Validate the unusual login with the account owner and review authentication records.
2. Investigate PowerShell and cmd.exe execution history.
3. Examine file-server access and determine which resources were accessed.
4. Investigate the external destination and outbound transfer activity.
5. Preserve relevant logs and escalate for incident response if malicious activity is confirmed.

**Dataset note:** This investigation used synthetic training events. The IP addresses belong to reserved documentation ranges and do not represent verified malicious infrastructure.



# SOC Incident Investigation Report — Suspected Account Compromise

**Incident Reference:** D6-IR-001

**Incident Date:** December 10, 2026

**Affected Account:** arivera

**Incident Classification:** Suspected Account Compromise / Potential Data Exfiltration

**Priority:** High

**Investigation Status:** Requires Further Investigation

## 1. Executive Summary

A threat-hunting investigation identified unusual authentication activity involving the account `arivera`. A successful login occurred at 02:11 AM from an unfamiliar source IP address, followed by file-server access, PowerShell execution, command-shell activity, and multiple outbound network transfers.

Further analysis identified five PowerShell-associated outbound connections totaling approximately 355 MB to a single external destination.

The combination of these activities raises concern about possible account compromise and data exfiltration. However, the available evidence does not independently confirm unauthorized access or successful data theft.

## 2. Key Indicators

| Indicator | Observed Value |
|---|---|
| User account | arivera |
| Unfamiliar source IP | 203.0.113.77 |
| Previous normal source IP | 192.168.1.40 |
| Unusual login | 02:11 AM |
| External destination | 198.51.100.77 |
| Suspicious process | powershell.exe |
| Additional process | cmd.exe |
| PowerShell outbound transfers | 5 |
| PowerShell-associated data | 355 MB |

## 3. Incident Timeline

| Time | Observed Activity |
|---|---|
| 02:11 | Successful login from unfamiliar IP |
| 02:14 | File-server access |
| 02:17 | PowerShell execution |
| 02:19 | cmd.exe execution |
| 02:22–02:35 | Five outbound PowerShell-associated transfers |

## 4. MITRE ATT&CK Mapping

| Technique | ID | Observed Evidence |
|---|---|---|
| Valid Accounts | T1078 | Successful authentication |
| PowerShell | T1059.001 | PowerShell execution |
| Windows Command Shell | T1059.003 | cmd.exe execution |

These mappings represent potential technique associations based on observed activity, not confirmed attacker behavior.

## 5. Risk Assessment

The incident was assigned High priority because multiple suspicious indicators occurred in a related sequence.

The unfamiliar authentication source, unusual login time, command execution, and substantial outbound traffic warrant prompt investigation.

**Confirmed:**
- Successful authentication from an unfamiliar source IP.
- Subsequent file-server and process activity.
- Five PowerShell-associated outbound transfers totaling 355 MB.

**Not confirmed:**
- Unauthorized account access.
- Successful data exfiltration.
- The identity or intent of an attacker.
- Whether the observed activity was authorized.

## 6. Recommended Incident Response Actions

1. **Validate authentication:** Confirm whether the account owner recognizes the login and investigate the source IP.
2. **Protect the account:** If unauthorized access is suspected, follow approved account-containment procedures, including credential reset and session revocation.
3. **Investigate endpoint activity:** Review PowerShell and cmd.exe execution history, command-line arguments, and process ancestry.
4. **Investigate file access:** Identify which files and resources were accessed on the file server.
5. **Review network activity:** Investigate the external destination and determine what information, if any, was transferred.
6. **Preserve evidence:** Retain relevant authentication, endpoint, and network logs for further analysis.
7. **Escalate:** Follow organizational incident response procedures and document all actions taken.

## 7. Final Assessment

The observed activity is consistent with a possible multi-stage security incident involving suspicious account access, endpoint execution, and potential data exfiltration.

The investigation should remain open until additional evidence establishes whether the activity was authorized or malicious.

No confirmed account compromise or data breach can be concluded from the available dataset.

## 8. Dataset Limitations

This investigation used synthetic training events created for Splunk practice. The IP addresses belong to reserved documentation ranges and do not represent verified malicious infrastructure.

The findings demonstrate threat-hunting and incident-investigation techniques rather than a real-world security incident.
