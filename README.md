# Splunk SOC Investigation Lab

## Overview

A hands-on Security Operations Center (SOC) investigation lab built using Splunk Enterprise. This project demonstrates practical experience with security event analysis, Search Processing Language (SPL), threat detection, threat hunting, risk-based analysis, and incident investigation.

The lab uses synthetic security datasets to simulate authentication activity, suspicious network connections, endpoint behavior, and potential security incidents.

## Lab Environment

- **SIEM Platform:** Splunk Enterprise 10.6.2.5
- **Operating System:** Ubuntu Server 24.04.5 LTS
- **Virtualization:** Oracle VirtualBox
- **Index:** `security_lab`
- **Data Format:** CSV
- **Dataset:** Synthetic security events

## Skills Demonstrated

### SPL and Data Analysis
- Search and filtering commands
- Statistical aggregation using `stats`, `eventstats`, and `streamstats`
- Data manipulation using `eval`, `case`, `rex`, and `rename`
- Lookup enrichment and multivalue processing
- Advanced searches using `transaction`, `append`, `join`, and `tstats`
- Search optimization and efficient query design

### Security Monitoring and Detection
- Failed authentication analysis
- Brute-force and password-spraying detection
- Privileged account monitoring
- Suspicious PowerShell execution
- Unusual outbound network traffic
- Authentication and endpoint activity correlation

### Threat Hunting and Investigation
- Establishing behavioral baselines
- Identifying anomalous authentication activity
- Detecting low-and-slow password spraying
- Investigating suspicious endpoint and network activity
- Reconstructing multi-stage activity timelines
- Mapping potential activity to MITRE ATT&CK

### Risk-Based Analysis and Incident Response
- Simulated risk scoring and risk accumulation
- Alert triage and prioritization
- Incident investigation and evidence assessment
- Incident response recommendations
- SOC-style investigation reporting

## Project Investigations

The lab includes investigations covering:

1. Failed login analysis and authentication monitoring.
2. Repeated failed-login detection.
3. Password-spraying investigations.
4. Suspicious outbound data transfer analysis.
5. Privileged account monitoring.
6. Risk scoring and risk accumulation.
7. Low-and-slow password spraying.
8. Behavioral anomaly detection.
9. Multi-stage threat investigation.
10. SOC incident investigation reporting.

## Repository Structure

```text
splunk-soc-investigation-lab/
│
├── README.md
├── datasets/
│   └── domain6_threat_hunting_40_events.csv
├── documentation/
│   └── investigation-notes.md
└── screenshots/
    └── Splunk investigation screenshots
```

## Selected Investigation Screenshots

The following screenshots demonstrate practical Splunk searches and security investigations completed in this lab.

| Investigation | Screenshot |
|---|---|
| Indexed Security Events | [View screenshot](screenshots/05-indexed-security-events.png) |
| Failed Login Analysis | [View screenshot](screenshots/07-failed-login-analysis.png) |
| Privileged Account Detection | [View screenshot](screenshots/14-privileged-account-detection.png) |
| Password Spraying Investigation | [View screenshot](screenshots/17-password-spraying-investigation-results.png) |
| Risk Scoring Analysis | [View screenshot](screenshots/22-risk-scoring-analysis.png) |
| Risk Accumulation Analysis | [View screenshot](screenshots/23-risk-accumulation-analysis.png) |
| Low-and-Slow Password Spraying | [View screenshot](screenshots/24-low-and-slow-password-spraying.png) |
| Behavioral Anomaly Investigation | [View screenshot](screenshots/25-behavioral-anomaly-investigation.png) |

## Important Notes

- All datasets were created for educational and training purposes.
- IP addresses used in the synthetic datasets belong to reserved documentation ranges.
- Detection thresholds and risk scores are custom lab examples, not universal security standards.
- Risk-based analysis was simulated using SPL; Splunk Enterprise Security was not installed in this lab.
- Findings represent investigative exercises and do not describe confirmed real-world security incidents.

## Objective

The objective of this project is to develop practical SOC analyst skills through hands-on SIEM investigation, security event analysis, threat hunting, and incident response exercises.
