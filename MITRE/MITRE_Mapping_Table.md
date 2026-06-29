# MITRE ATT&CK Mapping

## Overview

This document maps the custom detection rules and correlation rules implemented in this SOC lab to the MITRE ATT&CK framework. The mapping demonstrates how each detection aligns with known adversary techniques and tactics.

---

# Detection Rules

| Detection Rule | MITRE Technique | Technique ID | Tactic |
|----------------|-----------------|--------------|--------|
| Failed Login Detection | Brute Force | T1110 | Credential Access |
| Successful Login Detection | Valid Accounts | T1078 | Defense Evasion / Persistence |
| New User Account Creation | Create Account | T1136.001 | Persistence |
| Privilege Escalation Detection | Abuse Elevation Control Mechanism | T1548 | Privilege Escalation |
| SSH/RDP Brute Force Detection | Brute Force | T1110 | Credential Access |
| PowerShell & Linux Command Execution | PowerShell | T1059.001 | Execution |
| PowerShell & Linux Command Execution | Unix Shell | T1059.004 | Execution |

---

# Correlation Rules

| Correlation Rule | MITRE Technique | Technique ID | Tactic |
|------------------|-----------------|--------------|--------|
| Cross-Platform Account Compromise | Brute Force | T1110 | Credential Access |
| Cross-Platform Account Compromise | Valid Accounts | T1078 | Defense Evasion |
| Account Creation → Administrator Assignment | Create Account | T1136.001 | Persistence |
| Account Creation → Administrator Assignment | Abuse Elevation Control Mechanism | T1548 | Privilege Escalation |
| PowerShell Execution → Network Connection | PowerShell | T1059.001 | Execution |
| PowerShell Execution → Network Connection | Application Layer Protocol | T1071 | Command and Control |
| PowerShell Execution → Network Connection | Ingress Tool Transfer | T1105 | Command and Control |

---

# MITRE ATT&CK Coverage Summary

## Credential Access

- T1110 – Brute Force

## Persistence

- T1136.001 – Create Local Account

## Privilege Escalation

- T1548 – Abuse Elevation Control Mechanism

## Execution

- T1059.001 – PowerShell
- T1059.004 – Unix Shell

## Command and Control

- T1071 – Application Layer Protocol
- T1105 – Ingress Tool Transfer

---

# Summary

This SOC lab implements:

- **6 Detection Rules**
- **3 Correlation Rules**
- Coverage across multiple MITRE ATT&CK tactics including:
  - Credential Access
  - Persistence
  - Privilege Escalation
  - Execution
  - Command and Control

The MITRE mapping demonstrates how Splunk detections can be aligned with industry-standard adversary techniques to improve threat detection and incident response.