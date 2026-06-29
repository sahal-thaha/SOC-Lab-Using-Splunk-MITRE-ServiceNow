# Detection Rule SPL Queries

## Overview

This document contains the Splunk Search Processing Language (SPL) queries used to implement the custom detection rules developed for this SOC Lab. These detection rules monitor both Windows and Linux systems for suspicious activities and security events.

---

# 1. Failed Login Detection

## SPL Query

```spl
(EventCode=4625)
OR ("Failed password")
OR ("Authentication failure")
| eval OS=if(EventCode=4625,"Windows","Linux")
| table _time OS host _raw
| sort - _time
```

### Purpose

Detect failed authentication attempts on both Windows and Linux endpoints.

### Platforms

- Windows
- Linux

### MITRE ATT&CK

- T1110 – Brute Force

---

# 2. Successful Login Detection

## SPL Query

```spl
index=main
(
    EventCode=4624
    OR "Accepted password"
    OR "pam_unix(login:session): session opened for user"
)
| eval LoginType=case(
    EventCode=4624,"Windows Login",
    searchmatch("Accepted password"),"Linux SSH Login",
    searchmatch("login:session"),"Linux Local Login"
)
| table _time LoginType host _raw
| sort - _time
```

### Purpose

Detect successful authentication events from Windows and Linux systems.

### Platforms

- Windows
- Linux

### MITRE ATT&CK

- T1078 – Valid Accounts

---

# 3. New User Creation Detection

## SPL Query

```spl
(
    EventCode=4720
    OR
    "useradd"
    OR "adduser"
)
| eval OS=case(
    EventCode=4720,"Windows",
    searchmatch("useradd") OR searchmatch("adduser"),"Linux"
)
| table _time OS host _raw
| sort - _time
```

### Purpose

Detect newly created user accounts on Windows and Linux systems.

### Platforms

- Windows
- Linux

### MITRE ATT&CK

- T1136.001 – Create Local Account

---

# 4. Privilege Escalation Detection

## SPL Query

```spl
(EventCode=4672)
OR
("sudo:")
| eval OS=if(EventCode=4672,"Windows","Linux")
| table _time host OS user _raw
| sort - _time
```

### Purpose

Detect privileged account usage on Windows and Linux systems.

### Platforms

- Windows
- Linux

### MITRE ATT&CK

- T1548 – Abuse Elevation Control Mechanism

---

# 5. SSH/RDP Brute Force Detection

## SPL Query

```spl
index=main earliest=-5h latest=now
(
    "Failed password"
    OR
    (EventCode=4625 Logon_Type=10)
)
| eval AttackType=case(
    EventCode=4625,"RDP Brute Force",
    searchmatch("Failed password"),"SSH Brute Force"
)
| stats count by AttackType host
| where count > 5
```

### Purpose

Detect repeated failed SSH and RDP authentication attempts that may indicate brute-force attacks.

### Platforms

- Windows
- Linux

### MITRE ATT&CK

- T1110 – Brute Force

---

# 6. PowerShell & Linux Command Execution Detection

## SPL Query

```spl
(
    (EventCode=1 AND (Image="*powershell.exe*" OR Image="*pwsh.exe*"))
    OR
    "COMMAND="
)
| eval ExecutionType=case(
    EventCode=1,"Windows PowerShell",
    like(_raw,"%COMMAND=%"),"Linux Command Execution"
)
| table _time host ExecutionType _raw
| sort - _time
```

### Purpose

Detect PowerShell execution on Windows systems and command execution on Linux systems.

### Platforms

- Windows
- Linux

### MITRE ATT&CK

- T1059.001 – PowerShell
- T1059.004 – Unix Shell

---

# Summary

| Detection Rule | Platform | MITRE Technique |
|----------------|----------|-----------------|
| Failed Login Detection | Windows & Linux | T1110 |
| Successful Login Detection | Windows & Linux | T1078 |
| New User Creation Detection | Windows & Linux | T1136.001 |
| Privilege Escalation Detection | Windows & Linux | T1548 |
| SSH/RDP Brute Force Detection | Windows & Linux | T1110 |
| PowerShell & Linux Command Execution Detection | Windows & Linux | T1059.001, T1059.004 |

---

## Outcome

These detection rules provide comprehensive monitoring of authentication events, account management activities, privilege escalation, brute-force attacks, and command execution across both Windows and Linux environments. Together, they form the foundation of the SOC's threat detection capabilities implemented in this project.