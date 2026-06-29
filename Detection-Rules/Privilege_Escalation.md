# Privilege Escalation Activity Detection

## Overview

This detection rule monitors privileged account usage on both Windows and Linux systems. Privilege escalation is a common technique used by attackers after gaining initial access to obtain higher-level permissions and perform unauthorized administrative actions.

---

## Rule Information

| Property | Value |
|----------|-------|
| Rule Name | Privilege Escalation Activity Detected |
| Platform | Windows & Linux |
| Severity | High |
| Status | Tested Successfully |

---

## Objective

Detect administrator privilege assignments and privileged command execution to identify potential privilege escalation attempts.

---

## SPL Query

```spl
(EventCode=4672)
OR
("sudo:")
| eval OS=if(EventCode=4672,"Windows","Linux")
| table _time host OS user _raw
| sort - _time
```

---

## Log Sources

### Windows

- Windows Security Event Log
- Event ID **4672** (Special privileges assigned to new logon)

### Linux

- `/var/log/auth.log`
- `sudo` command execution logs

---

## MITRE ATT&CK Mapping

| Technique | ID |
|-----------|----|
| Abuse Elevation Control Mechanism | T1548 |

---

## Alert Configuration

| Setting | Value |
|----------|-------|
| Alert Type | Scheduled |
| Time Range | Last 5 Hours |
| Trigger Condition | One or more privilege escalation events detected |

---

## Test Procedure

### Windows

1. Log in using an Administrator account.
2. Generate Windows Event ID **4672**.
3. Verify that Splunk detects the privileged logon.

### Linux

1. Execute a command using `sudo`.
2. Verify that the event is recorded in `/var/log/auth.log`.
3. Confirm that Splunk generates the detection alert.

---

## Expected Result

The rule should detect privileged account usage from both Windows and Linux systems and generate an alert for further investigation.

---

## Screenshot

![Privilege Escalation Detection](Screenshots/Privilege_Escalation_Detection.png)

---

## Outcome

✅ Successfully tested using Windows Event ID **4672** and Linux `sudo` activity.

The rule correctly detected privileged account usage and generated alerts within Splunk.