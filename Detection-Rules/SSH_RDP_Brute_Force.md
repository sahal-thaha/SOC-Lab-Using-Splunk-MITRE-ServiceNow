# SSH/RDP Brute Force Activity Detection

## Overview

This detection rule identifies brute-force attacks targeting SSH services on Linux systems and Remote Desktop Protocol (RDP) services on Windows systems. The rule differentiates between SSH and RDP attacks, counts the number of failed authentication attempts, and generates an alert when the configured threshold is exceeded.

---

## Rule Information

| Property | Value |
|----------|-------|
| Rule Name | SSH/RDP Brute Force Activity Detected |
| Platform | Windows & Linux |
| Severity | High |
| Status | Tested Successfully |

---

## Objective

Detect repeated SSH and Remote Desktop Protocol (RDP) authentication failures by distinguishing between Linux SSH brute-force attempts and Windows RDP brute-force attempts.

---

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

---

## Detection Logic

The rule performs the following actions:

1. Searches the **main** index for the last **5 hours**.
2. Detects:
   - Linux SSH failed login attempts (`Failed password`)
   - Windows RDP failed logins (`EventCode=4625` with `Logon_Type=10`)
3. Classifies the event as either:
   - SSH Brute Force
   - RDP Brute Force
4. Counts the number of failed attempts per host.
5. Generates an alert when the number of failed attempts is greater than **5**.

---

## Log Sources

### Windows

- Windows Security Event Log
- Event ID **4625**
- Logon Type **10** (Remote Desktop Protocol)

### Linux

- `/var/log/auth.log`
- SSH Failed Password Events

---

## MITRE ATT&CK Mapping

| Technique | ID |
|-----------|----|
| Brute Force | T1110 |

---

## Alert Configuration

| Setting | Value |
|----------|-------|
| Alert Type | Scheduled |
| Time Range | Last 5 Hours |
| Trigger Condition | Failed authentication attempts > 5 |
| Search Schedule | Every 5 Minutes (or your configured schedule) |

---

## Test Procedure

### Windows (RDP)

1. Attempt multiple RDP logins using an incorrect password.
2. Generate Windows Event ID **4625** with **Logon Type 10**.
3. Verify that Splunk classifies the activity as **RDP Brute Force**.
4. Confirm that an alert is generated after more than five failed attempts.

### Linux (SSH)

1. Attempt multiple SSH logins using an incorrect password.
2. Generate **Failed password** events in `/var/log/auth.log`.
3. Verify that Splunk classifies the activity as **SSH Brute Force**.
4. Confirm that an alert is generated after more than five failed attempts.

---

## Expected Result

The rule should detect repeated SSH brute-force attempts on Linux and RDP brute-force attempts on Windows. When the number of failed authentication attempts exceeds five, Splunk generates a high-severity alert displaying the attack type and affected host.

---

## Screenshot

![SSH/RDP Brute Force Detection](Screenshots/SSH_RDP_Brute_Force_Detection.png)

---

## Outcome

✅ Successfully tested using repeated SSH authentication failures on Linux and repeated RDP authentication failures on Windows.

The detection rule successfully distinguished between **SSH Brute Force** and **RDP Brute Force**, counted the failed authentication attempts, and generated alerts after the configured threshold was exceeded.

---

## Skills Demonstrated

- Splunk Search Processing Language (SPL)
- Detection Engineering
- Windows Security Monitoring
- Linux Security Monitoring
- Brute Force Detection
- Threat Detection
- SOC Alert Development
- MITRE ATT&CK Mapping