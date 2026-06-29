# Multiple Failed Login Attempts Detection

## Overview

This detection rule identifies multiple failed authentication attempts on both Windows and Linux systems. A high number of failed login attempts within a short period may indicate a brute-force attack or unauthorized access attempt.

---

## Rule Information

| Property | Value |
|----------|-------|
| Rule Name | Multiple Failed Login Attempts |
| Platform | Windows & Linux |
| Severity | Medium |
| Status | Tested Successfully |

---

## Objective

Detect repeated failed login attempts across Windows and Linux endpoints to identify potential brute-force attacks against user accounts.

---

## SPL Query

```spl
(EventCode=4625)
OR
("Failed password")
OR
("Authentication failure")
| eval OS=if(EventCode=4625,"Windows","Linux")
```

---

## Log Sources

### Windows

- Windows Security Event Log
- Event ID **4625**

### Linux

- `/var/log/auth.log`
- Failed password events
- Authentication failure events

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
| Trigger Condition | Number of failed login attempts exceeds the defined threshold |

---

## Test Procedure

### Windows

1. Attempt to log in multiple times using an incorrect password.
2. Generate Windows Event ID **4625**.
3. Verify that Splunk detects the failed login attempts.

### Linux

1. Attempt SSH login using an incorrect password multiple times.
2. Generate **Failed password** entries in `/var/log/auth.log`.
3. Verify that Splunk detects the failed authentication events.

---

## Expected Result

The rule should detect repeated failed login attempts from both Windows and Linux systems and generate an alert when the defined threshold is exceeded.

---

## Screenshot

![Multiple Failed Login Attempts](Screenshots/Failed_Login_Detection.png)

---

## Outcome

✅ Successfully tested using Windows Security Events and Linux authentication logs.

The detection rule correctly identified failed authentication attempts from both operating systems and generated the expected alert in Splunk.