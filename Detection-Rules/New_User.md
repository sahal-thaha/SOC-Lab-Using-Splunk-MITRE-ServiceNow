# New User Account Creation Detection

## Overview

This detection rule monitors the creation of new user accounts on Windows and Linux systems. Unauthorized account creation can indicate persistence, privilege abuse, or unauthorized administrative activity.

---

## Rule Information

| Property | Value |
|----------|-------|
| Rule Name | New User Account Creation Detected |
| Platform | Windows & Linux |
| Severity | High |
| Status | Tested Successfully |

---

## Objective

Detect newly created user accounts across Windows and Linux endpoints to identify unauthorized account creation and support security monitoring.

---

## SPL Query

```spl
(
    EventCode=4720
)
OR
(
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

---

## Log Sources

### Windows

- Windows Security Event Log
- Event ID **4720** (A user account was created)

### Linux

- `/var/log/auth.log`
- `useradd`
- `adduser`

---

## MITRE ATT&CK Mapping

| Technique | ID |
|-----------|----|
| Create Account | T1136.001 |

---

## Alert Configuration

| Setting | Value |
|----------|-------|
| Alert Type | Scheduled |
| Time Range | Last 5 Hours |
| Trigger Condition | One or more new user accounts detected |

---

## Test Procedure

### Windows

1. Create a new local user account.
2. Verify Event ID **4720** is generated.
3. Confirm Splunk detects the event.

### Linux

1. Create a user using `sudo useradd <username>` or `sudo adduser <username>`.
2. Verify the event appears in `/var/log/auth.log`.
3. Confirm Splunk detects the account creation.

---

## Expected Result

The rule should identify newly created user accounts on both Windows and Linux systems and generate an alert for security monitoring.

---

## Screenshot

![New User Detection](Screenshots/New_User_Creation_Detection.png)

---

## Outcome

✅ Successfully tested by creating user accounts on Windows and Linux.

The rule correctly detected new account creation events from both operating systems.