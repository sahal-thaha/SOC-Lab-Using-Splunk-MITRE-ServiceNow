# Successful Login Activity Detection

## Overview

This detection rule monitors successful authentication events from both Windows and Linux systems. Monitoring successful logins helps identify normal user activity as well as potentially suspicious logins from compromised accounts.

---

## Rule Information

| Property | Value |
|----------|-------|
| Rule Name | Successful Login Activity Detected |
| Platform | Windows & Linux |
| Severity | Low |
| Status | Tested Successfully |

---

## Objective

Detect successful user authentication events from Windows and Linux systems to monitor account access and support security investigations.

---

## SPL Query

```spl
(EventCode=4624)
OR
("Accepted password")
OR
("pam_unix(login:session): session opened for user")
| eval OS=if(EventCode=4624,"Windows","Linux")
```

---

## Log Sources

### Windows

- Windows Security Event Log
- Event ID **4624** (Successful Logon)

### Linux

- `/var/log/auth.log`
- SSH Successful Login
- PAM Session Open Events

---

## MITRE ATT&CK Mapping

| Technique | ID |
|-----------|----|
| Valid Accounts | T1078 |

---

## Alert Configuration

| Setting | Value |
|----------|-------|
| Alert Type | Scheduled |
| Time Range | Last 5 Hours |
| Trigger Condition | One or more successful login events detected |

---

## Test Procedure

### Windows

1. Log in successfully using a valid Windows account.
2. Generate Event ID **4624**.
3. Verify that Splunk records the event.

### Linux

1. Log in successfully through SSH or the local console.
2. Generate **Accepted password** or **pam_unix(login:session)** events.
3. Verify that Splunk records the successful login.

---

## Expected Result

The rule should identify successful authentication events from both Windows and Linux systems and display them in Splunk for monitoring and investigation.

---

## Screenshot

![Successful Login Detection](Screenshots/Successful_Login_Detection.png)

---

## Outcome

✅ Successfully tested using Windows Security Event ID **4624** and Linux authentication logs.

The detection rule correctly identified successful login events from both operating systems.