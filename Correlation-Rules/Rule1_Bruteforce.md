# Cross-Platform Account Compromise Detection

## Overview

This correlation rule detects possible account compromise by identifying multiple failed authentication attempts followed by one or more successful login events on the same host.

The rule correlates authentication events from both Windows and Linux systems, providing cross-platform visibility into potential brute-force attacks that successfully compromise user accounts.

---

## Rule Information

| Property | Value |
|----------|-------|
| Rule Name | Cross-Platform Account Compromise Detection |
| Platform | Windows & Linux |
| Severity | High |
| Status | Tested Successfully |

---

## Objective

Detect potential account compromise by correlating multiple failed login attempts with subsequent successful authentication events across Windows and Linux systems.

---

## SPL Query

```spl
index=main
(
    EventCode=4624
    OR "Accepted password"
    OR "pam_unix(login:session): session opened for user"
    OR EventCode=4625
    OR "Failed password"
    OR "Authentication failure"
)
| eval LoginType=case(
    EventCode=4624,"Windows Login",
    searchmatch("Accepted password"),"Linux SSH Login",
    searchmatch("login:session"),"Linux Local Login",
    EventCode=4625,"Failed Login",
    searchmatch("Failed password"),"Failed Login",
    searchmatch("Authentication failure"),"Failed Login"
)
| stats count(eval(LoginType="Failed Login")) as Failed_Count
        count(eval(LoginType="Windows Login" OR LoginType="Linux SSH Login" OR LoginType="Linux Local Login")) as Success_Count
        values(LoginType) as Login_Types
        by host
| where Failed_Count>=5 AND Success_Count>=1
```

---

## Detection Logic

The rule performs the following actions:

1. Collects Windows and Linux authentication events.
2. Identifies:
   - Windows successful logins
   - Linux SSH successful logins
   - Linux local login sessions
   - Windows failed logins
   - Linux failed authentication events
3. Classifies each event using the `LoginType` field.
4. Counts:
   - Failed login attempts
   - Successful login attempts
5. Generates an alert when:
   - Failed login attempts are **5 or more**
   - At least **1 successful login** is detected on the same host.

---

## Correlated Events

### Windows

- Event ID **4624** – Successful Logon
- Event ID **4625** – Failed Logon

### Linux

- Accepted password (SSH Login)
- PAM Login Session
- Failed password
- Authentication failure

---

## MITRE ATT&CK Mapping

| Technique | ID |
|-----------|----|
| Brute Force | T1110 |
| Valid Accounts | T1078 |

---

## Alert Configuration

| Setting | Value |
|----------|-------|
| Alert Type | Scheduled |
| Time Range | All Time (or configured schedule) |
| Trigger Condition | Failed_Count >= 5 AND Success_Count >= 1 |

---

## Correlation Workflow

```text
Multiple Failed Login Attempts
            │
            ▼
Successful Login
            │
            ▼
Possible Account Compromise
            │
            ▼
Generate Correlation Alert
```

---

## Test Procedure

### Windows

1. Generate multiple failed login attempts (Event ID 4625).
2. Log in successfully (Event ID 4624).
3. Verify the host satisfies the correlation condition.
4. Confirm Splunk generates the correlation alert.

### Linux

1. Generate multiple SSH failed login attempts.
2. Log in successfully using SSH or a local session.
3. Verify the host satisfies the correlation condition.
4. Confirm Splunk generates the correlation alert.

---

## Expected Result

The rule should identify hosts where multiple failed authentication attempts are followed by one or more successful logins, indicating a possible compromised account.

The output should display:

- Host
- Failed Login Count
- Successful Login Count
- Login Types Observed

---

## Screenshot

![Cross-Platform Account Compromise Detection](Screenshots/Correlation_Rule1.png)

---

## Outcome

✅ Successfully tested using Windows and Linux authentication events.

The correlation rule correctly identified hosts with repeated failed login attempts followed by successful authentication, demonstrating a potential account compromise scenario.

---

## Skills Demonstrated

- Correlation Search Development
- Splunk SPL
- Detection Engineering
- Cross-Platform Authentication Monitoring
- Windows Security Monitoring
- Linux Security Monitoring
- MITRE ATT&CK Mapping
- SOC Alert Correlation