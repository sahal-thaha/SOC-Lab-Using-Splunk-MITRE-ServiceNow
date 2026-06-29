# Suspicious Account Creation and Privilege Assignment Detection

## Overview

This correlation rule detects newly created Windows user accounts that are immediately added to the local Administrators group. The combination of these two events may indicate privilege escalation, persistence, or unauthorized administrative activity.

---

## Rule Information

| Property | Value |
|----------|-------|
| Rule Name | Suspicious Account Creation and Privilege Assignment |
| Platform | Windows |
| Severity | High |
| Status | Tested Successfully |

---

## Objective

Detect newly created Windows user accounts that are immediately granted administrative privileges by correlating account creation and administrator group membership events.

---

## SPL Query

```spl
(EventCode=4720 OR EventCode=4732)
| eval EventType=case(
    EventCode=4720,"User Created",
    EventCode=4732,"Added to Administrators"
)
| stats values(EventType) as Events by host Account_Name
| where mvcount(Events)>=2
```

---

## Detection Logic

The rule performs the following actions:

1. Searches Windows Security Events.
2. Detects:
   - Event ID **4720** (User Account Created)
   - Event ID **4732** (User Added to Administrators Group)
3. Labels each event using the **EventType** field.
4. Groups events by **Host** and **Account_Name**.
5. Generates an alert when both events occur for the same account.

---

## Correlated Events

### Windows

- Event ID **4720** – User Account Created
- Event ID **4732** – User Added to Administrators Group

---

## MITRE ATT&CK Mapping

| Technique | ID |
|-----------|----|
| Create Account | T1136.001 |
| Abuse Elevation Control Mechanism | T1548 |

---

## Alert Configuration

| Setting | Value |
|----------|-------|
| Alert Type | Scheduled |
| Platform | Windows |
| Trigger Condition | Both Event ID 4720 and Event ID 4732 detected for the same account |

---

## Correlation Workflow

```text
User Account Created
        │
        ▼
Added to Administrators Group
        │
        ▼
Potential Privilege Escalation
        │
        ▼
Generate Correlation Alert
```

---

## Test Procedure

1. Create a new Windows local user account.
2. Add the user to the **Administrators** group.
3. Verify that Windows generates:
   - Event ID 4720
   - Event ID 4732
4. Confirm that Splunk correlates both events.
5. Verify that the correlation alert is generated.

---

## Expected Result

The rule should identify user accounts that are newly created and immediately granted administrator privileges. The output should display:

- Host
- Account Name
- Correlated Events

---

## Screenshot

![Correlation Rule 2](Screenshots/Correlation_Rule2.png)

---

## Outcome

✅ Successfully tested using Windows Security Event IDs **4720** and **4732**.

The correlation rule correctly detected newly created user accounts that were immediately added to the Administrators group, demonstrating a potential privilege escalation or persistence technique.

---

## Skills Demonstrated

- Correlation Search Development
- Splunk Search Processing Language (SPL)
- Windows Security Monitoring
- Privilege Escalation Detection
- Detection Engineering
- MITRE ATT&CK Mapping
- SOC Alert Correlation