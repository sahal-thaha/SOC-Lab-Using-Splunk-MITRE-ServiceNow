# PowerShell Execution with Network Connection Detection

## Overview

This correlation rule detects PowerShell execution followed by network communication on Windows systems. Attackers frequently use PowerShell to download payloads, communicate with command-and-control (C2) servers, or execute malicious scripts after gaining initial access.

By correlating PowerShell execution with network connection events, this rule helps identify suspicious post-exploitation activity.

---

## Rule Information

| Property | Value |
|----------|-------|
| Rule Name | PowerShell Execution with Network Connection Detection |
| Platform | Windows |
| Severity | High |
| Status | Tested Successfully |

---

## Objective

Detect Windows PowerShell execution followed by network communication to identify possible malicious scripting activity, payload downloads, or command-and-control communication.

---

## SPL Query

```spl
index=main
(
    (EventCode=1 AND (Image="*powershell.exe*" OR Image="*pwsh.exe*"))
    OR EventCode=3
)
| eval EventType=case(
    EventCode=1,"PowerShell Execution",
    EventCode=3,"Network Connection"
)
| stats values(EventType) as Events values(Image) as Process values(DestinationIp) as Destination_IP by host
| where mvcount(Events)>=2
```

---

## Detection Logic

The rule performs the following actions:

1. Detects PowerShell process creation using Sysmon Event ID **1**.
2. Detects network connection events using Sysmon Event ID **3**.
3. Groups events by host.
4. Confirms that both PowerShell execution and a network connection occurred on the same system.
5. Generates a correlation alert.

---

## Correlated Events

### Windows

- Sysmon Event ID **1** – Process Creation (PowerShell)
- Sysmon Event ID **3** – Network Connection

---

## MITRE ATT&CK Mapping

| Technique | ID |
|-----------|----|
| Command and Scripting Interpreter: PowerShell | T1059.001 |
| Application Layer Protocol | T1071 |
| Ingress Tool Transfer | T1105 |

---

## Alert Configuration

| Setting | Value |
|----------|-------|
| Alert Type | Scheduled |
| Platform | Windows |
| Trigger Condition | Both PowerShell execution and a network connection detected on the same host |

---

## Correlation Workflow

```text
PowerShell Execution
        │
        ▼
Network Connection
        │
        ▼
Possible Malicious Activity
        │
        ▼
Generate Correlation Alert
```

---

## Test Procedure

1. Launch PowerShell.
2. Execute a command that initiates outbound network traffic (for example, a web request).
3. Verify that Sysmon generates:
   - Event ID 1 (Process Creation)
   - Event ID 3 (Network Connection)
4. Confirm that Splunk correlates both events.
5. Verify that the correlation alert is generated.

---

## Expected Result

The rule should detect hosts where PowerShell execution is followed by network communication.

The output should display:

- Host
- Correlated Events
- PowerShell Process
- Destination IP Address

---

## Screenshot

![Correlation Rule 3](Screenshots/Correlation_Rule3.png)

---

## Outcome

✅ Successfully tested using Windows PowerShell execution and Sysmon network connection events.

The correlation rule successfully detected PowerShell execution followed by network communication, demonstrating a potential post-exploitation or command-and-control scenario.

---

## Skills Demonstrated

- Correlation Search Development
- Splunk Search Processing Language (SPL)
- Sysmon Monitoring
- Windows Security Monitoring
- Detection Engineering
- MITRE ATT&CK Mapping
- SOC Alert Correlation
- PowerShell Threat Detection