# PowerShell and Linux Command Execution Detection

## Overview

This detection rule monitors PowerShell execution on Windows systems and administrative command execution on Linux systems. By identifying command execution across both operating systems, the rule helps detect suspicious administrative activity, script execution, or potential attacker behavior.

---

## Rule Information

| Property | Value |
|----------|-------|
| Rule Name | PowerShell and Linux Command Execution Detected |
| Platform | Windows & Linux |
| Severity | High |
| Status | Tested Successfully |

---

## Objective

Detect PowerShell execution on Windows and Linux command execution events to identify suspicious scripting activity and administrative command execution across both operating systems.

---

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

---

## Detection Logic

The rule performs the following actions:

1. Searches for Windows Sysmon **Event ID 1**.
2. Identifies execution of:
   - `powershell.exe`
   - `pwsh.exe`
3. Searches Linux authentication logs for `COMMAND=` entries.
4. Classifies the event as either:
   - **Windows PowerShell**
   - **Linux Command Execution**
5. Displays the execution time, host, execution type, and raw event.
6. Sorts results by the most recent events.

---

## Log Sources

### Windows

- Microsoft Sysmon
- Sysmon Event ID **1** (Process Creation)

### Linux

- `/var/log/auth.log`
- `sudo` command execution logs
- Administrative command execution (`COMMAND=`)

---

## MITRE ATT&CK Mapping

| Technique | ID |
|-----------|----|
| Command and Scripting Interpreter: PowerShell | T1059.001 |
| Command and Scripting Interpreter: Unix Shell | T1059.004 |

---

## Alert Configuration

| Setting | Value |
|----------|-------|
| Alert Type | Scheduled |
| Time Range | Last 5 Hours (or configured schedule) |
| Trigger Condition | One or more PowerShell or Linux command execution events detected |

---

## Test Procedure

### Windows

1. Open PowerShell or PowerShell Core (`pwsh.exe`).
2. Execute one or more PowerShell commands.
3. Verify Sysmon generates **Event ID 1**.
4. Confirm that Splunk identifies the execution as **Windows PowerShell**.

### Linux

1. Execute commands using `sudo`.
2. Generate `COMMAND=` entries in `/var/log/auth.log`.
3. Verify that Splunk identifies the execution as **Linux Command Execution**.

---

## Expected Result

The rule should detect PowerShell process execution on Windows systems and administrative command execution on Linux systems. Splunk should correctly classify each event as either **Windows PowerShell** or **Linux Command Execution** and display the associated host and raw event details.

---

## Screenshot

![PowerShell and Linux Command Execution Detection](Screenshots/PowerShell_Linux_Command_Detection.png)

---

## Outcome

✅ Successfully tested using Windows PowerShell execution and Linux administrative command execution.

The detection rule correctly distinguished between **Windows PowerShell** and **Linux Command Execution**, displayed the execution type, host, and raw event details, and successfully generated alerts within Splunk.

---

## Skills Demonstrated

- Splunk Search Processing Language (SPL)
- Sysmon Process Monitoring
- Windows PowerShell Monitoring
- Linux Command Monitoring
- Detection Engineering
- Security Event Analysis
- Cross-Platform Threat Detection
- MITRE ATT&CK Mapping