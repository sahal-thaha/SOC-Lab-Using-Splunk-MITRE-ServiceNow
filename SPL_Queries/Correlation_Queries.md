# Correlation Rule SPL Queries

## Overview

This document contains the Splunk SPL queries used to implement the correlation rules in this SOC lab.

---

# 1. Cross-Platform Account Compromise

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

**Purpose**

Detect multiple failed logins followed by a successful login.

---

# 2. Account Creation → Administrator Assignment

```spl
(EventCode=4720 OR EventCode=4732)
| eval EventType=case(
EventCode=4720,"User Created",
EventCode=4732,"Added to Administrators"
)
| stats values(EventType) as Events by host Account_Name
| where mvcount(Events)>=2
```

**Purpose**

Detect newly created user accounts that are immediately granted administrator privileges.

---

# 3. PowerShell Execution → Network Connection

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
| stats values(EventType) as Events
values(Image) as Process
values(DestinationIp) as Destination_IP
by host
| where mvcount(Events)>=2
```

**Purpose**

Detect PowerShell execution followed by network communication.