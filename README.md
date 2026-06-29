# 🛡️ Security Operations Center (SOC) Lab using Splunk, MITRE ATT&CK & ServiceNow

## 📌 Overview

This project demonstrates the design and implementation of a Security Operations Center (SOC) lab using **Splunk Enterprise** as the Security Information and Event Management (SIEM) platform.

The objective of this project was to simulate a real-world SOC environment capable of collecting, monitoring, detecting, correlating, and investigating security events from both Windows and Linux endpoints.

The project includes:

- Centralized log collection
- Detection engineering
- Correlation rule development
- MITRE ATT&CK mapping
- Security dashboards
- Incident management using ServiceNow
- Cross-network endpoint monitoring using Tailscale VPN

The lab was designed to provide hands-on experience with industry-standard cybersecurity tools and SOC workflows.

---

# 👨‍💻 Team Members

- **SAHAL P T**
- **ABU FAHIZ N**

---

# 🎯 Project Objectives

- Build a functional Security Operations Center (SOC)
- Deploy Splunk Enterprise as the SIEM platform
- Collect logs from Windows and Linux systems
- Monitor endpoints located on different networks
- Normalize security events using CIM
- Create custom detection rules
- Develop advanced correlation rules
- Map detections to the MITRE ATT&CK Framework
- Visualize security events through dashboards
- Demonstrate incident management using ServiceNow

---

# ✨ Key Features

- ✅ Splunk Enterprise Deployment
- ✅ Windows & Linux Log Collection
- ✅ Splunk Universal Forwarder Configuration
- ✅ Cross-Network Monitoring using Tailscale VPN
- ✅ Windows Sysmon Integration
- ✅ Detection Engineering
- ✅ Correlation Search Development
- ✅ MITRE ATT&CK Mapping
- ✅ Splunk Security Essentials (SSE)
- ✅ Common Information Model (CIM)
- ✅ Interactive SOC Dashboards
- ✅ ServiceNow Incident Management
- ✅ REST API Testing
- ✅ Splunk Add-on for ServiceNow Configuration

---

# 🏗️ SOC Architecture

![SOC Architecture](Architecture/SOC_Architecture.png)

```text
                  Windows VM
                     │
        Sysmon + Windows Security Logs
                     │
          Splunk Universal Forwarder
                     │
                     ▼
              Splunk Enterprise
                     │
                     ▼
           Detection Engineering
                     │
                     ▼
           Correlation Rules
                     │
                     ▼
          MITRE ATT&CK Mapping
                     │
                     ▼
            Security Dashboards
                     │
                     ▼
      ServiceNow Incident Management

Linux VM
│
Authentication Logs
SSH Logs
System Logs
│
Splunk Universal Forwarder
└──────────────────────────────► Splunk Enterprise
```

---

# 🌐 Cross-Network Monitoring using Tailscale

One of the key objectives of this project was to monitor systems located on different networks.

### Environment

- Windows Virtual Machine located inside the local network
- Linux Virtual Machine located outside the local network

Since the Linux VM was outside the local network, **Tailscale VPN** was implemented to establish secure connectivity between all endpoints and the Splunk server.

This setup simulates a real enterprise environment where endpoints may be distributed across different geographical locations or networks.

### Tailscale was used to:

- Establish secure encrypted communication
- Connect remote endpoints across different networks
- Forward logs securely to Splunk Enterprise
- Simulate enterprise remote endpoint monitoring
- Enable centralized monitoring from a single SIEM server

### Tailscale Network Topology

![Tailscale Network](Architecture/Tailscale_Topology.png)

---

# 🚀 Project Workflow

```text
Windows VM
│
├── Sysmon Logs
├── Security Logs
├── System Logs
└── Application Logs
        │
        ▼
Universal Forwarder
        │
        │
Linux VM
│
├── Authentication Logs
├── SSH Logs
├── Failed Password Events
└── User Session Logs
        │
        ▼
Universal Forwarder
        │
        ▼
Splunk Enterprise
        │
        ▼
Detection Rules
        │
        ▼
Correlation Rules
        │
        ▼
MITRE ATT&CK Mapping
        │
        ▼
SOC Dashboards
        │
        ▼
ServiceNow Incident Management
```

---

# 🛠️ Technologies Used

## SIEM Platform

- Splunk Enterprise

## Log Collection

- Splunk Universal Forwarder

## Windows Monitoring

- Microsoft Sysmon
- Windows Event Logs

## Linux Monitoring

- Authentication Logs (`/var/log/auth.log`)
- SSH Logs
- System Logs

## Secure Networking

- Tailscale VPN

## Detection Framework

- MITRE ATT&CK Framework

## Security Content

- Splunk Security Essentials (SSE)

## Data Normalization

- Common Information Model (CIM)

## Splunk Add-ons

- Splunk Add-on for Microsoft Windows
- Splunk Add-on for Unix & Linux
- Splunk Add-on for ServiceNow

## Incident Management

- ServiceNow Personal Developer Instance (PDI)

---

# 📥 Log Collection

The SOC lab collects security events from both Windows and Linux endpoints using Splunk Universal Forwarders.

## Windows Log Sources

Collected logs include:

- Windows Security Logs
- Windows System Logs
- Windows Application Logs
- Sysmon Operational Logs

### Important Windows Event IDs

| Event ID | Description |
|----------|-------------|
| 4624 | Successful Logon |
| 4625 | Failed Logon |
| 4672 | Special Privileges Assigned |
| 4720 | User Account Created |

---

## Linux Log Sources

Collected logs include:

- Authentication Logs
- SSH Logs
- User Session Logs
- Failed Password Attempts
- Sudo Activity
- Command Execution Logs

Primary log file:

```text
/var/log/auth.log
```

---

# 🔍 Detection Engineering

Six custom detection rules were designed, implemented, tested, and validated within Splunk to identify suspicious activities across Windows and Linux systems.

---

## 1. Multiple Failed Login Attempts

### Purpose

Detect repeated failed authentication attempts that may indicate brute-force attacks.

### Monitored Events

- Windows Event ID **4625**
- Linux **Failed password**
- Linux **Authentication failure**

### MITRE ATT&CK

**T1110 — Brute Force**

---

## 2. Successful Login Activity Detection

### Purpose

Monitor successful authentication events from Windows and Linux systems for user activity tracking and security investigations.

### Monitored Events

- Windows Event ID **4624**
- Linux **Accepted password**
- Linux **PAM Session Open**

### MITRE ATT&CK

**T1078 — Valid Accounts**

---

## 3. New User Account Creation Detection

### Purpose

Detect newly created user accounts across Windows and Linux endpoints.

### Monitored Events

Windows

- Event ID **4720**

Linux

- `useradd`
- `adduser`

### MITRE ATT&CK

**T1136.001 — Create Local Account**

---

## 4. Privilege Escalation Detection

### Purpose

Detect privileged account usage and administrator privilege assignments.

### Monitored Events

Windows

- Event ID **4672**

Linux

- sudo activity

### MITRE ATT&CK

**T1548 — Abuse Elevation Control Mechanism**

---

## 5. SSH / RDP Brute Force Detection

### Purpose

Detect repeated SSH and Remote Desktop authentication failures indicating brute-force attacks.

### Monitored Events

Windows

- Failed RDP Logins

Linux

- SSH Failed Password Events

### MITRE ATT&CK

**T1110 — Brute Force**

---

## 6. PowerShell & Linux Command Execution Detection

### Purpose

Detect suspicious PowerShell execution on Windows and administrative command execution on Linux.

### Monitored Events

Windows

- PowerShell Execution

Linux

- sudo Commands
- Bash Commands

### MITRE ATT&CK

**T1059.001 — PowerShell**

---

## Detection Summary

| Detection Rule | Windows | Linux | Tested |
|---------------|:-------:|:------:|:------:|
| Failed Login | ✅ | ✅ | ✅ |
| Successful Login | ✅ | ✅ | ✅ |
| New User Creation | ✅ | ✅ | ✅ |
| Privilege Escalation | ✅ | ✅ | ✅ |
| SSH/RDP Brute Force | ✅ | ✅ | ✅ |
| PowerShell & Linux Command Execution | ✅ | ✅ | ✅ |

All detection rules were successfully tested, validated, and configured to generate alerts within Splunk.

---

# 🛡️ MITRE ATT&CK Mapping

The implemented detections were mapped to the MITRE ATT&CK Framework using **Splunk Security Essentials (SSE)** to align alerts with real-world adversary techniques.

| Detection Rule | MITRE Technique | Technique ID |
|----------------|-----------------|--------------|
| Failed Login Detection | Brute Force | T1110 |
| Successful Login Detection | Valid Accounts | T1078 |
| New User Creation Detection | Create Account | T1136.001 |
| Privilege Escalation Detection | Abuse Elevation Control Mechanism | T1548 |
| SSH/RDP Brute Force Detection | Brute Force | T1110 |
| PowerShell & Linux Command Execution | Command and Scripting Interpreter | T1059.001 |

---

# 📚 Splunk Components Used

## Splunk Security Essentials (SSE)

Used for:

- Detection engineering guidance
- MITRE ATT&CK Mapping
- Security Use Cases
- Detection Validation
- Data Source Verification

---

## Common Information Model (CIM)

Used for:

- Data normalization
- Standardizing Windows and Linux logs
- Cross-platform event correlation
- Consistent field mapping

---

## Splunk Add-on for Microsoft Windows

Used for:

- Windows Event Parsing
- CIM Field Mapping
- Event Normalization
- Windows Security Log Support

---

## Splunk Add-on for Unix & Linux

Used for:

- Linux Authentication Parsing
- SSH Log Parsing
- Linux Event Normalization
- CIM Compatibility

---

## Splunk Add-on for ServiceNow

Used for:

- ServiceNow Connectivity
- Incident Management Workflow
- REST API Integration Testing
- Future Automation Preparation

# 📊 SOC Dashboards

Three operational dashboards were developed in Splunk to provide real-time visibility into the monitored environment.

---

## 1. Security Overview Dashboard

The Security Overview Dashboard provides a high-level summary of security events across the SOC environment.

### Displays

- Total Events
- Events in the Last 24 Hours
- Failed Login Attempts
- Successful Logins
- Top Hosts
- Top Users
- Windows vs Linux Event Distribution

![Security Overview Dashboard](Dashboards/Security_Overview.png)

---

## 2. Threat Detection Dashboard

This dashboard focuses on security detections generated by the custom detection rules.

### Displays

- Failed Login Activity
- Successful Login Activity
- New User Account Creation
- Privilege Escalation Events
- SSH/RDP Brute Force Activity
- PowerShell & Linux Command Execution

![Threat Detection Dashboard](Dashboards/Threat_Detection.png)

---

## 3. MITRE ATT&CK Coverage Dashboard

This dashboard visualizes the mapping between implemented detections and the MITRE ATT&CK Framework.

### Displays

- MITRE ATT&CK Techniques Covered
- Detection Coverage
- Security Monitoring Coverage
- Detection Distribution

![MITRE ATT&CK Dashboard](Dashboards/MITRE_Coverage.png)

---

# 🔗 Correlation Rules

To improve detection accuracy and reduce false positives, three correlation rules were developed. These rules combine multiple security events to identify complex attack patterns that individual alerts might miss.

---

## Correlation Rule 1 – Cross-Platform Account Compromise Detection

### Purpose

Detects multiple failed login attempts followed by a successful login from the same user or host, indicating a possible account compromise.

### Correlated Events

- Multiple Failed Login Attempts
- Successful Login Activity

### MITRE ATT&CK

- **T1110 – Brute Force**
- **T1078 – Valid Accounts**

### Detection Logic

```
Multiple Failed Logins
          │
          ▼
Successful Login
          │
          ▼
Possible Account Compromise
```

![Correlation Rule 1](Correlation-Rules/Screenshots/Correlation_Rule1.png)

---

## Correlation Rule 2 – Suspicious Account Creation and Privilege Assignment

### Purpose

Detects newly created user accounts that are immediately granted elevated privileges.

### Correlated Events

- User Account Creation
- Administrator Group Assignment

### MITRE ATT&CK

- **T1136.001 – Create Account**
- **T1548 – Abuse Elevation Control Mechanism**

### Detection Logic

```
New User Created
        │
        ▼
Administrator Privileges Assigned
        │
        ▼
Potential Persistence / Privilege Escalation
```

![Correlation Rule 2](Correlation-Rules/Screenshots/Correlation_Rule2.png)

---

## Correlation Rule 3 – PowerShell Execution with Network Activity

### Purpose

Detects suspicious PowerShell execution followed by network communication, which may indicate malware execution or command-and-control activity.

### Correlated Events

- PowerShell Execution
- Network Connection Activity

### MITRE ATT&CK

- **T1059.001 – PowerShell**
- **T1071 – Application Layer Protocol**
- **T1105 – Ingress Tool Transfer**

### Detection Logic

```
PowerShell Execution
          │
          ▼
Network Connection
          │
          ▼
Possible Malware Activity
```

![Correlation Rule 3](Correlation-Rules/Screenshots/Correlation_Rule3.png)

---

## Correlation Rule Summary

| Rule | Purpose | MITRE |
|------|---------|--------|
| Cross-Platform Account Compromise | Detect possible compromised accounts | T1110, T1078 |
| Account Creation + Privilege Assignment | Detect privilege escalation | T1136.001, T1548 |
| PowerShell + Network Activity | Detect malware or command execution | T1059.001, T1105, T1071 |

---

# 🎫 ServiceNow Incident Management Integration

ServiceNow was implemented as the Incident Management platform to demonstrate how detected security events can be tracked through a structured incident response workflow.

---

## Activities Performed

- Created a ServiceNow Personal Developer Instance (PDI)
- Created and managed security incidents manually
- Tested the ServiceNow Incident REST API
- Configured the Splunk Add-on for ServiceNow
- Verified REST API communication
- Demonstrated the incident management workflow
- Prepared the environment for future automated incident creation

---

## Splunk Add-on for ServiceNow

The **Splunk Add-on for ServiceNow** was installed and configured to understand the integration workflow between Splunk and ServiceNow.

Configuration included:

- Add-on installation
- Instance connectivity
- REST API validation
- Authentication configuration
- Incident workflow testing

Although incidents were created manually for this project, the environment is ready for future automation.

---

## ServiceNow Incident

![ServiceNow Incident](Screenshots/ServiceNow_Incident.png)

---

## Incident List

![Incident List](Screenshots/ServiceNow_Incident_List.png)

---

## REST API Validation

The ServiceNow Incident API was successfully tested using the REST API Explorer.

Result:

- HTTP Status **201 Created**
- Incident successfully created

![REST API Success](Screenshots/ServiceNow_REST_API_Success.png)

---

# 📂 Repository Structure

```text
SOC-Lab-Using-Splunk-MITRE-ServiceNow/
│
├── README.md
├── LICENSE
├── .gitignore
│
├── Architecture/
│   ├── SOC_Architecture.png
│   └── Tailscale_Topology.png
│
├── Dashboards/
│   ├── Security_Overview.png
│   ├── Threat_Detection.png
│   └── MITRE_Coverage.png
│
├── Detection-Rules/
│   ├── Failed_Login.md
│   ├── Successful_Login.md
│   ├── New_User.md
│   ├── Privilege_Escalation.md
│   ├── SSH_RDP_Brute_Force.md
│   ├── PowerShell_Linux_Command.md
│   └── Screenshots/
│
├── Correlation-Rules/
│   ├── Rule1_Bruteforce.md
│   ├── Rule2_NewUser_Admin.md
│   ├── Rule3_PowerShell.md
│   └── Screenshots/
│
├── MITRE/
├── ServiceNow/
├── Screenshots/
├── Documentation/
└── SPL_Queries/
```

---

# 📸 Project Screenshots

This repository includes screenshots demonstrating the implementation and testing of the SOC lab.

Included screenshots:

- SOC Architecture
- Tailscale Network Topology
- Security Overview Dashboard
- Threat Detection Dashboard
- MITRE ATT&CK Dashboard
- Detection Rules
- Correlation Rules
- ServiceNow Incident Management
- REST API Validation

# 💼 Skills Demonstrated

This project demonstrates practical knowledge and hands-on experience in the following cybersecurity domains:

## SIEM & Log Management

- Splunk Enterprise Administration
- Splunk Universal Forwarder Deployment
- Windows Event Log Analysis
- Linux Authentication Log Analysis
- Centralized Log Collection

---

## Detection Engineering

- Custom SPL Query Development
- Security Alert Creation
- Detection Rule Development
- Correlation Search Development
- Alert Validation and Testing

---

## Threat Detection

- Brute Force Detection
- Account Compromise Detection
- Privilege Escalation Detection
- User Account Monitoring
- PowerShell Activity Monitoring
- SSH/RDP Attack Detection

---

## Security Frameworks

- MITRE ATT&CK Framework
- Splunk Security Essentials (SSE)
- Common Information Model (CIM)

---

## Networking

- Cross-Network Endpoint Monitoring
- Secure Remote Connectivity using Tailscale VPN
- Remote Log Collection

---

## Incident Management

- ServiceNow Personal Developer Instance (PDI)
- Incident Creation
- REST API Testing
- Splunk Add-on for ServiceNow
- Incident Response Workflow

---

# 🎯 Project Outcomes

During this project, we successfully:

- Built a fully functional SOC laboratory environment
- Collected logs from Windows and Linux endpoints
- Monitored systems located on different networks using Tailscale
- Configured Sysmon for enhanced Windows visibility
- Normalized log data using the Common Information Model (CIM)
- Developed six custom detection rules
- Developed three advanced correlation rules
- Mapped detections to the MITRE ATT&CK Framework
- Created interactive security dashboards
- Integrated ServiceNow for incident management demonstrations
- Validated detections through simulated attack scenarios

---

# 📚 Learning Outcomes

Through this project, we gained practical experience in:

- Security Information and Event Management (SIEM)
- Detection Engineering
- Log Collection and Analysis
- Windows Security Monitoring
- Linux Security Monitoring
- MITRE ATT&CK Mapping
- Correlation Rule Development
- Security Dashboard Design
- Incident Response Workflows
- Splunk Enterprise Administration
- ServiceNow Integration
- REST API Testing
- Cross-Network Monitoring
- Threat Detection and Analysis

---

# 🚀 Future Improvements

The project can be further enhanced with the following capabilities:

- Automated Splunk → ServiceNow Incident Creation
- Email Notifications for Critical Alerts
- Integration with SOAR Platforms
- Threat Hunting Dashboards
- Additional Windows and Linux Detection Rules
- Malware Analysis Workflows
- Endpoint Detection & Response (EDR) Integration
- Integration with Microsoft Defender or Wazuh
- Threat Intelligence Feed Integration
- Automated Incident Enrichment

---

# 🤝 Collaboration

This project was designed, implemented, tested, and documented collaboratively by:

- **SAHAL P T**
- **ABU FAHIZ N**

The implementation involved planning, deployment, testing, troubleshooting, and documentation across all stages of the SOC lifecycle.

---

# ⭐ Acknowledgement

This project was developed as a collaborative learning initiative to gain practical, hands-on experience with modern Security Operations Center (SOC) technologies and workflows.

By implementing a complete SOC environment using Splunk Enterprise, MITRE ATT&CK, Sysmon, Tailscale, and ServiceNow, we developed practical skills in SIEM administration, detection engineering, threat monitoring, incident management, and security operations.

The project reflects our understanding of enterprise SOC concepts and our ability to build and validate a security monitoring environment using industry-standard cybersecurity tools.

---

# 📄 License

This project is licensed under the **MIT License**.

See the `LICENSE` file for more information.

---

# ⭐ Support

If you found this project useful:

- ⭐ Star this repository
- 🍴 Fork the repository
- 🛡️ Share feedback and suggestions
- 🤝 Connect with us on LinkedIn

---

## 📌 Project Summary

| Category | Details |
|----------|---------|
| SIEM Platform | Splunk Enterprise |
| Operating Systems | Windows & Linux |
| Log Collection | Splunk Universal Forwarder |
| Windows Monitoring | Sysmon |
| Networking | Tailscale VPN |
| Detection Rules | 6 |
| Correlation Rules | 3 |
| MITRE ATT&CK Mapping | ✅ |
| Dashboards | 3 |
| ServiceNow Integration | ✅ |
| REST API Validation | ✅ |
| Detection Testing | Completed |
| Repository Documentation | Comprehensive |

---

> **This project demonstrates the implementation of a Security Operations Center (SOC) capable of collecting, analyzing, detecting, correlating, and managing security events across Windows and Linux environments using industry-standard cybersecurity tools and best practices.**