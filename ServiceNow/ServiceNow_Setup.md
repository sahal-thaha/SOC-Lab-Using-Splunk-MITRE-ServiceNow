# ServiceNow Integration Setup

## Overview

This document describes how ServiceNow was integrated into the SOC lab to demonstrate incident management capabilities. A ServiceNow Personal Developer Instance (PDI) was used to create and manage security incidents while validating REST API connectivity with Splunk.

---

# Objectives

- Understand the ServiceNow incident management workflow
- Create a ServiceNow Personal Developer Instance (PDI)
- Test the Incident REST API
- Configure the Splunk Add-on for ServiceNow
- Demonstrate incident management within the SOC environment

---

# Environment

| Component | Details |
|----------|---------|
| Platform | ServiceNow Personal Developer Instance (PDI) |
| Integration | Splunk Add-on for ServiceNow |
| Authentication | Basic Authentication |
| API | ServiceNow Table API |

---

# Steps Performed

## 1. Created a ServiceNow Personal Developer Instance

- Registered for a free ServiceNow Developer account.
- Created a Personal Developer Instance (PDI).
- Verified access to the instance.

---

## 2. Created Security Incidents

Manual security incidents were created to understand the incident lifecycle and validate the integration workflow.

### Screenshot

![ServiceNow Incident](../Screenshots/ServiceNow_Incident.png)

---

## 3. Verified Incident List

Confirmed that incidents were successfully stored and visible in the ServiceNow Incident table.

### Screenshot

![Incident List](../Screenshots/ServiceNow_Incident_List.png)

---

## 4. Tested the REST API

The ServiceNow REST API Explorer was used to test incident creation.

### Validation

- HTTP Method: POST
- Status Code: **201 Created**
- Result: Incident successfully created

### Screenshot

![REST API Success](../Screenshots/ServiceNow_REST_API_Success.png)

---

## 5. Splunk Add-on for ServiceNow

The Splunk Add-on for ServiceNow was installed and configured to understand the integration workflow.

The add-on was used to:

- Study the integration process
- Configure ServiceNow connectivity
- Validate authentication
- Prepare the environment for future automation

---

# Integration Workflow

```text
Splunk Detection
        │
        ▼
Security Alert
        │
        ▼
Incident Creation
        │
        ▼
ServiceNow Incident
        │
        ▼
Incident Investigation
        │
        ▼
Incident Resolution
```

---

# Outcome

The ServiceNow environment was successfully configured and validated.

The following activities were completed:

- Created a Personal Developer Instance
- Tested the REST API
- Created security incidents
- Verified incident management workflow
- Configured the Splunk Add-on for ServiceNow

Although incidents were created manually during this project, the environment is prepared for future automated incident creation from Splunk alerts.

---

# Skills Demonstrated

- ServiceNow Administration
- Incident Management
- REST API Testing
- Splunk Integration
- Splunk Add-on Configuration
- Security Operations Workflow