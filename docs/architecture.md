# Lab Architecture & Telemetry Flow

## Purpose

The environment provides a controlled endpoint telemetry source for Microsoft Sentinel threat hunting, scheduled detection and incident investigation exercises.

## Components

| Component | Role |
|---|---|
| Azure | Hosts the lab infrastructure |
| Windows Server 2022 VM | Generates endpoint and security telemetry |
| Windows Security Event Log | Records authentication, process and security events |
| PowerShell Operational log | Supplies Script Block Logging, including Event ID 4104 |
| Azure Monitor Agent (AMA) | Collects configured event channels |
| Data Collection Rule (DCR) | Defines collection configuration and destination |
| Log Analytics workspace | Stores the collected records for query |
| Microsoft Sentinel | Provides analytics rules, alerts, incidents and investigation |
| KQL | Supports hunting, extraction, aggregation and correlation |

## Logical data path

```mermaid
flowchart TD
  VM["Windows Server 2022 lab endpoint"]
  SEC["Windows Security events"]
  PS["PowerShell Operational events (4104)"]
  AMA["Azure Monitor Agent"]
  DCR["Data Collection Rule"]
  LAW["Log Analytics workspace / SecurityEvent"]
  SENT["Microsoft Sentinel"]
  HUNT["KQL hunting"]
  DET["Scheduled analytics rules"]
  ALERT["Alerts and incidents"]
  SOC["Triage, investigation, disposition"]

  VM --> SEC
  VM --> PS
  SEC --> AMA
  PS --> AMA
  DCR -. "configures collection and destination" .-> AMA
  AMA --> LAW
  LAW --> SENT
  SENT --> HUNT
  SENT --> DET
  DET --> ALERT
  ALERT --> SOC
```

This is a logical telemetry and workflow diagram, not a detailed network topology. The DCR configures collection; it is not a separate forwarding hop.

## Event sources and investigation focus

| Windows Event ID | Activity | Used in |
|---:|---|---|
| 4624 | Successful logon | KQL-06 and correlation |
| 4625 | Failed logon | DET-01, KQL-02, CASE-14 |
| 4688 | Process creation | KQL-01 |
| 4104 | PowerShell script-block logging | DET-02, KQL-03, CASE-28/29/30/31 |
| 4673 | Sensitive privilege use | KQL-07 |
| 4798 | Local group membership enumeration | KQL-04 |
| 4799 | Security-enabled local group enumeration | DET-03, KQL-04/05 |
| 4702 | Scheduled-task update | KQL-08 |

Events are queried in the `SecurityEvent` table in the documented lab configuration. Actual field population varies by event type and collection configuration.

## SOC processing flow

1. Validate the source event exists on the endpoint.
2. Confirm the event is ingested into Log Analytics.
3. Run a focused KQL query and inspect the raw record.
4. Compare the query logic with the scheduled analytics rule.
5. Confirm whether the rule executed and whether it generated an alert.
6. Confirm whether an incident was created or an alert was grouped into an existing incident.
7. Investigate related telemetry and document the analyst disposition.

A successful KQL query does not, by itself, prove scheduled-rule execution. An alert does not, by itself, prove an incident was created. These validation stages are tracked separately.

## Environment boundaries

- One Windows Server 2022 lab endpoint.
- Azure-hosted collection and analysis components.
- Windows Security and PowerShell telemetry.
- No claim of multi-endpoint enterprise coverage.
- No automated containment or SOAR response.
- Resource names and identifying values are intentionally generalized in public documentation.

See [data collection and ingestion](data-collection-and-ingestion.md), [detection engineering](detection-engineering.md) and [validation matrix](validation-matrix.md).
