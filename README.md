
# Microsoft Sentinel Threat Detection & Incident Investigation Lab

<p align="center"><strong>A hands-on Security Operations (SOC) learning project</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/Microsoft%20Sentinel-SIEM-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white" alt="Microsoft Sentinel">
  <img src="https://img.shields.io/badge/Azure-Cloud%20Security-0078D4?style=for-the-badge&logo=microsoftazure&logoColor=white" alt="Azure">
  <img src="https://img.shields.io/badge/KQL-Threat%20Hunting-512BD4?style=for-the-badge" alt="KQL">
  <img src="https://img.shields.io/badge/Windows-Security%20Telemetry-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Windows">
</p>

## Start here

**In one sentence:** This project collects Windows security logs in Microsoft Sentinel, searches those logs for suspicious behaviour, creates alerts from selected patterns, and documents how an analyst investigates those alerts.

- **New to cybersecurity?** Start with [What this project does](docs/project-brief.md) and the [glossary](docs/glossary.md).
- **Recruiters and hiring teams:** Read the [one-page project brief](docs/project-brief.md), then the [technical walkthrough](docs/technical-walkthrough.md).
- **SOC analysts and engineers:** Review the [detection library](detections/README.md), [KQL library](kql/README.md), [validation matrix](docs/validation-matrix.md) and [case reports](investigations/README.md).
- **Want to reproduce the lab?** Follow the [environment prerequisites](docs/environment-and-prerequisites.md), [deployment guide](docs/deployment-guide.md) and [data collection guide](docs/data-collection-and-ingestion.md).

> **Project status:** A working, controlled, single-Windows-endpoint SIEM lab with three scheduled analytics detections, eight exploratory KQL hunting queries and six documented case records. Some end-to-end rule checks and evidence captures remain open. This is a learning project, not a production SOC service.

## Why this project exists

Security teams receive large volumes of endpoint and identity events. An analyst needs to collect those events centrally, search for patterns that may matter, investigate alerts and decide what the available evidence actually supports.

This lab demonstrates that workflow using Microsoft Azure and Microsoft Sentinel. It focuses on practical SOC tasks rather than claiming to detect every attack.

## What happens in the lab?

```mermaid
flowchart TD
    A["Windows Server lab endpoint"] --> B["Windows Security and PowerShell logs"]
    B --> C["Azure Monitor Agent"]
    D["Data Collection Rule"] -. "defines what to collect and where to send it" .-> C
    C --> E["Azure Log Analytics workspace"]
    E --> F["Microsoft Sentinel"]
    F --> G["KQL threat hunting"]
    F --> H["Scheduled analytics detections"]
    H --> I["Alerts and incidents"]
    I --> J["Analyst investigation and disposition"]
```

In plain language:

1. Windows records security-relevant activity, such as logons, process creation and PowerShell script execution.
2. Azure Monitor Agent forwards configured events to the Log Analytics workspace. A Data Collection Rule controls the collection scope and destination.
3. Microsoft Sentinel uses the workspace data for threat hunting and scheduled detection rules.
4. A matching rule can create an alert and, where configured, an incident.
5. The analyst reviews the alert, checks the underlying events and related context, records a disposition and closes or escalates the case.

See [System Architecture](docs/architecture.md) for the technical view.

## What was built

### Platform and telemetry

- Azure-hosted Windows Server 2022 lab endpoint.
- Azure Log Analytics workspace with Microsoft Sentinel enabled.
- Azure Monitor Agent and Data Collection Rule.
- Windows Security event collection.
- PowerShell Script Block Logging (Event ID 4104).
- Centralized event analysis in the SecurityEvent table.

### Eight KQL hunting queries

| ID | What it helps examine | Windows event |
|---|---|---:|
| KQL-01 | Process creation and parent/child process context | 4688 |
| KQL-02 | Failed logon activity | 4625 |
| KQL-03 | PowerShell script-block activity | 4104 |
| KQL-04 | Local account and group enumeration | 4798, 4799 |
| KQL-05 | Privileged local-group enumeration | 4799 |
| KQL-06 | Successful logons | 4624 |
| KQL-07 | Sensitive privilege use | 4673 |
| KQL-08 | Scheduled-task modification | 4702 |

These are **hunting and investigation queries**, not eight independently validated production detections. See the [KQL library](kql/README.md).

### Three scheduled analytics detections

| ID | Detection | Signal | Current validation summary |
|---|---|---|---|
| DET-01 | Multiple Failed Logons | Five or more Event ID 4625 failures within a five-minute rolling window | Revised query returned the expected five-event cluster from controlled ingested telemetry. Successful scheduled-rule alert generation from that test remains pending. |
| DET-02 | Suspicious PowerShell Activity | Selected indicators in Event ID 4104 script-block text | Controlled Base64-decoding test matched. Revised repository query still needs synchronization and validation in the live rule. |
| DET-03 | Suspicious Local Group Enumeration | PowerShell-associated Event ID 4799 for selected local groups | Repeated controlled cases have event-level evidence in CASE-29, CASE-30 and CASE-31. Entity mapping and the newly configured incident-grouping behaviour still need validation. |

All three rules have been enabled in the lab. The validation status above intentionally distinguishes query-level evidence from successful scheduled-rule execution and incident behaviour. Read the [detection documentation](detections/README.md) and [validation matrix](docs/validation-matrix.md).

### Six documented case records

| Case | Detection | What the public record supports |
|---|---|---|
| CASE-14 | DET-01 | Historical alert notes record seven controlled failed logons; original raw events are no longer available. |
| CASE-28 | DET-02 | Controlled PowerShell Base64-decoding activity matched Event ID 4104 indicators. |
| CASE-29 | DET-03 | Script-block and two local-group enumeration events strongly corroborate a controlled test. |
| CASE-30 | DET-03 | Script-block and two enumeration events corroborate a controlled test; alert disposition was recorded. |
| CASE-31 | DET-03 | Script-block and two enumeration events corroborate the test; Azure Run Command context is time-correlated but does not prove exact script linkage. |
| CASE-32 | DET-03 | Case closure is recorded; underlying event-level evidence and alert-level classification are incomplete. |

The cases are **controlled lab investigations**, not confirmed real-world attacks or compromises. Case status, alert status, classification and determination are separate fields. See the [investigation index](investigations/README.md).

## Technology used

| Technology | Purpose |
|---|---|
| Microsoft Azure | Hosts the lab infrastructure |
| Microsoft Sentinel | SIEM platform for analytics, alerts and incidents |
| Azure Log Analytics | Central log workspace and KQL query engine |
| Azure Monitor Agent | Collects endpoint telemetry |
| Data Collection Rules | Define which events are collected and their destination |
| Windows Server 2022 | Monitored lab endpoint |
| Windows Security Event Log | Records authentication and system security activity |
| PowerShell | Controlled test activity and script-block telemetry |
| Kusto Query Language (KQL) | Searches, filters, correlates and summarizes events |
| MITRE ATT&CK | Describes the adversary behaviour a detection is intended to identify |
| Git and GitHub | Version control and project documentation |

## What this demonstrates

- Building and documenting a cloud-hosted SIEM lab.
- Collecting and validating Windows security telemetry.
- Writing KQL for threat hunting and detection.
- Understanding the difference between a query result, an alert and an incident.
- Correlating Windows events and PowerShell script-block records.
- Testing detections with controlled benign activity.
- Investigating alerts and recording evidence-based conclusions.
- Identifying false-positive sources and explaining technical limitations.

## Security and privacy

Public documentation uses the generic endpoint name SOC-WIN-01. Personal account names, original host labels and cloud resource identifiers are intentionally excluded. Never publish credentials, access tokens, subscription IDs, workspace IDs or unredacted portal screenshots.

The lab VM was documented as having no directly assigned public IP and no custom inbound NSG allow rules in the reviewed configuration. Infrastructure state can change; consult the dated validation notes rather than assuming the current Azure state.

## Known limitations

- One Windows Server endpoint; no multi-endpoint enterprise coverage.
- Three scheduled detections and a limited set of controlled positive tests.
- DET-01's query-level validation is stronger than its current scheduled-rule validation.
- DET-02's revised repository query has not yet been synchronized to the live rule.
- DET-03's entity mapping and incident grouping behaviour remain to be tested.
- CASE-14's original raw event records are unavailable; CASE-32 lacks event-level evidence in the report.
- The repository contains 22 screenshot files. The user confirms that the committed images are sanitized/generalized; visual review has been completed for selected renderable screenshots, while several high-resolution images could not be independently previewed through the current review connection. A full repository-history secret scan has not been completed.
- No automated containment, remediation or SOAR workflow is implemented.
- No production false-positive rate, detection efficacy benchmark or service-level objective has been measured.

These are explicit project boundaries, not hidden claims. See [Limitations and Future Work](docs/limitations-and-future-work.md) and the [Project Audit Report](docs/project-audit-report.md).

## Repository map

| Location | Audience / purpose |
|---|---|
| [docs/project-brief.md](docs/project-brief.md) | Recruiter-friendly explanation and project facts |
| [docs/glossary.md](docs/glossary.md) | Beginner-friendly cybersecurity and Azure terms |
| [docs/technical-walkthrough.md](docs/technical-walkthrough.md) | End-to-end explanation and interview guide |
| [docs/](docs/README.md) | Architecture, setup, methodology, audit and limitations |
| [kql/](kql/README.md) | Eight hunting queries with explanations |
| [detections/](detections/README.md) | Three scheduled analytics detections |
| [investigations/](investigations/README.md) | Six case reports |
| [evidence/](evidence/README.md) | Evidence register and screenshot standards |

## Reproduction path

1. Read [Environment and Prerequisites](docs/environment-and-prerequisites.md).
2. Follow the [Azure Deployment Guide](docs/deployment-guide.md).
3. Configure collection using [Data Collection and Ingestion](docs/data-collection-and-ingestion.md).
4. Run and understand the [KQL hunting queries](kql/README.md).
5. Review the [detection engineering guide](docs/detection-engineering.md).
6. Perform only safe, controlled tests in an isolated lab.
7. Compare results with the [validation matrix](docs/validation-matrix.md).
8. Document findings using the [investigation methodology](docs/investigation-methodology.md).

Do not run test commands on systems you do not own or have explicit authorization to assess.

## Project classification

**Category:** Cybersecurity · Security Operations · SIEM · Threat Hunting · Detection Engineering  
**Environment:** Microsoft Azure · Microsoft Sentinel · Windows Server 2022  
**Scope:** Single-endpoint educational and portfolio lab  
**Repository:** [Sankrityayana/microsoft-sentinel-threat-detection-lab](https://github.com/Sankrityayana/microsoft-sentinel-threat-detection-lab)

---

*This repository records a hands-on implementation and controlled security tests. Conclusions are limited to the evidence documented here.*
