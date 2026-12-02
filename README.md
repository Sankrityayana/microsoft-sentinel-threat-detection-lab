# Microsoft Sentinel SOC Detection & Investigation Lab

A hands-on, single-endpoint Security Operations (SOC) lab built with Microsoft Sentinel, Azure Log Analytics, Windows Security telemetry and Kusto Query Language (KQL).

The project follows a practical SOC workflow:

**Collect telemetry → hunt with KQL → detect suspicious patterns → triage alerts → investigate events → correlate evidence → document an analyst decision.**

This is an educational lab, not a production SOC or a claim of real-world compromise detection.

## Current project state

- Azure-hosted Windows Server 2022 endpoint.
- Azure Monitor Agent (AMA) and a Data Collection Rule (DCR).
- Log Analytics workspace connected to Microsoft Sentinel.
- Windows Security events and PowerShell Script Block Logging (Event ID 4104) ingested into `SecurityEvent`.
- Eight documented KQL hunting queries.
- Three scheduled analytics detection rules.
- Six Sentinel case records documented from controlled lab activity.

**Validation is not complete.** Query results, historical alerts, scheduled-rule execution and incident creation are different levels of evidence. The project records those separately.

## SOC capabilities practised

| SOC activity | Work in this lab |
|---|---|
| Telemetry validation | Confirm Windows events reach Log Analytics |
| Threat hunting | Search authentication, process, PowerShell, group, privilege and task activity with KQL |
| Detection engineering | Build and tune three scheduled analytics rules |
| Alert triage | Review alert context, severity, entities and related events |
| Investigation | Retrieve underlying records and build timelines |
| Event correlation | Compare Event IDs and timestamps across Windows telemetry |
| Analyst disposition | Distinguish expected test activity from suspicious or unproven activity |
| Evidence handling | Record EventRecordIds, timestamps, screenshots and evidence gaps |

## Architecture

```mermaid
flowchart TD
  A["Windows Server 2022 lab endpoint"] --> B["Windows Security + PowerShell logs"]
  B --> C["Azure Monitor Agent"]
  D["Data Collection Rule"] -. "collection configuration" .-> C
  C --> E["Azure Log Analytics workspace"]
  E --> F["Microsoft Sentinel"]
  F --> G["KQL threat hunting"]
  F --> H["Scheduled analytics rules"]
  H --> I["Alerts and incidents"]
  I --> J["Triage, investigation and disposition"]
```

See [architecture](docs/architecture.md), [data collection](docs/data-collection-and-ingestion.md) and [deployment notes](docs/deployment-guide.md).

## Detection rules

| ID | Detection | Signal | Current evidence / outstanding validation |
|---|---|---|---|
| DET-01 | Multiple Failed Logons | At least five Event ID 4625 failures for the same computer/account in a rolling five-minute window | Revised KQL returned one qualifying five-event cluster from the 1 Dec 2026 controlled test. Scheduled-rule alert generation from that test remains unverified. |
| DET-02 | Suspicious PowerShell Activity | Selected indicators in Event ID 4104 script-block text | Controlled Base64-decoding activity matched `FromBase64String`; revised repository KQL still needs syncing to and validation in the live rule. |
| DET-03 | Suspicious Local Group Enumeration | PowerShell-associated Event ID 4799 for selected local groups | CASE-29/30/31 contain event-level 4104/4799 correlations. Entity mappings and actual incident-grouping behaviour remain unverified. |

Detection details and current KQL are in [detections](detections/README.md).

## KQL threat-hunting library

Eight exploratory queries are documented. They are hunting/investigation queries—not eight production detections.

| ID | Investigation focus | Windows event |
|---|---|---:|
| KQL-01 | Process creation and parent/child context | 4688 |
| KQL-02 | Failed logons | 4625 |
| KQL-03 | PowerShell script-block activity | 4104 |
| KQL-04 | Account and group enumeration | 4798, 4799 |
| KQL-05 | Privileged local-group enumeration | 4799 |
| KQL-06 | Successful logons | 4624 |
| KQL-07 | Sensitive privilege use | 4673 |
| KQL-08 | Scheduled-task modification | 4702 |

Open the [KQL library](kql/README.md).

## Investigation records

| Case | Focus | Evidence boundary |
|---|---|---|
| CASE-14 | Multiple failed logons | Historical alert notes record seven controlled failures; original raw events are no longer available. |
| CASE-28 | Suspicious PowerShell | Controlled Event ID 4104 Base64-decoding activity; alert-level classification/determination must not be confused with case summary metadata. |
| CASE-29 | Local group enumeration | Two Event ID 4799 records correlated with the matching 4104 test script block. |
| CASE-30 | Local group enumeration | Two Event ID 4799 records correlated with 4104; separate command output was supplied. |
| CASE-31 | Local group enumeration | Two Event ID 4799 records correlated with 4104; Azure Run Command context is time-correlated, not definitive script linkage. |
| CASE-32 | Local group enumeration | Case closure recorded; underlying event-level evidence is incomplete in the available report. |

These are controlled lab investigations. An alert is a lead, not proof of compromise. See [investigations](investigations/README.md).

## Repository guide

- [Project brief](docs/project-brief.md) — scope, implementation and interview summary.
- [Architecture](docs/architecture.md) — telemetry and analysis flow.
- [Detection engineering](docs/detection-engineering.md) — rule logic and validation boundaries.
- [Investigation methodology](docs/investigation-methodology.md) — repeatable analyst workflow.
- [Validation matrix](docs/validation-matrix.md) — what is proven, partial or pending.
- [KQL hunting library](kql/README.md) — eight hunting queries.
- [Detection library](detections/README.md) — three analytics detections.
- [Case reports](investigations/README.md) — six investigation records.
- [Evidence register](evidence/README.md) — evidence handling and screenshot references.
- [Limitations and next work](docs/limitations-and-future-work.md).

## Current technical priorities

1. **DET-01:** verify the saved query, schedule and lookup settings; establish whether the controlled five-event test generated a scheduled alert and incident.
2. **DET-02:** synchronize the revised repository query to the live Sentinel rule and validate its alert behaviour.
3. **DET-03:** verify entity mappings and test the configured related-alert grouping behaviour.
4. Expand hands-on SOC investigations using the telemetry already collected.
5. Tune detections and record false-positive/coverage limitations.

Documentation supports this work; it is not a substitute for live validation.

## Scope and security

- One Windows Server lab endpoint; not enterprise-wide coverage.
- No automated containment or SOAR response is implemented.
- No production false-positive rate or detection efficacy benchmark has been measured.
- Public records use generalized identifiers. The user confirms the committed screenshots are sanitized.
- Never publish credentials, tokens, subscription/workspace identifiers or unredacted personal information.
- Run tests only on systems you own or are explicitly authorized to assess.

**Project classification:** Cybersecurity · SOC Operations · SIEM · Threat Hunting · Detection Engineering · Incident Investigation.
