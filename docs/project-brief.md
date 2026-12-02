# Project Brief — Microsoft Sentinel SOC Detection & Investigation Lab

## Objective

Build and operate a controlled SIEM environment that provides practical experience in the core SOC workflow: collecting endpoint telemetry, hunting for suspicious activity, engineering detections, triaging alerts, investigating underlying events and recording evidence-based conclusions.

## Environment

- Azure-hosted Windows Server 2022 lab endpoint.
- Azure Log Analytics workspace with Microsoft Sentinel enabled.
- Azure Monitor Agent (AMA) and Data Collection Rule (DCR).
- Windows Security telemetry and PowerShell Script Block Logging (Event ID 4104).
- Central event analysis in the `SecurityEvent` table using KQL.

## SOC workflow

1. Generate authorized, controlled activity on the lab endpoint.
2. Confirm Windows records the activity.
3. Verify the expected event reaches Log Analytics.
4. Use KQL to examine the event and its context.
5. Evaluate whether the activity should be detected.
6. Review the scheduled analytics rule, alert and incident separately.
7. Correlate related records and build a timeline.
8. Assess what the evidence supports, what remains uncertain and what action an analyst should recommend.
9. Record the investigation and disposition.

## Implemented work

- Eight KQL hunting queries covering process execution, failed and successful logons, PowerShell, account/group enumeration, sensitive privilege use and scheduled-task modification.
- Three scheduled analytics detections:
  - DET-01 — Multiple Failed Logons (Event ID 4625).
  - DET-02 — Suspicious PowerShell Activity (Event ID 4104).
  - DET-03 — Suspicious Local Group Enumeration (Event ID 4799).
- Six documented Sentinel case records: CASE-14 and CASE-28 through CASE-32.
- Controlled tests and event-level correlations for selected detection scenarios.

## Evidence-backed results and boundaries

| Area | What is established | What is not yet established |
|---|---|---|
| Telemetry | Windows Security and PowerShell events have been ingested and queried in Log Analytics. | Continuous reliability or multi-endpoint coverage. |
| KQL hunting | Eight exploratory queries have been executed and documented. | That every query is a production detection or has exhaustive coverage. |
| DET-01 | Revised rolling-window KQL returned one result containing five controlled Event ID 4625 records from 1 Dec 2026. | That the scheduled rule generated an alert/incident from this new test; exact persisted lookup setting and performance remain to be confirmed. |
| DET-02 | Controlled benign Base64 decoding appeared in Event ID 4104 and matched `FromBase64String`; two controlled records were returned in a 30-day query. | That the revised repository query has been synchronized to and validated by the live scheduled rule. |
| DET-03 | CASE-29/30/31 contain paired Event ID 4799 records correlated with matching Event ID 4104 test script blocks. | Entity mapping and actual configured incident-grouping behaviour. |
| Case records | Six cases have documentation; evidence strength varies by case. | That every case retains complete raw telemetry or independently proves all workflow metadata. |

CASE-14's historical seven-failure count comes from alert notes; its original raw events are unavailable. CASE-32 has case-closure evidence but incomplete event-level evidence. CASE-31's Azure Run Command record is temporally associated but does not prove exact script linkage.

## Skills practised

- Microsoft Sentinel and Azure Log Analytics operations.
- AMA/DCR telemetry collection concepts and validation.
- KQL filtering, extraction, aggregation, joins and event correlation.
- Scheduled analytics rule configuration and validation.
- Windows authentication and PowerShell telemetry analysis.
- Alert triage and incident investigation.
- Timeline construction and evidence assessment.
- Classification, determination and case status distinctions.
- Detection limitations and false-positive reasoning.

## Scope

This is a single-endpoint educational lab. It is not a production SOC, managed detection service, enterprise deployment or proof of a real compromise. No automated containment/SOAR workflow or measured production detection metrics are claimed.

## Interview summary

“I built a Microsoft Sentinel lab that collects Windows endpoint telemetry through Azure Monitor Agent and a Data Collection Rule, stores it in Log Analytics, and uses KQL for threat hunting and scheduled detections. I performed controlled tests, examined the underlying Windows events, correlated PowerShell and security telemetry, and documented incident findings. I also tracked the difference between a query match, a scheduled alert and an incident, including validation gaps rather than overstating results.”

## Explore

- [Architecture](architecture.md)
- [Detection engineering](detection-engineering.md)
- [Investigation methodology](investigation-methodology.md)
- [Validation matrix](validation-matrix.md)
- [KQL hunting library](../kql/README.md)
- [Detection rules](../detections/README.md)
- [Investigation cases](../investigations/README.md)
