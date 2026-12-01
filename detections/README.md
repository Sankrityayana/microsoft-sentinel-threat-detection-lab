# Detection Engineering Library

## Overview

This directory contains the three scheduled analytics detection rules implemented in the Microsoft Sentinel Threat Detection and Incident Investigation Lab.

The detections use Windows Security telemetry collected from the monitored Windows Server virtual machine.

## Detection Index

| ID | Detection | Event ID | Severity | MITRE ATT&CK |
|---|---|---:|---:|---|
| DET-01 | Multiple Failed Logons | 4625 | Medium | Credential Access — T1110.001 |
| DET-02 | Suspicious PowerShell Activity | 4104 | Medium | Execution — T1059.001 |
| DET-03 | Suspicious Local Group Enumeration | 4799 | Medium | Discovery — T1069.001 |

## Detection Documentation

| Document | Description |
|---|---|
| [Multiple Failed Logons](multiple-failed-logons.md) | Detect repeated failed Windows authentication attempts |
| [Suspicious PowerShell Activity](suspicious-powershell-activity.md) | Detect selected suspicious PowerShell script-block indicators |
| [Suspicious Local Group Enumeration](suspicious-local-group-enumeration.md) | Detect PowerShell enumeration of selected privileged local groups |

## Common Configuration

The scheduled rules use a five-minute execution frequency in the recorded configuration. DET-01 now uses a rolling five-minute query over a 15-minute evaluation horizon. The user reported saving the revised query and 15-minute lookup setting in Sentinel on 2026-12-01; the Active rules page subsequently showed DET-01 Enabled and updated on 2026-12-01. The exact persisted lookup value and successful rule execution still require verification. DET-02's revised multiline extraction and multi-indicator query must also be copied into the live Sentinel analytics rule and validated there; that portal update has not been confirmed.
- Alert threshold: Greater than zero
- Event grouping: Group all events into a single alert
- Incident creation: Enabled
- Severity: Medium

## Validation

Each detection generated an alert and an associated Sentinel incident during controlled lab testing. Current workflow statuses:

- CASE-14 — Closed; alert Resolved. Historical analyst notes record seven failed logons, while the original raw event records are currently unavailable for independent verification.
- CASE-28 — Closed.
- CASE-29 — Closed.

The corresponding incident investigations are documented separately in the `investigations/` directory.

## Important

DET-01's fixed-bin weakness was reproduced with synthetic events and corrected in the repository query using a rolling five-minute window. The real 90-day Event ID 4625 search returned no qualifying five-event cluster. The available ingestion-delay sample contained only two events, so it is insufficient to establish a stable delay baseline. The rule remains Enabled after the portal save. On 2026-12-01, the revised rolling-window KQL returned one qualifying result for five controlled Event ID 4625 records ingested within 8.042 seconds. This validates the query against live telemetry, not scheduled-rule execution or alert generation. Successful scheduled execution, alert/incident generation, query performance and repeat-alert suppression still require live verification.

These detections demonstrate basic SIEM detection engineering. They are not production-ready rules and require tuning, broader testing and false-positive evaluation before deployment in an enterprise environment.
