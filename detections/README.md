# Scheduled Detection Rules

This directory documents the three Microsoft Sentinel scheduled analytics rules in the lab. Each rule is written in KQL and targets a specific Windows event pattern.

## Detection catalogue

| ID | Rule | Event | Intended behaviour | ATT&CK mapping |
|---|---|---:|---|---|
| DET-01 | [Multiple Failed Logons](multiple-failed-logons.md) | 4625 | Identify at least five failures for the same computer/account within a rolling five-minute window | Credential Access — T1110.001 |
| DET-02 | [Suspicious PowerShell Activity](suspicious-powershell-activity.md) | 4104 | Identify selected script-block indicators | Execution — T1059.001 |
| DET-03 | [Suspicious Local Group Enumeration](suspicious-local-group-enumeration.md) | 4799 | Identify PowerShell enumeration of selected local groups | Discovery — T1069.001 |

## Operational rule lifecycle

For each detection, validate each stage independently:

1. The source event is generated on the endpoint.
2. The event is ingested into Log Analytics.
3. The KQL query returns the expected event(s).
4. The saved scheduled rule contains the intended query and schedule.
5. The scheduled rule executes and creates an alert.
6. The alert creates or joins an incident according to the configured settings.
7. An analyst investigates and records a supported disposition.

A successful query does not prove stages 4–6. Case closure does not prove that all detection logic is complete.

## Current validation state

- **DET-01:** rolling-window query returned the five-event controlled cluster from 1 Dec 2026. Rule Enabled and modified that day. Scheduled alert/incident generation from that new test, exact persisted lookup value, performance and repeat-alert suppression remain pending.
- **DET-02:** benign Base64-decoding test matched Event ID 4104 `FromBase64String`; two controlled records were returned in a 30-day query. Revised repository query still needs to be synchronized to the live rule and validated.
- **DET-03:** CASE-29/30/31 have event-level 4104/4799 correlations. Five-hour related-alert grouping and all-entities-match settings were saved/reopened, but entity mappings and actual grouping behaviour remain unverified.

## Case records

- CASE-14 — historical failed-logon alert, closed/resolved; original raw events unavailable.
- CASE-28 — controlled PowerShell script-block activity, closed.
- CASE-29 and CASE-30 — controlled local-group enumeration with event-level correlation, closed.
- CASE-31 — event-level correlation plus time-correlated Azure Run Command context, closed; exact linkage not proven.
- CASE-32 — closed case record with incomplete event-level evidence.

## Engineering cautions

These rules are learning exercises, not production-ready detections. Failed logons, Base64 decoding and local group enumeration can all occur during legitimate administration. Tune with environment context, test false positives, measure query cost and validate repeat-alert behaviour before any production use.
