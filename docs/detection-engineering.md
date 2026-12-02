
# Detection Engineering

## 1. Overview

This document describes the scheduled analytics detections implemented in the Microsoft Sentinel Threat Detection and Incident Investigation Lab.

Three detection rules were created to identify selected Windows security activities.

| Detection ID | Detection Name | Windows Event ID | Severity |
|---|---|---:|---|
| DET-01 | Multiple Failed Logons | 4625 | Medium |
| DET-02 | Suspicious PowerShell Activity | 4104 | Medium |
| DET-03 | Suspicious Local Group Enumeration | 4799 | Medium |

All three detections use KQL and scheduled analytics rules.

## 2. Detection 01 — Multiple Failed Logons

### Objective

Identify repeated failed Windows logon attempts against the same account and computer within a five-minute window.

### Detection logic

- Event ID: 4625
- Threshold: At least 5 failed attempts
- Time window: 5 minutes
- Severity: Medium
- MITRE tactic: Credential Access
- Relevant MITRE technique: T1110.001 — Password Guessing

### KQL

```kusto
let DetectionWindow = 5m;
let EvaluationHorizon = 15m;
let LatestEligibleWindowEnd = 10m;
let Events =
    SecurityEvent
    | where TimeGenerated >= ago(EvaluationHorizon)
    | where EventID == 4625
    | project TimeGenerated, Computer, TargetAccount = Account, EventRecordId;
Events
| project WindowStart = TimeGenerated, Computer, TargetAccount
| join kind=inner (
    Events
    | project EventTime = TimeGenerated, Computer, TargetAccount, EventRecordId
) on Computer, TargetAccount
| where EventTime >= WindowStart and EventTime < WindowStart + DetectionWindow
| summarize FailedAttempts = count(), WindowEnd = max(EventTime), EventRecordIds = make_set(EventRecordId, 20)
    by WindowStart, Computer, TargetAccount
| where FailedAttempts >= 5
| where WindowEnd >= ago(LatestEligibleWindowEnd)
| summarize arg_min(WindowStart, *) by Computer, TargetAccount
| project Computer, TargetAccount, FailedAttempts, WindowStart, WindowEnd, EventRecordIds
```

### Scheduled rule configuration

- Run frequency: Every 5 minutes
- Lookup period: 15 minutes (user-reported save on 2026-12-01; exact persisted value still requires portal confirmation)
- Alert threshold: Greater than 0
- Event grouping: Group all events into a single alert
- Incident creation: Enabled

### Controlled test

Multiple failed authentication attempts were generated using an invalid password against the local IPC$ administrative share.

The resulting events were inspected in Sentinel.

The historical CASE-14 record documents seven failed logons in analyst notes; the original raw events are no longer retrievable. A separate 1 December 2026 test generated five Event ID 4625 records within 8.042 seconds. The revised rolling-window query returned one qualifying result containing all five EventRecordIds. This confirms query logic against ingested telemetry; scheduled-rule alert generation from that newer test remains unverified.

## 3. Detection 02 — Suspicious PowerShell Activity

### Objective

Identify selected suspicious PowerShell script-block indicators recorded through Windows PowerShell Event ID 4104.

### Detection logic

The rule examines script-block text for:

- DownloadString
- EncodedCommand
- FromBase64String
- Net.WebClient
- Start-BitsTransfer

Configuration:

- Event ID: 4104
- Severity: Medium
- MITRE tactic: Execution
- MITRE technique: T1059.001 — PowerShell

### KQL

```kusto
SecurityEvent
| where TimeGenerated > ago(5m)
| where EventID == 4104
| extend ScriptBlockText = extract(
    @"(?s)<Data Name=""ScriptBlockText"">(.*?)</Data>",
    1,
    EventData
)
| where isnotempty(ScriptBlockText)
| extend IndicatorMatches = pack_array(
    iff(ScriptBlockText contains "DownloadString", "DownloadString", ""),
    iff(ScriptBlockText contains "EncodedCommand", "EncodedCommand", ""),
    iff(ScriptBlockText contains "FromBase64String", "FromBase64String", ""),
    iff(ScriptBlockText contains "Net.WebClient", "Net.WebClient", ""),
    iff(ScriptBlockText contains "Start-BitsTransfer", "Start-BitsTransfer", "")
)
| mv-expand MatchedIndicator = IndicatorMatches
| extend MatchedIndicator = tostring(MatchedIndicator)
| where isnotempty(MatchedIndicator)
| project TimeGenerated, Computer, EventRecordId, MatchedIndicator, ScriptBlockText
```

### Scheduled rule configuration

- Run frequency: Every 5 minutes
- Lookup period: 5 minutes
- Alert threshold: Greater than 0
- Event grouping: Group all events into a single alert
- Incident creation: Enabled

### Controlled test

A PowerShell script used `System.Convert.FromBase64String()` to decode a benign Base64 value.

The decoded output was:

`Hello`

The corresponding Event ID 4104 record was confirmed in Log Analytics and matched the FromBase64String indicator. A later 30-day validation query returned two controlled records (EventRecordIds 1649 and 1654). The revised repository query now supports multiline script-block extraction and reports multiple indicator matches per event. Synchronization of this revised query to the live Sentinel rule and rule-level validation remain pending. CASE-28 is Closed; its alert-level classification and determination were recorded separately from the case-level summary.

## 4. Detection 03 — Suspicious Local Group Enumeration

### Objective

Identify PowerShell-based enumeration of selected privileged local groups.

### Detection logic

- Event ID: 4799
- Target groups: Administrators and Remote Desktop Users
- Process indicators: powershell.exe and pwsh.exe
- Severity: Medium
- MITRE tactic: Discovery
- MITRE technique: T1069.001 — Permission Groups Discovery: Local Groups

### KQL

```kusto
SecurityEvent
| where TimeGenerated > ago(5m)
| where EventID == 4799
| extend CallerProcess = extract(
    '<Data Name="CallerProcessName">([^<]*)</Data>',
    1,
    EventData
)
| extend TargetGroup = extract(
    '<Data Name="TargetUserName">([^<]*)</Data>',
    1,
    EventData
)
| where CallerProcess endswith @"\powershell.exe"
    or CallerProcess endswith @"\pwsh.exe"
| where TargetGroup in ("Administrators", "Remote Desktop Users")
| project
    TimeGenerated,
    Computer,
    Account,
    EventRecordId,
    CallerProcess,
    TargetGroup
```

### Scheduled rule configuration

- Run frequency: Every 5 minutes
- Lookup period: 5 minutes
- Alert threshold: Greater than 0
- Event grouping: Group all events into a single alert
- Incident creation: Enabled

### Controlled test

The following command was executed on the Windows VM:

```powershell
Get-LocalGroupMember -Group "Administrators" |
    Select-Object Name, ObjectClass, PrincipalSource
```

The controlled test output showed a local lab-user member; the identifying account name is generalized in public documentation.

Two corresponding Event ID 4799 records were confirmed with PowerShell as the caller process and Administrators as the target group. CASE-29, CASE-30 and CASE-31 each document two 4799 records correlated with matching Event ID 4104 script-block content. CASE-32 is documented as a closed case without preserved event-level evidence. The rule's entity mappings and actual five-hour related-alert grouping behaviour remain unverified.

## 5. Detection Validation Summary

| Detection | Controlled activity | Evidence-backed result |
|---|---|---|
| DET-01 | Repeated invalid-password attempts | Historical CASE-14 alert generated and was resolved. The revised query separately returned the expected five-event cluster from 1 December telemetry; scheduled alert generation from that newer test remains unverified. |
| DET-02 | Benign Base64 decoding script | Event ID 4104 matched FromBase64String and CASE-28 was generated and closed. Revised repository query still requires synchronization and validation in the live rule. |
| DET-03 | PowerShell local group enumeration | CASE-29, CASE-30 and CASE-31 have event-level 4104/4799 correlation; CASE-32 has case-level closure evidence only. Entity mappings and incident grouping behaviour remain unverified. |

## 6. Detection Engineering Considerations

### False positives

These rules use behavioral indicators and event attributes. Their matches are not proof of malicious activity.

For example:

- Failed logons can result from legitimate authentication mistakes.
- Base64 decoding can be used in benign administrative scripts.
- Local group enumeration can be performed by legitimate system administration tools.

### Limitations

- The PowerShell detection uses a limited set of string indicators.
- The group enumeration rule focuses on selected groups and PowerShell processes.
- DET-01 now uses event-anchored rolling five-minute windows over a 15-minute evaluation horizon; the self-join is more resource-intensive than a fixed-bin aggregation and requires performance testing.
- The rules require tuning before use in a production environment.

## 7. Future Improvements

- Add allowlists for known administrative activity.
- Improve account and source IP correlation.
- Enrich detections with threat intelligence.
- Verify entity mapping and validate related-alert grouping with a subsequent matching alert.
- Evaluate detection coverage against additional ATT&CK techniques.
- Test detection behavior against a broader range of benign and malicious simulations.
