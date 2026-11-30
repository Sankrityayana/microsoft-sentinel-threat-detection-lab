# DET-03 — Suspicious Local Group Enumeration

## 1. Detection Overview

| Property | Value |
|---|---|
| Detection ID | DET-03 |
| Rule name | SOC Lab - Suspicious Local Group Enumeration |
| Detection type | Scheduled analytics rule |
| Severity | Medium |
| Data source | Windows Security Events |
| Event ID | 4799 |
| MITRE ATT&CK tactic | Discovery |
| MITRE ATT&CK technique | T1069.001 — Permission Groups Discovery: Local Groups |
| Execution frequency | 5 minutes |
| Lookup period | 5 minutes |

## 2. Objective

Detect PowerShell-based enumeration of selected privileged local groups.

Attackers may enumerate local group membership to identify privileged accounts and understand the security configuration of a compromised system. This detection focuses on Event ID 4799 and selected privileged local groups.

## 3. Detection Logic

The rule:
1. Queries the `SecurityEvent` table.
2. Filters for Event ID 4799.
3. Extracts the caller process name.
4. Extracts the target group name.
5. Filters for PowerShell processes.
6. Restricts results to Administrators and Remote Desktop Users.
7. Returns the matching event details.

## 4. KQL Detection Query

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

## 5. Detection Configuration

| Setting | Configured value |
|---|---|
| Rule type | Scheduled |
| Run query every | 5 minutes |
| Lookup data from last | 5 minutes |
| Alert threshold | Greater than 0 |
| Event grouping | Group all events into a single alert |
| Incident creation | Enabled |
| Severity | Medium |

## 6. Controlled Testing

The documented controlled test procedure uses:

```powershell
Write-Output "SOC_LAB_GROUP_ENUM_TEST_START"

Get-LocalGroupMember -Group "Administrators" |
    Select-Object Name, ObjectClass, PrincipalSource

Write-Output "SOC_LAB_GROUP_ENUM_TEST_END"
```

The project includes a PowerShell test-output screenshot and an Event ID 4799 result screenshot. The test output records a local lab-user member; the public documentation generalises the identifying name.

### Observed event details for CASE-29

| Field | Observed value |
|---|---|
| Event ID | 4799 |
| Public computer alias | SOC-WIN-01 |
| Caller process | PowerShell |
| Target group | Administrators |
| EventRecordIds | 46443, 46444 |
| Matching records examined for CASE-29 | 2 |
| Timestamps (UTC) | 2026-11-24 11:54:48.250 and 11:54:48.253 |

The underlying supplied Azure query output identifies PowerShell as the caller and Administrators as the target group. The original host and machine-account identifiers are generalised in public documentation.

**Evidence boundary:** Event ID 4799 confirms group enumeration and caller process, but does not include the exact PowerShell command line or returned group-member list. The command and output are separately documented test evidence. Direct process-command-line correlation is pending unless corroborated by Event ID 4688 or PowerShell operational evidence.

A separate query returned seven Event ID 4799 records associated with Azure Guest Agent `WaAppAgent.exe`; these are environmental management activity and are not counted as the two CASE-29 PowerShell records.

## 7. Alert and Incident Investigation

| Property | Value |
|---|---|
| Incident ID | Omitted from public record |
| Case reference | 29 |
| Severity | Medium |
| Classification | Informational, expected activity |
| Determination | Security testing |
| Current incident workflow status | Closed |

Two related PowerShell-associated Event ID 4799 records targeting Administrators were examined. The activity is consistent with the documented controlled test. The exact command-to-event relationship is not claimed solely on the basis of Event ID 4799.

## 8. Investigation Conclusion

The detection identified two PowerShell-associated Event ID 4799 records targeting the local Administrators group during the documented lab investigation. The incident was investigated, classified as expected security testing and closed.

The detection demonstrates visibility into local group enumeration, not membership modification or proof of malicious activity.

## 9. False Positives and Limitations

- Legitimate administrators may enumerate local groups.
- Security and inventory tools may perform group enumeration.
- Azure Guest Agent activity can also generate Event ID 4799 records.
- Event ID 4799 represents enumeration, not group membership modification.
- The detection covers only selected groups.
- Process names alone do not establish the legitimacy of an executable.
- Event ID 4799 does not provide the exact PowerShell command line or returned group-member list.
- Additional context is required before classifying activity as malicious.

## 10. MITRE ATT&CK Mapping

- Tactic: Discovery
- Technique: T1069.001 — Permission Groups Discovery: Local Groups

The mapping represents the behavior monitored by the detection. The controlled test demonstrated benign group enumeration, not an actual attack.

---

**Project:** Microsoft Sentinel Threat Detection and Incident Investigation Lab
