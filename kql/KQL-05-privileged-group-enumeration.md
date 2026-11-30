# KQL-05 — Privileged Group Enumeration Analysis

## 1. Objective

Identify and analyze Windows Security Event ID 4799 records involving enumeration of selected privileged local groups.

This query helps establish which processes enumerate sensitive local groups and provides context for investigating potential permission-group discovery activity.

## 2. Data Source

| Property | Value |
|---|---|
| Workspace table | `SecurityEvent` |
| Windows Event ID | 4799 |
| Event description | A security-enabled local group membership was enumerated |
| Execution window | Last 7 days |
| Monitored host (public alias) | `SOC-WIN-01` |
| Target groups | Administrators, Remote Desktop Users |

## 3. KQL Query

```kusto
SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4799
| extend TargetGroup = extract(
    '<Data Name="TargetUserName">([^<]*)</Data>',
    1,
    EventData
)
| extend CallerProcess = extract(
    '<Data Name="CallerProcessName">([^<]*)</Data>',
    1,
    EventData
)
| where TargetGroup in ("Administrators", "Remote Desktop Users")
| summarize
    EnumerationCount = count(),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by Computer, TargetGroup, CallerProcess
| order by EnumerationCount desc
```

## 4. Query Logic

| Operation | Purpose |
|---|---|
| Time filter | Selects the previous seven days |
| Event ID filter | Selects local security-enabled group enumeration |
| `extract()` | Retrieves the target group and caller process |
| Group filter | Limits analysis to selected privileged groups |
| `count()` | Counts enumeration events |
| `min()` and `max()` | Establish first and last observed timestamps |
| `summarize` | Aggregates activity by computer, group and process |

## 5. Observed Results

The seven-day exploratory query returned these process/group combinations:

| Target Group | Caller Process | Enumeration Count |
|---|---|---:|
| Administrators | `WaAppAgent.exe` | 168 |
| Remote Desktop Users | `WaAppAgent.exe` | 168 |
| Administrators | `powershell.exe` | 4 |

These are aggregate counts from the documented seven-day query execution. They are not the count for CASE-29 alone.

## 6. Security Interpretation

### Azure Guest Agent activity

The `WaAppAgent.exe` process was responsible for the majority of observed enumeration events. It was located under the Azure Guest Agent installation directory. The activity was associated with the VM's machine account. Public documentation generalises the host and machine-account identifiers.

A separate 90-day event-level query returned seven records associated with `WaAppAgent.exe`, including enumeration of Administrators and Remote Desktop Users. These seven records are distinct from the two PowerShell records examined for CASE-29.

### Controlled PowerShell activity

The seven-day exploratory query returned four PowerShell-associated Administrators enumeration records.

For CASE-29, two specific Event ID 4799 records were examined:

| EventRecordId | TimeGenerated (UTC) | Caller | Target group |
|---:|---|---|---|
| 46443 | 2026-11-24 11:54:48.250 | PowerShell | Administrators |
| 46444 | 2026-11-24 11:54:48.253 | PowerShell | Administrators |

Both records were returned in the supplied Azure query output. The original host and machine-account values are generalised in public documentation.

The documented controlled test procedure was:

```powershell
Get-LocalGroupMember -Group "Administrators"
```

PowerShell Operational Event ID 4104, EventRecordId 1664, was retrieved at 2026-11-24 11:54:48.031 UTC. Its ScriptBlockText contains the exact documented test markers and `Get-LocalGroupMember -Group "Administrators"` pipeline. It precedes Event ID 4799 EventRecordIds 46443 and 46444 by 219 ms and 222 ms respectively. This provides strong timestamped corroboration of the controlled test. Event ID 4104 records the script block, not the returned group-member output; retain the test-output artifact separately.

## 7. Investigation Use Cases

- Detect enumeration of privileged local groups.
- Identify the process responsible for group discovery.
- Establish expected Azure management-agent behavior.
- Investigate unexpected processes accessing privileged group information.
- Correlate enumeration activity with process creation and authentication events.

## 8. Limitations

- Event ID 4799 identifies enumeration, not membership modification.
- The query examines only two selected local groups.
- Process names alone do not establish executable legitimacy.
- Aggregated results do not replace individual event inspection.
- Legitimate administration and management software can generate these events.
- The query does not expose the exact command line or returned group-member list.

## 9. Validation Status

**Execution status:** Executed successfully.

**Observed output:** Three process-and-group combinations.

**CASE-29 event-level verification:** EventRecordIds 46443 and 46444 were returned in the supplied Azure query output and show PowerShell as caller and Administrators as target group. Event ID 4104 EventRecordId 1664 contains the exact documented test script block and precedes those 4799 records by 219 ms and 222 ms.

**Interpretation:** The query identified recurring Azure Guest Agent enumeration and PowerShell-associated local Administrators enumeration. Correlated Event ID 4104 script-block evidence strongly supports attribution of the two CASE-29 records to the controlled test. The returned member list remains separately evidenced.

---

**Project:** Microsoft Sentinel Threat Detection and Incident Investigation Lab
