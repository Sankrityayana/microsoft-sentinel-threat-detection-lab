
# DET-01 — Multiple Failed Logons

## 1. Detection Overview

| Property | Value |
|---|---|
| Detection ID | DET-01 |
| Rule name | SOC Lab - Multiple Failed Logons |
| Detection type | Scheduled analytics rule |
| Severity | Medium |
| Data source | Windows Security Events |
| Event ID | 4625 |
| MITRE ATT&CK tactic | Credential Access |
| MITRE ATT&CK technique | T1110.001 — Password Guessing (relevant behavior) |
| Execution frequency | 5 minutes (saved in portal; rule remains Enabled, observed 2026-12-01) |
| Query evaluation horizon | 15 minutes |
| Detection window | Rolling 5 minutes |
| Late-arrival allowance | 5 minutes (initial engineering allowance; not established as a measured baseline) |

## 2. Objective

Detect repeated unsuccessful Windows authentication attempts against the same account on the same computer within a five-minute interval.

Repeated failed logons can indicate password guessing, brute-force attempts or other suspicious authentication behavior.

## 3. Detection Logic

The revised query evaluates a 15-minute event-time horizon and looks for five or more Event ID 4625 records for the same computer and account within any rolling five-minute interval. It only emits windows whose final event is within the most recent ten minutes. This gives an initial five-minute allowance for late arrival while retaining a five-minute detection interval.

The query selects one qualifying window per computer/account per execution to reduce duplicate rows within a single run. It does not by itself prevent the same activity from alerting again on later scheduled executions; rule-level suppression and incident grouping must be reviewed in the Sentinel portal.

## 4. KQL Detection Query

```kusto
let DetectionWindow = 5m;
let EvaluationHorizon = 15m;
let LatestEligibleWindowEnd = 10m;
let Events =
    SecurityEvent
    | where TimeGenerated >= ago(EvaluationHorizon)
    | where EventID == 4625
    | project
        TimeGenerated,
        Computer,
        TargetAccount = Account,
        EventRecordId;
Events
| project
    WindowStart = TimeGenerated,
    Computer,
    TargetAccount
| join kind=inner (
    Events
    | project
        EventTime = TimeGenerated,
        Computer,
        TargetAccount,
        EventRecordId
) on Computer, TargetAccount
| where EventTime >= WindowStart
    and EventTime < WindowStart + DetectionWindow
| summarize
    FailedAttempts = count(),
    WindowEnd = max(EventTime),
    EventRecordIds = make_set(EventRecordId, 20)
    by WindowStart, Computer, TargetAccount
| where FailedAttempts >= 5
| where WindowEnd >= ago(LatestEligibleWindowEnd)
| summarize arg_min(WindowStart, *) by Computer, TargetAccount
| project
    Computer,
    TargetAccount,
    FailedAttempts,
    WindowStart,
    WindowEnd,
    EventRecordIds
```

## 5. Detection Threshold

| Parameter | Configuration |
|---|---|
| Minimum failed attempts | 5 |
| Time window | 5 minutes |
| Alert condition | Query returns one or more results |
| Severity | Medium |

The threshold is a basic lab configuration and should be tuned according to the authentication patterns of the monitored environment. The five-minute late-arrival allowance is a conservative initial design choice, not a statistically established baseline: the available ingestion-delay sample contained only two events (approximately 34–35 seconds each).

## 6. Analytics Rule Configuration

| Setting | Configured value |
|---|---|
| Rule name | SOC Lab - Multiple Failed Logons |
| Rule type | Scheduled |
| Run query every | 5 minutes |
| Lookup data from last | 15 minutes (user reported saved in portal on 2026-12-01; reopen rule to independently confirm exact persisted value) |
| Alert threshold | Greater than 0 |
| Event grouping | Group all events into a single alert |
| Incident creation | Enabled |

## 7. Controlled Testing

Historical CASE-14 alert activity and analyst notes record seven failed logon events during the controlled test. The original seven raw events are no longer retrievable, so the event attributes below describe the historical investigation record and should not be read as a fresh raw-event export.

The historical notes associate the activity with the generalized lab endpoint and a deliberately invalid test account. Identifying account details are omitted from this public report.

The historical investigation recorded:

| Field | Historical record |
|---|---|
| Event ID | 4625 |
| Computer | Generalized lab endpoint |
| Test account | Deliberately invalid test account (identifier withheld) |
| Failed attempts | 7 |
| Source IP | `::1` |
| Logon type | 3 |

The historical Sentinel alert was generated and subsequently investigated. The original seven event records are unavailable for independent re-query.
 
### Additional rolling-window validation — 1 December 2026

A separate controlled test was performed after the rolling-window query was saved. Five intentionally unsuccessful network logon attempts were made against a dedicated temporary standard local test account. The authentication calls all returned Win32 error 1326 (logon failure). Sentinel ingested five corresponding Event ID 4625 records.

| Field | Observed result |
|---|---|
| Event count | 5 |
| Event IDs | 4625 |
| Logon type | 3 (network) |
| Status / SubStatus | 0xc000006d / 0xc000006a |
| First event | 2026-12-01 12:50:59.572 UTC |
| Last event | 2026-12-01 12:51:07.614 UTC |
| EventRecordIds | 57273, 57275, 57277, 57279, 57281 |
| Account / host | Generalised in this public report |

The revised rolling-window KQL returned one qualifying row for the test account with `FailedAttempts = 5`, a window from 12:50:59.572 to 12:51:07.614 UTC, and all five EventRecordIds. This confirms that the query detected the five-event cluster in actual ingested Sentinel telemetry.

**Scope limitation:** This validates the query logic against controlled telemetry. It does not yet prove that the saved scheduled analytics rule executed successfully, generated a new alert/incident from this test, or handled repeat alerts as intended. Those remain separate live-rule validations.

## 8. Incident Investigation

| Property | Value |
|---|---|
| Incident ID | Omitted from public record |
| Case reference | 14 |
| Classification | Informational, expected activity |
| Determination | Security testing |
| Final status | Resolved |

The historical alert activity and analyst notes associate the seven failed logons with the controlled invalid-password test. The original raw events are no longer retrievable, so this historical case is not independent raw-telemetry validation. The separate 1 December five-event test provides the current event-level query validation described above.

## 9. Investigation Conclusion

The historical Sentinel alert demonstrates that the earlier scheduled rule generated an incident for the recorded failed-logon test. The later 1 December test independently validates the revised rolling-window KQL against five ingested Event ID 4625 records. These are distinct validation records: the newer test has not yet been confirmed to generate a scheduled-rule alert.

This validates the basic detection workflow:

**Windows event generation → AMA collection → Log Analytics ingestion → KQL analytics rule → Sentinel incident → Investigation and resolution.**

## 10. Limitations

- The rule uses a fixed threshold.
- The self-join is more resource-intensive than a fixed-bin aggregation; validate query performance as telemetry volume grows.
- The 15-minute evaluation horizon and ten-minute eligible-window cutoff provide an initial late-arrival allowance; monitor ingestion delay and tune these values.
- One qualifying window is returned per computer/account per execution, but repeated scheduled executions may still produce repeat alerts. Review alert suppression and incident grouping in the portal.
- It does not independently establish malicious intent.
- Legitimate authentication errors can trigger the rule.
- More advanced detection would correlate source addresses, account context and successful logons.

## 11. MITRE ATT&CK Mapping

- Tactic: Credential Access
- Relevant technique for password guessing: T1110.001 — Password Guessing

The mapping describes the behavior the detection may help identify. It does not establish that a brute-force attack occurred during the controlled test.

---

**Project:** Microsoft Sentinel Threat Detection and Incident Investigation Lab
