# CASE-31 — Suspicious Local Group Enumeration Investigation

## 1. Incident Overview

| Property | Value |
|---|---|
| Case reference | 31 |
| Sentinel incident ID | Omitted from public record |
| Detection | DET-03 — Suspicious Local Group Enumeration |
| Alert ID | Omitted from public record |
| Severity | Medium |
| Affected computer (public alias) | `SOC-WIN-01` |
| Windows Event IDs | 4104, 4799 |
| Case status | Closed |
| Alert classification / determination | Not independently preserved in the evidence reviewed for this report |

Identifying host, account, subscription, resource and incident values are generalised for public documentation.

## 2. Detection Context

The scheduled analytics rule `SOC Lab - Suspicious Local Group Enumeration` generated an alert with first and last activity at 2026-12-01 18:37:14 IST and generated time 18:44:30 IST.

## 3. Windows Event Correlation

The supplied Log Analytics results show:

| UTC timestamp | Event ID | EventRecordId | Observation |
|---|---:|---:|---|
| 2026-12-01 13:07:13.381 | 4104 | 1768 | Script block contains controlled Administrators enumeration command |
| 2026-12-01 13:07:14.407 | 4799 | 57305 | Administrators group enumerated |
| 2026-12-01 13:07:14.415 | 4799 | 57306 | Administrators group enumerated again |
| 2026-12-01 13:07:14.469 | 4104 | 1769 | Separate script block containing `$global:?` |

Event ID 4104, EventRecordId 1768, contains:

```powershell
Write-Output "SOC_LAB_GROUP_ENUM_TEST_START"
Get-LocalGroupMember -Group "Administrators" |
    Select-Object Name, ObjectClass, PrincipalSource
Write-Output "SOC_LAB_GROUP_ENUM_TEST_END"
```

Both 4799 events identify:
- Target group: Administrators (Builtin; SID S-1-5-32-544)
- Caller: Windows PowerShell
- Caller process ID: `0xe7c`
- Subject SID: `S-1-5-18` (Local System)
- Subject account: machine account (generalised)

The separate 4104 EventRecordId 1769 containing `$global:?` is not attributed to the group-enumeration command.

## 4. Command Output

The separately supplied command output shows:

| Field | Value |
|---|---|
| Member (public alias) | Local lab account; identifying name generalised |
| ObjectClass | User |
| PrincipalSource | Local |

This output is separate from the Event ID 4104 script-block record.

## 5. Azure Activity Log Correlation

The Azure VM Activity Log showed a successful `Microsoft.Compute/virtualMachines/runCommand/action` operation at 2026-12-01 18:37:20.928 IST. Its caller field identified the lab user's Azure account. The operation timestamp is approximately 6.5 seconds after the first 4799 event and approximately 7.5 seconds after the 4104 script-block event.

This is strong temporal and account-level correlation with the Windows events. However, the Activity Log JSON does not include the script body, and the supplied record does not independently link its operation/correlation ID to the specific script path `script65.ps1`. The evidence therefore supports a matching Run Command operation at the same time, but does not prove the exact request-to-script linkage or the human operator's intent.

## 6. Findings

- Two Event ID 4799 records show PowerShell enumeration of the Administrators group.
- Event ID 4104 EventRecordId 1768 contains the matching test command.
- The separate command output shows a local user member.
- Azure records a successful Run Command operation under the lab user's account at a closely matching time.
- The exact Azure operation-to-script linkage and operator intent are not independently established.
- The adjacent 4104 record containing `$global:?` remains unattributed.

## 7. Workflow Status and Conclusion

The Defender Cases list subsequently showed CASE-31 as **Closed**. The case was handled during the project's controlled DET-03 validation work. This report does not assert a specific alert-level classification or determination because a post-update alert details view was not preserved in the evidence reviewed here.

The combined script-block, 4799 and command-output evidence is consistent with the same controlled Administrators enumeration test pattern observed in CASE-29 and CASE-30. The Azure Activity Log provides additional temporal and account-level context, with the linkage limitations described above.

---

**Project:** Microsoft Sentinel Threat Detection and Incident Investigation Lab
