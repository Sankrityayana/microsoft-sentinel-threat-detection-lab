# Validation and Evidence Matrix

## Purpose

This matrix separates implementation and test results that have been recorded from work that still requires live-environment confirmation or screenshot evidence. It is a documentation status register, not a claim that every test has been independently reproduced during this review.

## 1. Infrastructure and Telemetry

| Component | Recorded validation | Remaining evidence or follow-up |
|---|---|---|
| Windows Server VM | VM provisioned; no public IP assigned directly; no custom inbound NSG allow rules in the reviewed state; system-assigned managed identity enabled | Screenshot capture only; live-state recheck if configuration has changed |
| Azure Monitor Agent | Live portal check on 2026-11-26: extension 1.45.0.0; Provisioning succeeded; Handler Ready; automatic upgrade disabled; 1.47.1.0 update offered | Screenshot capture only; update intentionally not applied |
| Data Collection Rule | Live portal check on 2026-11-26: Windows Event Logs source in Custom mode; multiple Security XPath filters; PowerShell Operational Event ID 4104 XPath; Log Analytics destination in Central India; VM resource view showed one associated DCR | Screenshot capture only; association count observed, not an exported ARM configuration |
| Connectivity | Network tests to Azure Monitor endpoints passed during setup | Screenshot capture only if output is retained |
| Log ingestion | Live query on 2026-11-26: recent SecurityEvent records including 4688, 4798, 4799, 4673, 4662, 4672, 4624 and 4702; 21 Event ID 4104 records in prior 24h; fresh controlled Event ID 4625 ingested after invalid-password test | Screenshot capture only; 4625 was not present in initial 24h query before the controlled test |

## 2. KQL Query Validation

| ID | Query | Recorded execution result | Remaining limitation |
|---|---|---|---|
| KQL-01 | Process Execution Analysis | Executed; 44 process-parent combinations returned | Individual process legitimacy was not fully established |
| KQL-02 | Failed Logon Analysis | Executed; initial baseline returned zero; controlled Event ID 4625 generated and confirmed | The separate single-event validation test and seven-event DET-01 test must remain distinct |
| KQL-03 | PowerShell Script Activity | Executed; 727 Event ID 4104 records returned | Five samples were inspected; all 727 events were not individually classified |
| KQL-04 | Account and Group Enumeration | Executed; five activity groups returned | Missing caller-process data requires contextual review |
| KQL-05 | Privileged Group Enumeration | Executed; three process/group combinations returned | Aggregated results do not replace event-level review |
| KQL-06 | Successful Logon Analysis | Executed; 22 Event ID 4624 records returned, all SYSTEM / Logon Type 5 | Baseline is limited to the selected seven-day window |
| KQL-07 | Privileged Service Activity | Executed; 479 Event ID 4673 records returned | Individual privilege details were not fully reviewed |
| KQL-08 | Scheduled Task Modification | Executed; nine task groups identified in a task-name inventory; selected task definitions and process correlations investigated | Not every Event ID 4702 record was reviewed; registering-process attribution and binary integrity remain incomplete |

### KQL-08 count interpretation

The initial aggregate query returned 966 events, and a later execution returned 953 events over a rolling seven-day window. The task-name inventory displayed nine groups whose counts summed to 941. These were separate executions/snapshots; the counts are retained as observed and are not treated as a reconciled fixed total.

## 3. Scheduled Detection Validation

| Detection | Controlled test | Recorded outcome | Current incident |
|---|---|---|---|
| DET-01 — Multiple Failed Logons | Historical Sentinel alert activity records seven failed Event ID 4625 logons during controlled testing; synthetic boundary test reproduced the fixed-bin blind spot and the rolling-window query returned all five sample events | CASE-14 alert history and analyst notes corroborate the historical test; original seven raw events are unavailable. Real 90-day search found no five-event rolling cluster. Two-event ingestion-delay sample is insufficient for a stable baseline. Revised rolling-window query returned one qualifying row against five controlled Event ID 4625 records ingested on 2026-12-01 (EventRecordIds 57273, 57275, 57277, 57279, 57281; Logon Type 3; five failures across 8.042 seconds). The user reported saving the query and 15-minute lookup setting; Active rules screenshot confirms DET-01 remains Enabled and was modified on 2026-12-01. Successful scheduled execution, alert/incident generation from this new test, exact persisted lookup value, query performance and repeat-alert/suppression verification remain pending | CASE-14 — Closed; alert Resolved |
| DET-02 — Suspicious PowerShell Activity | Benign Base64 decoding script using `FromBase64String` | Event ID 4104 confirmed; detection generated an incident; closing note submitted and case closure verified on 2026-11-26. A 30-day validation query using the multiline-capable extraction returned two controlled test records (EventRecordIds 1649 and 1654), both matching `FromBase64String`. The repository query now expands matches so multiple configured indicators can be reported per event; only FromBase64String is observed in the two controlled records, other indicator types and script-block formats remain unvalidated. The revised query still requires synchronization with the live Sentinel analytics rule; portal update and rule-level validation are pending | CASE-28 — Closed |
| DET-03 — Suspicious Local Group Enumeration | Repeated controlled-pattern PowerShell local Administrators enumeration tests | CASE-29: EventRecordIds 46443/46444 (4799) correlated with 4104 EventRecordId 1664. CASE-30: EventRecordIds 55306/55307 (4799) correlated with 4104 EventRecordId 1726; separate command output supplied. CASE-31: EventRecordIds 57305/57306 (4799) correlated with 4104 EventRecordId 1768; separate command output and closely timed Azure Run Command Activity Log operation supplied. CASE-32: case closed as Security testing by user, but event-level details not supplied for this report. | CASE-29, CASE-30, CASE-31 and CASE-32 — Closed |

These are controlled positive tests and repeated detection observations. They do not establish detection coverage for all attack variations or production false-positive rates. CASE-32's event-level evidence remains incomplete in this matrix. Cloud incident identifiers are omitted from this public matrix.

### DET-03 incident grouping configuration — user-confirmed 1 December 2026

The user saved and reopened the live rule configuration with incident creation enabled, related-alert grouping enabled, a five-hour grouping window, and the “all entities match” grouping method. Reopening closed matching incidents remains disabled. This is a recorded configuration change, not proof that a later alert successfully joined an existing incident. Entity mappings and live grouping behaviour remain pending verification.

## 4. Incident Record Consistency

| Case | Analyst assessment | Recorded workflow status | Metadata caveat |
|---|---|---|---|
| CASE-14 | Informational, expected activity; Security testing | Case Closed; alert Resolved (verified in Defender case and alert views) | Historical alert activity records seven failed logons on SOC-WIN-01. Original raw events are unavailable in current Log Analytics/Related events; seven-event count is analyst-note evidence, not independently retrievable raw telemetry |
| CASE-28 | Alert Classification: Informational, expected activity; Determination recorded in alert activity history: Security testing; analyst closing note submitted | Closed (verified in Defender Cases list on 2026-11-26) | Case-level summary Classification and Determination columns remained Unknown in the list; alert-level metadata is distinct |
| CASE-29 | Informational, expected activity; Security testing | Closed | EventRecordIds 46443 and 46444 confirmed; Event ID 4104 EventRecordId 1664 contains the exact test script block. Returned member list separately evidenced |
| CASE-30 | Informational, expected activity; Security testing | Alert Resolved; case Closed | EventRecordIds 55306 and 55307 correlated with Event ID 4104 EventRecordId 1726; command output separately supplied. Adjacent 4104 EventRecordId 1727 containing `$global:?` is not attributed |
| CASE-31 | Alert/case workflow closure observed; alert classification/determination not independently captured in reviewed evidence | Case Closed | EventRecordIds 57305 and 57306 correlated with Event ID 4104 EventRecordId 1768; Azure Run Command operation under lab account at 18:37:20.928 IST. Exact operation-to-script linkage and human operator intent remain unproven |\n| CASE-32 | User reports closure as Security testing | Case Closed | Case overview showed one alert and no displayed evidence/assets. Alert-level classification, determination and underlying event details were not supplied; case-level closure is not independent technical validation |

Classification, determination and workflow status are separate incident attributes. Do not infer one from another.

## 5. Screenshot Evidence

The screenshot checklist is a capture plan and must not be treated as a complete live inventory without checking the repository tree. CASE-14 has historical incident/alert activity evidence in Microsoft Defender; its original seven raw Event ID 4625 records are currently unavailable. Approved genericised screenshots are acceptable when they preserve technical meaning.

| Evidence group | Planned items | Status |
|---|---:|---|
| Data collection | 6 | Pending capture and security review |
| KQL query results | 8 | Pending capture and security review |
| Detection configuration | 3 | Pending capture and security review |
| Incident investigations | 4 | Pending capture and security review |
| **Total** | **21** | **Capture status must be reconciled against the current repository tree** |

See [Screenshot Evidence Collection](../evidence/screenshots/README.md) for filenames and capture requirements.

## 6. Completion Criteria

Non-screenshot implementation and documentation work recorded in this repository is substantially complete. The following items remain outside repository-only work:

- Capture and review the remaining planned screenshots, with sensitive information redacted.
- Perform a dedicated GitHub secret-scanning/history review; the earlier targeted search was not comprehensive.

KQL-08's selected task-level investigation is documented. Its remaining process-attribution and binary-integrity limitations are explicit; this is not represented as a complete forensic review.

---

**Status:** Implementation, controlled testing, CASE-28 closure, live AMA/DCR/analytics-rule checks and fresh ingestion validation were confirmed on 2026-11-26. Screenshot counts and pending items must be reconciled against the current repository tree before publication. Repository secret/history assurance remains limited.
