# SOC Lab Validation Matrix

## Purpose

This matrix distinguishes implemented components, query-level test results, scheduled-rule behaviour and incident workflow evidence. A successful query is not proof of a scheduled alert; an alert is not proof of an incident; case closure is not proof of malicious activity or complete investigation.

## 1. Platform and telemetry

| Component | Recorded state | Validation boundary |
|---|---|---|
| Windows Server 2022 endpoint | Deployed in Azure as the lab telemetry source | Single endpoint only |
| Log Analytics and Sentinel | Workspace and Sentinel configured | Educational lab, not production monitoring |
| Azure Monitor Agent | Portal check on 26 Nov 2026 recorded extension 1.45.0.0, Provisioning succeeded and Handler Ready | Historical check; recheck live state if configuration changes |
| Data Collection Rule | Portal check on 26 Nov 2026 recorded Windows Security filters and PowerShell Operational Event ID 4104 collection, with Log Analytics destination in Central India | Historical portal validation; no exported ARM configuration recorded here |
| Ingestion | SecurityEvent records including 4624, 4625, 4662, 4672, 4673, 4688, 4798, 4799 and 4702 were queried; Event ID 4104 records were also observed | Ingestion confirmed for recorded test windows, not a continuous reliability guarantee |

## 2. KQL hunting query results

These eight queries are exploratory hunting/investigation queries, not eight scheduled detections.

| ID | Focus | Recorded execution result | Limitation |
|---|---|---|---|
| KQL-01 | Process creation (4688) | 44 process-parent combinations | Individual process legitimacy was not fully established |
| KQL-02 | Failed logons (4625) | Initial baseline returned zero; separate controlled tests later generated 4625 events | Keep individual tests distinct from DET-01's five-event cluster |
| KQL-03 | PowerShell (4104) | 727 records returned; five samples reviewed | Not all records individually classified |
| KQL-04 | Account/group enumeration (4798/4799) | Five activity groups | Caller-process context may be missing |
| KQL-05 | Privileged group enumeration (4799) | Three process/group combinations | Aggregates require event-level follow-up |
| KQL-06 | Successful logons (4624) | 22 records in the selected seven-day window; all SYSTEM / Logon Type 5 | Limited time window and endpoint |
| KQL-07 | Sensitive privilege use (4673) | 479 records | Individual privilege details were not fully reviewed |
| KQL-08 | Scheduled-task updates (4702) | Nine task-name groups identified; selected task definitions and process context reviewed | Not every event reviewed; registering-process attribution and binary integrity remain incomplete |

KQL-08 was observed in separate rolling-window executions: an aggregate query returned 966 events and a later execution returned 953. The nine task-name group counts summed to 941 in a separate inventory result. These are different snapshots and are not treated as one reconciled total.

## 3. Scheduled detection validation

| ID | Detection | Query/test evidence | Scheduled-rule / incident status |
|---|---|---|---|
| DET-01 | Multiple Failed Logons (4625) | Revised event-anchored rolling five-minute KQL returned one qualifying row containing EventRecordIds 57273, 57275, 57277, 57279 and 57281. The five controlled failures occurred across 8.042 seconds on 1 Dec 2026. | Rule is Enabled and was modified on 1 Dec 2026. User reported saving the revised query and 15-minute lookup setting. Exact persisted lookup value and alert/incident generation from this new test remain unverified. |
| DET-02 | Suspicious PowerShell (4104) | Controlled benign Base64 decoding matched `FromBase64String`. A 30-day query returned EventRecordIds 1649 and 1654. Revised repository KQL supports multiline extraction and multiple indicator matches. | CASE-28 was generated and closed in earlier testing. The revised repository query has not yet been confirmed synchronized to the live rule; revised-rule validation remains pending. |
| DET-03 | Suspicious Local Group Enumeration (4799) | CASE-29: 4799 IDs 46443/46444 correlated with 4104 ID 1664. CASE-30: 4799 IDs 55306/55307 correlated with 4104 ID 1726. CASE-31: 4799 IDs 57305/57306 correlated with 4104 ID 1768. | Related-alert grouping was saved/reopened with a five-hour window and all-entities-match. Entity mappings and actual subsequent alert grouping behaviour remain unverified. |

### DET-01 interpretation

The revised KQL test proves that the query can identify the five controlled events in ingested telemetry. It does **not** prove that the scheduled analytics rule executed against that test or generated an alert/incident. Historical CASE-14 notes record seven failed logons and a resolved alert, but the original seven raw records are no longer retrievable. The historical case and 1 Dec query test are separate evidence items.

### DET-02 interpretation

The controlled test establishes that a benign Base64-decoding script was logged and that the indicator matched. It does not establish that every configured indicator or script-block format is covered. The revised query still requires live-rule synchronization and validation.

### DET-03 interpretation

The event correlations support controlled local Administrators enumeration in CASE-29/30/31. CASE-31's Azure Run Command Activity Log entry is time-correlated but does not independently prove exact script linkage. DET-03 detects enumeration behaviour; it does not detect a change to group membership.

## 4. Case record status and evidence boundaries

| Case | Recorded workflow status | What the record supports | Important limitation |
|---|---|---|---|
| CASE-14 | Closed; alert Resolved | Historical notes record seven controlled failed logons; classification Informational/expected activity; determination Security testing | Original raw 4625 events unavailable; count is based on historical analyst notes |
| CASE-28 | Closed | Controlled 4104 Base64-decoding activity; alert-level classification Informational/expected activity and determination Security testing | Case-level summary metadata was Unknown; do not conflate alert-level and case-level fields |
| CASE-29 | Closed | Two 4799 events correlated with exact 4104 test script block; separate output supports returned member list | 4104 records script content, not the command's output |
| CASE-30 | Closed; alert Resolved | Two 4799 events correlated with 4104; separate command output supplied; alert classification Informational/expected activity and determination Security testing | Adjacent 4104 event containing `$global:?` is not attributed to the test |
| CASE-31 | Closed | Two 4799 events correlated with 4104; separate output and close Azure Run Command timing | Exact operation-to-script linkage and human operator intent not independently proven; alert classification/determination not captured in reviewed evidence |
| CASE-32 | Closed | User reports closure as Security testing; one alert shown in case overview | Underlying event evidence and alert-level classification/determination not supplied |

Classification, determination, alert resolution and case closure are separate attributes. Never infer one from another.

## 5. Immediate validation backlog

1. **DET-01:** inspect the current live rule logic, run frequency and lookup period; establish whether the five-event test produced a scheduled alert and incident.
2. **DET-02:** replace the live rule query with the reviewed repository version, save it, then validate a controlled indicator match through the scheduled rule.
3. **DET-03:** inspect entity mappings and create a subsequent authorized matching test to verify incident grouping behaviour.
4. Continue analyst investigations using 4624, 4625, 4688, 4104, 4673, 4798/4799 and 4702 correlation.
5. Assess false positives, detection gaps, query performance and repeat-alert behaviour.

## 6. Evidence and publication notes

The repository currently contains 22 PNG screenshot files under `evidence/screenshots/`. The user confirms that the committed screenshots are sanitized/generalized. Keep the screenshots unchanged while documentation is rewritten. Screenshots should only be cited for claims they visibly support.

A screenshot of a query result proves that query result at the captured time. A rule configuration screenshot proves the displayed configuration at that time. Neither alone proves future scheduled execution or correct incident grouping.

## Scope

This is a controlled, single-endpoint educational SIEM lab. No enterprise-wide coverage, automated containment, production false-positive rate, formal detection efficacy benchmark or real-world compromise is claimed.
