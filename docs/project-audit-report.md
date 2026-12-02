# Project Audit and Technical Report

**Project:** Microsoft Sentinel Threat Detection & Incident Investigation Lab  
**Audit date:** 2 December 2026  
**Repository branch reviewed:** `main`  
**Review type:** Documentation, detection logic, validation evidence, incident records, public-content hygiene and project-readiness audit

## 1. Executive Summary

The repository documents a functioning single-endpoint Microsoft Sentinel lab covering Windows telemetry collection, eight KQL hunting queries, three scheduled analytics detections and controlled incident investigations. The project demonstrates the core SOC workflow from event generation through collection, query, alerting and analyst disposition.

**Overall assessment: substantially implemented; evidence and live-rule validation remain incomplete.**

The strongest demonstrated outcomes are:
- Windows Security and PowerShell Script Block telemetry ingested into Log Analytics.
- Eight exploratory KQL queries executed and documented.
- Three scheduled analytics rules implemented and exercised through controlled tests.
- DET-01 rolling-window query returned the expected five-event cluster from actual ingested Event ID 4625 telemetry.
- DET-02 matched controlled PowerShell Base64 decoding activity.
- DET-03 produced repeated controlled local-group enumeration alerts, with event-level correlation documented for CASE-29, CASE-30 and CASE-31.
- Six case records are documented: CASE-14 and CASE-28 through CASE-32.

The project is **not** a production SOC deployment, comprehensive attack simulation, complete forensic investigation, or fully screenshot-evidenced portfolio project. Several live-rule outcomes and evidence captures remain outstanding.

## 2. Audit Scope and Method

This review examined the current repository content for:
- Root project overview and architecture.
- KQL library and validation matrix.
- Three detection documents.
- Investigation index and six case reports.
- Screenshot evidence register.
- Limitations and prior repository-review documentation.
- Consistency between documented claims, case evidence and known live portal checks reported during the project.

The GitHub files were fetched from the repository's default branch. This audit did not independently access the Azure subscription, rerun KQL, inspect the live Defender portal, execute the Windows test scripts, perform a full Git-history review, or run a dedicated secret scanner. Live configuration statements below are labelled as user-confirmed or previously recorded rather than independently reverified by this repository review.

## 3. Architecture and Implementation

The documented data path is:

`Windows Server VM → Windows Security / PowerShell Operational logs → Azure Monitor Agent → Data Collection Rule → Log Analytics → Microsoft Sentinel → KQL / scheduled analytics → alerts and incidents`

The repository describes:
- A single Windows Server 2022 Azure VM as the telemetry source.
- Azure Monitor Agent and a Data Collection Rule for event collection.
- A Log Analytics workspace monitored by Microsoft Sentinel.
- Windows Security event collection and PowerShell Script Block Logging (Event ID 4104).
- KQL hunting and scheduled analytics rules.
- Manual incident triage, investigation, classification and closure.

A prior live portal review dated 26 November 2026 recorded AMA health, DCR configuration, VM association and recent SecurityEvent ingestion. Those checks are historical snapshots, not a guarantee that the Azure configuration remains unchanged today.

## 4. KQL Hunting Library

Eight query documents are present and indexed:

| ID | Query | Main event |
|---|---|---:|
| KQL-01 | Process Execution Analysis | 4688 |
| KQL-02 | Failed Logon Analysis | 4625 |
| KQL-03 | PowerShell Script Activity Analysis | 4104 |
| KQL-04 | Local Account and Group Enumeration | 4798, 4799 |
| KQL-05 | Privileged Group Enumeration | 4799 |
| KQL-06 | Successful Logon Analysis | 4624 |
| KQL-07 | Privileged Service Activity | 4673 |
| KQL-08 | Scheduled Task Modification | 4702 |

The validation matrix records executions and observed result counts for each query. KQL-08 received selected event-level investigation across nine scheduled-task groups; process attribution and binary-integrity validation remain incomplete.

**Audit conclusion:** the repository supports the claim that eight exploratory/investigative queries were developed and executed. It does not support describing all eight as independently validated production detections.

## 5. Detection Engineering Audit

### DET-01 — Multiple Failed Logons

- Data source: Event ID 4625.
- Original historical test: seven failed logons recorded in CASE-14 analyst history; original raw events are no longer retrievable in the current Log Analytics/Related events view.
- Query engineering: fixed-bin boundary weakness was reproduced with a synthetic test. A rolling-window query was then implemented.
- Live controlled validation: five Event ID 4625 records were ingested on 1 December 2026. The revised query returned one row with five failures, covering 8.042 seconds and preserving all five EventRecordIds.
- Schedule: user reported saving a 15-minute lookup period with a five-minute execution frequency; the exact persisted lookup value and a successful scheduled execution remain to be verified.
- Outstanding: scheduled-rule alert/incident generation from the new five-event test, repeat-alert/suppression behaviour and query performance.

**Assessment:** query logic validated against real controlled telemetry; end-to-end scheduled analytics validation is incomplete.

### DET-02 — Suspicious PowerShell Activity

- Data source: Event ID 4104.
- Controlled test: benign Base64 decoding using `FromBase64String`, producing `Hello`.
- The revised repository query supports multiple indicator matches per event and multiline-capable extraction.
- A 30-day validation query returned two controlled records (EventRecordIds 1649 and 1654), both matching `FromBase64String`.
- Other configured indicator types and script-block formats have not been validated.
- The revised repository query has not yet been confirmed as synchronized to the live Sentinel analytics rule.

**Assessment:** controlled positive test and repository query improvements documented; live-rule synchronization and broader indicator testing remain open.

### DET-03 — Suspicious Local Group Enumeration

- Data source: Event ID 4799, correlated with Event ID 4104 when available.
- Rule query filters PowerShell/pwsh caller processes and selected groups (Administrators and Remote Desktop Users).
- CASE-29, CASE-30 and CASE-31 have matching 4104 script-block evidence and two 4799 records each. CASE-32 is currently a case-level closure record without event-level details preserved in the repository.
- The 4799 event identifies enumeration, not membership modification. The 4104 event provides script content, not the returned group-member output.
- Azure Run Command context in CASE-31 is closely time-correlated but does not independently prove the exact operation-to-script linkage or human operator intent.

**Latest portal change, user-confirmed on 1 December 2026:** the rule remains Enabled and its Incident settings were saved and reopened for verification with:
- Create incidents from alerts: enabled.
- Group related alerts: enabled.
- Grouping duration: five hours.
- Grouping method: all entities match.
- Re-open closed matching incidents: disabled.
- Query schedule and lookback: five minutes / five minutes.
- Event grouping: all query events into one alert per execution.
- Stop running query after alert generation: disabled.

This change is intended to consolidate alerts with matching entities into the same incident within the grouping window. It does not guarantee that unrelated entities will be merged, and it does not prove the next alert will actually join an existing incident.

**Outstanding:** verify entity mappings (at minimum Host and Account where supported by the query), then observe a subsequent matching alert and confirm whether it joins the existing incident. Do not claim this live behaviour has been validated yet.

## 6. Incident Investigation Register

| Case | Detection | Evidence strength in current record | Recorded workflow status |
|---|---|---|---|
| CASE-14 | DET-01 | Historical analyst notes record seven failed logons; original raw event records unavailable | Case Closed; alert Resolved |
| CASE-28 | DET-02 | Event ID 4104 and controlled Base64 test documented; two matching records in later validation | Closed |
| CASE-29 | DET-03 | Two 4799 records correlated with exact 4104 script block; output separately captured | Closed |
| CASE-30 | DET-03 | Two 4799 records correlated with exact 4104 script block; output separately captured | Alert Resolved; case Closed |
| CASE-31 | DET-03 | Two 4799 records correlated with exact 4104 script block; separate output and closely timed Azure Run Command record | Closed |
| CASE-32 | DET-03 | Case overview and user-reported Security testing closure; event-level details not preserved | Closed |

Important distinctions:
- CASE-14's seven-event count is supported by historical Sentinel analyst notes, not currently retrievable raw events.
- CASE-28 alert-level classification/determination must not be confused with case-level summary metadata.
- CASE-31's Azure Activity Log entry is temporal/account context, not proof of the exact script body or operator intent.
- CASE-32 is not a complete technical investigation report until its alert details and underlying events are documented.
- Classification, determination, alert status and case status are separate fields.

## 7. Evidence and Screenshot Audit

The current `evidence/screenshots/` repository tree contains **22 PNG files**, and the screenshot register lists those filenames. The user confirms that the committed images are sanitized/generalized for public sharing. Selected images were visually reviewed during this audit. Several high-resolution files could not be independently previewed through the current review connection, so technical readability and claim-to-image alignment for those files remain to be checked when evidence review resumes.

The current inventory includes:
- General Sentinel analytics-rules overview.
- CASE-14 incident activity, attack graph and Event ID 4625 query-result images.
- CASE-28 incident activity, alert list, analytics-rule wizard, investigation and PowerShell Script Block images.
- CASE-29 incident activity, alerts, classification/resolution, Event ID 4799 query results, investigation, overview and controlled PowerShell test images.
- KQL execution images for KQL-01, KQL-02, KQL-04, KQL-05, KQL-06 and KQL-08.

The inventory does **not** currently include clearly named execution screenshots for KQL-03 or KQL-07, individual configuration screenshots for DET-01/02/03, or case investigation screenshots for CASE-30 and CASE-31. The analytics-rules overview image should not be treated as proof of every individual rule setting.

Important evidence gaps:
- Complete technical visual review of all 22 committed images; the user confirms the public copies are sanitized/generalized, but several high-resolution files could not be independently previewed through the current review connection.
- Current AMA/DCR and event-ingestion screenshots.
- DET-01 live rule configuration and successful scheduled execution from the revised five-event test.
- DET-02 updated live query and successful rule validation.
- DET-03 entity mappings and a subsequent alert joining an existing incident.
- CASE-30 and CASE-31 investigation screenshots.
- CASE-32 alert details and event-level evidence, if still available.
- CASE-14's original seven raw events are unavailable; historical notes must remain explicitly labelled.

A screenshot checklist item should only be marked technically reviewed after opening the actual image and checking its contents. The user's sanitation confirmation is recorded separately from this technical review. A supporting screenshot does not automatically prove every step of an investigation.

## 8. Public Repository Security and Privacy Review

The existing repository review records targeted searches for a known subscription identifier, common credential markers, a tested private IP and a matching email string; those searches did not return matches. It also records generalisation of selected host and account labels.

Limitations of that review:
- It was not a dedicated secret scan.
- Git history was not inspected.
- Targeted searches cannot guarantee that no sensitive value exists elsewhere in the repository.
- Resource identifiers, account names, hostnames, IPs, tokens and screenshots require continued review before public release.

Public documentation should retain the generic host alias `SOC-WIN-01` and avoid personal account names, original host identifiers, subscription/workspace/resource IDs, incident IDs, tokens and other identifying values. Rotate any real credential that may have been committed; deleting it from the current file does not invalidate prior exposure.

## 9. Documentation Consistency Findings

The following documentation improvements have now been applied to the repository:
1. The root README has been rewritten as an audience-first landing page with a clear project summary, architecture, technology stack, detection status, case register, limitations and reproduction path.
2. A recruiter-friendly [Project Brief](project-brief.md) and beginner-friendly [Glossary](glossary.md) have been added.
3. The documentation index links to the new audience guides.
4. The validation matrix's CASE-29 through CASE-32 rows have been normalized to standard Markdown table rows.
5. DET-03's detection document and validation matrix now record the user-confirmed five-hour, all-entities-match incident grouping configuration.

The following technical and evidence gaps remain:
- DET-03 entity mapping and actual follow-up alert-to-incident grouping behaviour remain unverified.
- DET-02's revised repository query still needs synchronization with the live analytics rule and validation there.
- DET-01's exact persisted lookup value and successful scheduled execution from the revised five-event test remain unverified.
- CASE-32 remains a case-level closure record without event-level evidence in the public report.
- CASE-31 alert-level classification/determination was not independently preserved.
- The 22-file screenshot inventory is reconciled with the current screenshot register. The user confirms the committed images are sanitized/generalized; technical visual review is partial because several high-resolution files could not be previewed through the current review connection. Planned captures are not proof of completed evidence.
- A dedicated secret scan and Git-history review have not been completed.

## 10. Priority Remediation Plan

### P0 — Live validation
- Verify DET-03 entity mappings in the live rule.
- Validate a subsequent DET-03 alert joins the matching incident under the five-hour/all-entities-match configuration.
- Verify DET-01's persisted 15-minute lookup period and successful scheduled execution; capture alert/incident evidence from the revised five-event test if still available.
- Synchronize the revised DET-02 KQL with the live analytics rule and validate it.
- Obtain CASE-32 alert details and event-level evidence if still available; otherwise retain its explicit case-level-only limitation.

### P1 — Public evidence assurance
- Complete technical review of the remaining high-resolution screenshots for readability, context and claim-to-image alignment; sanitation is user-confirmed.
- Capture the remaining high-value screenshots, prioritizing AMA/DCR and ingestion, individual detection configurations, KQL-03/KQL-07 execution and CASE-30/CASE-31 investigation evidence.
- Run GitHub secret scanning/push protection if available and inspect repository history for accidentally committed secrets.
- Review screenshots and all public docs for identifying values.

### P2 — Engineering maturity
- Test more PowerShell indicators and script-block formats.
- Measure DET-01 ingestion delay over a larger sample and assess self-join query cost.
- Tune DET-03 for legitimate administrative and Azure Guest Agent activity.
- Add repeatable test scripts, test evidence and alert/incident outcome records.
- Expand telemetry beyond one Windows endpoint and develop response playbooks only in a controlled environment.

## 11. Final Project Assessment

The project is a credible hands-on SIEM engineering portfolio demonstrating Azure-based Windows telemetry collection, KQL threat hunting, three scheduled detection use cases and controlled alert triage.

The most defensible presentation is:

> Built a Microsoft Sentinel lab using Azure Monitor Agent, Data Collection Rules and Log Analytics to collect Windows Security and PowerShell telemetry; developed and executed eight KQL hunting queries; implemented three scheduled analytics detections; validated controlled failed-logon, PowerShell and local-group-enumeration activity; and documented six case records with evidence limitations and detection improvements.

Do not claim:
- Eight production-grade detections.
- Complete enterprise SOC operations or production readiness.
- A successful scheduled DET-01 alert from the 1 December rolling-window test until confirmed.
- DET-02 live-rule synchronization until verified.
- DET-03 incident grouping success until a matching alert is observed joining an existing incident.
- Complete technical validation of CASE-32.
- A complete secret/history audit or complete screenshot evidence.

**Overall status: Substantially implemented; remaining work is targeted live validation, evidence completion and documentation consistency—not a rebuild of the lab.**
