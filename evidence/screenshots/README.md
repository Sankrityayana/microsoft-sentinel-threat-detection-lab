# Screenshot Evidence Register

## Purpose

This register lists screenshot files currently present in this directory and identifies important evidence still to capture. A filename proves that a file is committed; it does not prove that the screenshot is readable or sufficient to support every claim. The user confirms that the committed screenshots are sanitized/generalized for public sharing. Selected images were visually reviewed; several high-resolution images could not be independently previewed through the current review connection.

## Current repository inventory

The latest repository tree contains **22 PNG files** in this directory. They are grouped below by filename. The README itself is not counted as an image.

### General Sentinel configuration

| File | What its name indicates | Review status |
|---|---|---|
| [analytics-rules-overview.png](analytics-rules-overview.png) | Analytics rules overview | Visually reviewed; shows three enabled rules in a historical 24 November capture, not proof of current individual settings |

### CASE-14 — Multiple Failed Logons

| File | What its name indicates | Review status |
|---|---|---|
| [case-14-activities.png](case-14-activities.png) | Incident activity view | Visually reviewed; supports case activity history |
| [case-14-attack-graph.png](case-14-attack-graph.png) | Incident attack graph | Visually reviewed; shows no entities to display, so it does not support entity-correlation claims |
| [case-14-event-4625-results.png](case-14-event-4625-results.png) | Event ID 4625 query results | File committed; visual review required |

**Evidence caveat:** The original seven raw events associated with the historical CASE-14 test are no longer retrievable in the current Log Analytics/Related events view. The historical seven-event claim is supported by analyst notes; do not imply that the current screenshot inventory restores those original raw records.

### CASE-28 — Suspicious PowerShell Activity

| File | What its name indicates | Review status |
|---|---|---|
| [case-28-activities.png](case-28-activities.png) | Incident activity view | File committed; visual review required |
| [case-28-alert-list.png](case-28-alert-list.png) | Alert list | Visually reviewed; shows one medium-severity alert marked Resolved in a Closed case |
| [case-28-analytics-rule-wizard.png](case-28-analytics-rule-wizard.png) | Analytics rule wizard | Visually reviewed; historical rule-edit view, not proof of the latest saved live query |
| [case-28-investigation.png](case-28-investigation.png) | Incident investigation view | Visually reviewed; supports controlled PowerShell test alert context and resolution |
| [case-28-powershell-scriptblock.png](case-28-powershell-scriptblock.png) | PowerShell Script Block test evidence | Visually reviewed; shows four matching Event ID 4104 results and controlled test marker |

The script-block screenshot is described in earlier evidence notes as containing the controlled marker and Event ID 4104 records. It supports test activity, but does not independently prove every alert-to-event correlation step.

### CASE-29 — Suspicious Local Group Enumeration

| File | What its name indicates | Review status |
|---|---|---|
| [case-29-activities.png](case-29-activities.png) | Incident activity view | File committed; visual review required |
| [case-29-alerts.png](case-29-alerts.png) | Alert view | Visually reviewed; supports the CASE-29 alert record |
| [case-29-classification-resolution.png](case-29-classification-resolution.png) | Classification and resolution view | File committed; visual review required |
| [case-29-event-4799-results.png](case-29-event-4799-results.png) | Event ID 4799 query results | File committed; visual review required |
| [case-29-investigation.png](case-29-investigation.png) | Incident investigation view | File committed; visual review required |
| [case-29-overview.png](case-29-overview.png) | Case overview | File committed; visual review required |
| [case-29-powershell-test.png](case-29-powershell-test.png) | Controlled PowerShell test output | File committed; visual review required |

### KQL query screenshots

| File | Query | Status |
|---|---|---|
| [kql-process-execution.png](kql-process-execution.png) | KQL-01 | File committed; visual review required |
| [kql-failed-logons.png](kql-failed-logons.png) | KQL-02 | File committed; visual review required |
| [kql-account-group-enumeration.png](kql-account-group-enumeration.png) | KQL-04 | File committed; visual review required |
| [kql-privileged-group-enumeration.png](kql-privileged-group-enumeration.png) | KQL-05 | File committed; visual review required |
| [kql-successful-logons.png](kql-successful-logons.png) | KQL-06 | File committed; visual review required |
| [kql-scheduled-task-modification.png](kql-scheduled-task-modification.png) | KQL-08 | File committed; visual review required |

No screenshot with an obvious KQL-03 or KQL-07 filename is present in the current tree. DET-01, DET-02 and DET-03 do not yet have individually named configuration screenshots in the current tree. The general analytics-rules overview should not be treated as proof of every individual rule setting.

## Important evidence still needed

| Priority | Evidence item | Why it matters |
|---|---|---|
| High | DET-01 live rule configuration and successful scheduled execution from the revised test | Separates query validation from scheduled-rule validation |
| High | DET-02 updated live query and successful rule validation | Confirms the repository query and portal rule are synchronized |
| High | DET-03 entity mappings and a subsequent alert joining an existing incident | Tests the newly saved incident-grouping configuration |
| Medium | KQL-03 and KQL-07 query execution screenshots | Completes the visual query index |
| Medium | CASE-30 and CASE-31 investigation screenshots | Adds visual evidence for the later case reports |
| Medium | CASE-32 alert details and underlying event evidence, if still available | Would strengthen the case-level-only report |
| Medium | Current AMA/DCR and event-ingestion screenshots | Provides visual support for the collection pipeline |

## Screenshot handling standards

- Use original Azure/Sentinel captures or approved redacted copies.
- Keep relevant query results and configuration values readable.
- Redact personal information, subscription IDs, workspace IDs, resource IDs, account names and other sensitive details.
- Preserve technical meaning. Never alter event IDs, timestamps, counts, query results or outcomes to make a test appear successful.
- Do not use a generic or recreated UI image as if it were an original portal capture.
- Mark an item as visually reviewed only after opening the actual image and checking its contents and redactions.

## Evidence interpretation

A screenshot is supporting evidence, not a substitute for the underlying event data or a complete investigation report. A case closure screenshot does not prove the detection logic is correct; a query screenshot does not prove a scheduled rule created an alert; and an alert screenshot does not prove malicious activity.
