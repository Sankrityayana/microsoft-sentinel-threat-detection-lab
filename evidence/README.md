# Project Evidence

## Purpose

This directory organizes supporting evidence for the Microsoft Sentinel Threat Detection & Incident Investigation Lab. Evidence includes configuration captures, telemetry/query results and incident-investigation material.

## Evidence coverage

| Area | Current documented coverage |
|---|---|
| Azure infrastructure and collection | Architecture and configuration are documented; current AMA/DCR and ingestion screenshots are still needed |
| KQL hunting | Screenshot files are present for KQL-01, KQL-02, KQL-04, KQL-05, KQL-06 and KQL-08; KQL-03 and KQL-07 screenshots are not listed |
| Scheduled detections | A general analytics-rules overview image is present; individual DET-01, DET-02 and DET-03 configuration evidence is still needed |
| CASE-14 | Three screenshot files are listed; the original seven raw Event ID 4625 records are no longer retrievable |
| CASE-28 | Five screenshot files are listed, including a PowerShell Script Block capture |
| CASE-29 | Seven screenshot files are listed, including Event ID 4799 results and controlled PowerShell test output |
| CASE-30 and CASE-31 | Event-level evidence is documented in the case reports, but dedicated investigation screenshots are not listed |
| CASE-32 | Case-level closure is documented; event-level and alert-level evidence remains incomplete |

## Screenshot inventory

The current `screenshots/` directory contains **22 PNG files**. The exact filenames and their evidence descriptions are maintained in the [Screenshot Evidence Register](screenshots/README.md).

The user confirms that the 22 committed images are sanitized/generalized for public sharing. Selected images were visually reviewed during this audit. Several high-resolution files could not be independently previewed through the current review connection, so their technical readability and claim-to-image alignment remain to be checked when the evidence review is resumed. The review must preserve original event IDs, timestamps, query results, counts and outcomes.

## Priority evidence still to capture

1. Current AMA/DCR configuration and successful event ingestion.
2. DET-01 live rule configuration and successful scheduled execution using the revised rolling-window test.
3. DET-02 updated live query and successful rule validation.
4. DET-03 entity mappings and a subsequent matching alert joining an existing incident.
5. KQL-03 and KQL-07 execution results.
6. CASE-30 and CASE-31 investigation views.
7. CASE-32 alert details and underlying events, if still available.

Do not recreate portal screens or modify evidence values to make a test appear successful. If historical raw telemetry is no longer available, preserve that limitation in the case report rather than substituting unrelated screenshots.

## Evidence handling

- Use original Azure/Sentinel captures or clearly identified redacted copies.
- Keep relevant query text, event IDs, timestamps and results readable.
- Remove credentials, tokens and sensitive identifiers before public upload.
- Link each image to the claim it actually supports.
- Distinguish query execution from scheduled-rule alert generation, and alert generation from incident creation or grouping.
- Mark an image reviewed only after opening and checking the actual file.

## Evidence integrity

Screenshots support technical documentation; they do not replace source event data or a complete investigation. A case-closure screenshot does not prove detection logic is correct, a query screenshot does not prove a scheduled rule generated an alert, and an alert screenshot does not establish malicious activity.
