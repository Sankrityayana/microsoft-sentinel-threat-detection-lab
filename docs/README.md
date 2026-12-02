# SOC Lab Documentation

This folder contains the operational and technical documentation for the Microsoft Sentinel SOC Detection & Investigation Lab.

## Read in this order

1. [Project brief](project-brief.md) — objective, scope and verified outcomes.
2. [Architecture](architecture.md) — endpoint-to-Sentinel telemetry flow.
3. [Data collection and ingestion](data-collection-and-ingestion.md) — AMA, DCR and event ingestion.
4. [Detection engineering](detection-engineering.md) — three scheduled detections and their KQL.
5. [Investigation methodology](investigation-methodology.md) — alert triage, evidence correlation and analyst disposition.
6. [Validation matrix](validation-matrix.md) — proven results, partial validation and outstanding live checks.
7. [Limitations and future work](limitations-and-future-work.md) — honest project boundaries and next technical work.

## Reference material

| Document | Purpose |
|---|---|
| [Environment and prerequisites](environment-and-prerequisites.md) | Lab prerequisites and services |
| [Deployment guide](deployment-guide.md) | Environment deployment sequence |
| [Azure infrastructure](azure-infrastructure/README.md) | VM, networking, monitoring and collection configuration |
| [Technical walkthrough](technical-walkthrough.md) | End-to-end explanation and interview preparation |
| [Glossary](glossary.md) | SOC, SIEM, Azure, Windows event and KQL terminology |

## Operational work is the priority

Documentation records the work; it does not replace it. The immediate technical sequence is:

1. Verify DET-01 saved rule logic, schedule and lookup settings, then confirm whether the controlled five-event test produced a scheduled alert and incident.
2. Synchronize the revised DET-02 query to the live rule and validate it.
3. Verify DET-03 entity mappings and test the configured related-alert grouping.
4. Continue event correlation, alert investigations and detection tuning.

See the [validation matrix](validation-matrix.md) for exact evidence boundaries.
