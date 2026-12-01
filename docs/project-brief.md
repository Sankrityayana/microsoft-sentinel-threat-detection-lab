
# Project Brief — Microsoft Sentinel Threat Detection & Incident Investigation Lab

## The project in 30 seconds

I built a small cloud-based Security Information and Event Management (SIEM) lab using Microsoft Sentinel. It collects security logs from a Windows Server endpoint, lets me search those logs with Kusto Query Language (KQL), runs scheduled rules to identify selected suspicious patterns, and provides a place to investigate the resulting alerts and incidents.

The purpose is to demonstrate practical security operations skills: log collection, threat hunting, detection logic, alert triage, evidence correlation and honest incident documentation.

## Why it matters

A security operations analyst does more than look at an alert. The analyst needs to understand where the data came from, why a rule matched, what the underlying events show, whether the activity is expected, what evidence is missing and what should happen next.

This project practices that workflow in a controlled environment.

## What I implemented

- A Windows Server 2022 lab endpoint hosted in Azure.
- Azure Monitor Agent and a Data Collection Rule to collect selected Windows events.
- A Log Analytics workspace connected to Microsoft Sentinel.
- PowerShell Script Block Logging to make script content available in Event ID 4104.
- Eight KQL hunting queries for process, authentication, PowerShell, group, privilege and scheduled-task activity.
- Three scheduled analytics detections: Multiple Failed Logons, Suspicious PowerShell Activity and Suspicious Local Group Enumeration.
- Six documented Sentinel case records from controlled testing and follow-up investigations.

## How the workflow operates

1. **Generate activity:** Perform a safe, authorized test on the lab endpoint.
2. **Record activity:** Windows writes security events.
3. **Collect logs:** Azure Monitor Agent forwards configured events according to the Data Collection Rule.
4. **Search:** KQL queries help an analyst inspect event patterns.
5. **Detect:** Scheduled analytics rules evaluate selected patterns and can create alerts.
6. **Investigate:** The analyst reviews event details, related records and test context.
7. **Document:** Findings, classification, determination, case status and evidence gaps are recorded.

## Results — with evidence boundaries

| Area | Result supported by current project records |
|---|---|
| Telemetry | Windows Security and PowerShell Event ID 4104 records were ingested into Log Analytics during recorded validation. |
| Hunting | Eight exploratory KQL queries were executed and documented. |
| DET-01 | The revised rolling-window query returned one five-event result from five controlled Event ID 4625 records. The new test has not yet been confirmed through a successful scheduled-rule alert. |
| DET-02 | A controlled Base64-decoding script was observed in Event ID 4104 and matched the FromBase64String indicator. The revised repository query still needs to be copied into and tested in the live rule. |
| DET-03 | CASE-29, CASE-30 and CASE-31 contain correlated script-block and local-group enumeration event evidence. Entity mapping and live incident grouping behaviour remain unverified. |
| Investigations | Six case records are documented, but the strength of evidence differs. CASE-14 relies on historical alert notes for its seven-event count; CASE-32 has no event-level evidence in the report. |

These results describe a learning lab, not a production detection service or proof of real compromise.

## Skills demonstrated

- Microsoft Sentinel and Azure Log Analytics.
- Azure Monitor Agent and Data Collection Rules.
- Windows Security Event Logs and PowerShell Script Block Logging.
- Kusto Query Language (KQL).
- Scheduled analytics rule configuration.
- Threat hunting and detection engineering.
- Windows event correlation.
- Alert triage and incident investigation.
- MITRE ATT&CK behaviour mapping.
- Evidence handling, documentation and limitation reporting.

## Scope and limitations

This is a single-endpoint lab. It does not include enterprise-scale data ingestion, multiple endpoint platforms, automated response, a production SOC workflow or measured production false-positive rates. Some live rule and evidence checks remain in progress; see the [validation matrix](validation-matrix.md).

## How to explore the repository

- [Technical walkthrough and interview guide](technical-walkthrough.md)
- [Architecture](architecture.md)
- [KQL hunting library](../kql/README.md)
- [Detection library](../detections/README.md)
- [Investigation reports](../investigations/README.md)
- [Validation matrix](validation-matrix.md)
- [Glossary](glossary.md)

## Interview-ready explanation

“I built a Microsoft Sentinel lab that collects Windows security telemetry through Azure Monitor Agent and a Data Collection Rule, stores it in Log Analytics, and uses KQL for hunting and scheduled analytics detections. I tested selected detections with controlled benign activity, investigated the resulting cases and documented the evidence and limitations. The work taught me how to distinguish a query match from a validated alert and how to base an incident conclusion on the underlying events rather than the alert title alone.”
