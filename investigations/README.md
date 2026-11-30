# Incident Investigation Reports

## 1. Overview

This directory contains investigation reports for three incidents generated during controlled testing of the Microsoft Sentinel analytics detection rules.

Each report documents the alert, available Windows security telemetry, investigation findings, analyst classification and incident status. Where original telemetry is no longer available, the report distinguishes historical analyst records from currently retrievable raw events.

## 2. Investigation Index

| Case | Detection | Investigation Focus | Current Status |
|---|---|---|---|
| CASE-14 | DET-01 — Multiple Failed Logons | Repeated failed authentication attempts | Closed |
| CASE-28 | DET-02 — Suspicious PowerShell Activity | PowerShell Base64 decoding activity | Closed |
| CASE-29 | DET-03 — Suspicious Local Group Enumeration | Privileged local group enumeration | Closed |

## 3. Investigation Reports

| Report | Description |
|---|---|
| [CASE-14 — Multiple Failed Logons](case-14-multiple-failed-logons.md) | Historical investigation of seven controlled failed authentication attempts; original raw event records are currently unavailable |
| [CASE-28 — Suspicious PowerShell Activity](case-28-suspicious-powershell.md) | Investigation of a PowerShell script-block detection involving Base64 decoding |
| [CASE-29 — Local Group Enumeration](case-29-local-group-enumeration.md) | Investigation of controlled PowerShell enumeration of the local Administrators group |

## 4. Common Investigation Methodology

The investigations follow a structured workflow:

1. Identify the generated Sentinel incident.
2. Review alert severity and detection context.
3. Retrieve underlying Windows Security events when available.
4. Examine relevant event attributes.
5. Correlate events with the activity performed during testing.
6. Determine whether the activity was expected or requires further investigation.
7. Record classification and determination.
8. Document investigation findings, evidence limitations and incident status.

## 5. Investigation Summary

### CASE-14 — Multiple Failed Logons

- Incident ID: 136680
- Windows Event ID: 4625
- Controlled activity: Repeated invalid-password authentication attempts
- Historical analyst notes: 7 failed attempts on `win-soc-lab-01`
- Classification: Informational, expected activity
- Determination: Security testing
- Alert status: Resolved
- Case status: Closed
- Evidence limitation: The original seven raw event records are not currently retrievable from Log Analytics or the alert's Related events view. The seven-event count is supported by historical Sentinel analyst notes.

### CASE-28 — Suspicious PowerShell Activity

- Windows Event ID: 4104
- Controlled activity: Base64 decoding using PowerShell
- Matched indicator: `FromBase64String`
- Decoded value: `Hello`
- Classification: Informational, expected activity
- Determination: Security testing
- Status: Closed

The Defender case was verified Closed on 2026-11-26. The alert details page confirms Classification = Informational, expected activity, and the alert activity history records Determination = Security testing. These are alert-level values; distinguish them from case-level summary fields.

### CASE-29 — Suspicious Local Group Enumeration

- Windows Event ID: 4799
- Controlled activity: documented PowerShell local Administrators enumeration test
- Observed matching events: 2 (EventRecordIds 46443 and 46444; PowerShell caller; Administrators target)
- Public host alias: SOC-WIN-01; original host and machine-account identifiers are generalised
- Correlation: Event ID 4104 EventRecordId 1664 contains the exact documented test script block at 11:54:48.031 UTC, 219 ms and 222 ms before Event ID 4799 EventRecordIds 46443 and 46444
- Evidence limitation: Event ID 4104 does not contain the returned group-member list; retain the test-output capture separately
- Classification: Informational, expected activity
- Determination: Security testing
- Status: Closed

## 6. Investigation Principles

- An alert is an investigative lead, not proof of compromise.
- Controlled testing must be distinguished from real attacks.
- Conclusions must be supported by observed evidence.
- Missing evidence must not be interpreted as proof of absence.
- Historical analyst notes and currently retrievable raw telemetry are different evidence types and must be labelled accordingly.
- Classification, determination and incident workflow status are separate attributes.
- Incident status must reflect the actual Sentinel/Defender record.
- Investigation notes should be understandable to another analyst.

## 7. Scope and Limitations

These reports document controlled investigations performed against a single Windows Server lab virtual machine.

They demonstrate a basic SIEM alert triage and investigation workflow. They do not establish enterprise incident response experience, forensic certainty or actual compromise of a production system.

## 8. Supporting Evidence

Supporting screenshots are maintained in:

[`../evidence/screenshots/`](../evidence/screenshots/)

Approved genericised screenshots are acceptable where redaction protects confidentiality without changing the technical meaning. Evidence availability and any missing raw telemetry must be described accurately.

---

**Project:** Microsoft Sentinel Threat Detection and Incident Investigation Lab
