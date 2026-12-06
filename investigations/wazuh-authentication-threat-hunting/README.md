# Wazuh Authentication Threat Hunting — Lab 7

**Status:** In progress — initial alert discovery completed  
**Observed:** December 5, 2026  
**Platform:** Wazuh SIEM · Windows Security Events · Active Directory lab · VMware Workstation  
**Scope:** Authorized, local defensive SOC laboratory

## Objective

Review authentication telemetry in Wazuh, establish which Windows logon events are visible from monitored endpoints, and select records for evidence-based triage. The longer-term goal is to correlate failed authentication, successful logon, account context, and source information.

This document records **only the evidence observed so far**. It does not claim that an attack, correlation, or full investigation has been completed.

## Lab environment

The lab includes a Wazuh server, Active Directory domain controller (`NTS-YTO-AD01`), Windows client (`CLIENT01`), and pfSense firewall, hosted in a local VMware environment.

At the beginning of the exercise, the **AD01 and CLIENT01 agents were reported Active** in Wazuh.

## Step 1 — Authentication alert discovery

In **Wazuh → Threat Hunting**, a search was initiated for Windows authentication-related events, with a **24-hour window**.

Suggested search:

```text
data.win.system.eventID:(4624 OR 4625 OR 4776)
```

*Note:* The screenshot establishes the displayed result set and time range but does not independently expose the entire applied query. The individual records and their underlying Windows Event IDs have not yet been expanded and validated.

### Observed Wazuh results

| Field | Evidence |
|---|---|
| Search results | **66 hits** |
| Displayed time range | December 4, 2026 at 19:21:51.011 to December 5, 2026 at 19:21:51.012 |
| Visible agent | `NTS-YTO-AD01` |
| Visible Wazuh rule ID | `60106` |
| Visible rule description | `Windows Logon Success` |
| Visible rule level | `3` |

The visible rows repeatedly show `Windows Logon Success` alerts for the domain controller. The **66 hits refer to the displayed search result set**, not necessarily 66 unique user logons, 66 successful authentication sessions, or 66 instances of rule 60106. No malicious activity is established by this screenshot.

## Step 2 — Planned event-level triage (not yet performed)

Expand a representative alert and inspect these fields, where present:

- `data.win.system.eventID` — the originating Windows Event ID
- `data.win.eventdata.targetUserName` — target account
- `data.win.eventdata.logonType` — Windows logon type
- `data.win.eventdata.ipAddress` — source IP address, if recorded
- Agent, timestamp, rule ID, and event details

The investigation will distinguish interactive, service, and network logons and investigate any relevant failures without assuming that a low-severity success alert represents compromise.

## Follow-up investigation plan

1. Verify the exact applied filter and Event IDs in individual alerts.
2. Categorize the visible authentication events by account, host and logon type.
3. Search for failed logons or credential validation failures (e.g. Windows 4625 and 4776) in the same time window, if available.
4. Compare failures and successes using defensible identity and time-window correlation.
5. Record findings, limitations, and disposition based on event-level evidence.

## Example follow-up Wazuh searches

```text
data.win.system.eventID:4624
```

```text
data.win.system.eventID:4625
```

```text
data.win.system.eventID:4776
```

The specific syntax is intended for a Wazuh/OpenSearch query-string search interface; adapt it if the deployed dashboard uses another query language.

## Current assessment

**Initial visibility confirmed; incident classification pending.**

Wazuh is presenting Windows logon success alerts from the domain controller, and the relevant endpoints were reported connected. The initial view does **not** yet establish a suspicious sequence, a brute-force attempt, or an incident requiring response.

## Portfolio and privacy notes

This is a **work in progress**, to be updated when full event data is reviewed. Raw screenshots, private IP addresses, credentials, local user information, and sensitive infrastructure identifiers are intentionally not committed.

---
*Hands-on defensive training. Results reflect the reviewed dashboard evidence, not an independently verified production incident.*
