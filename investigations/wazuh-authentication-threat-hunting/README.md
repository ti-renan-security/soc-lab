# Wazuh Authentication Threat Hunting — Lab 7

**Status:** Completed — user-confirmed benign positive for reviewed authentication sequence  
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


## Step 2 — Event-level investigation: failed interactive logon (verified)

**Evidence source:** Expanded Wazuh alert document provided during Lab 7. **Event timestamp:** December 6, 2026, 03:11:09 UTC (December 5 local evening). The values below come from the original Windows Security event, not from the alert title alone.

| Field | Observed value |
|---|---|
| Originating Windows event | `4625` — An account failed to log on |
| Host / agent | `CLIENT01` |
| Target account | Domain user (redacted for public portfolio) |
| Logon type | `2` — interactive |
| Logon process | `User32` |
| Authentication package | `Negotiate` |
| Status | `0xC000006D` — logon failed |
| SubStatus | `0xC000006A` — incorrect password for a recognized account |
| Source address | `127.0.0.1` — local loopback |
| Caller | `svchost.exe` (as reported by the event) |
| Wazuh custom rule | `100102` — Interactive Windows logon failure |
| Wazuh rule level | `7` |
| Rule's MITRE mapping | `T1110` — Brute Force (rule metadata, **not** proof of brute force) |

### Analyst interpretation

- The record demonstrates a **failed local interactive logon**. The event's specific substatus points to an incorrect password, rather than an unknown account.
- The loopback source address does **not** identify a remote external source.
- One alert and its MITRE metadata do **not** establish a brute-force campaign, compromised credentials, or malicious intent.
- Assessments of earlier `4624` network-logon records on the domain controller remain distinct; these events concern different logon types and potentially different identities.
- **Provisional disposition:** Investigate context; compatible with a mistyped password or a controlled lab test, but user intent and possible subsequent authentication have not been established.

### Next checks (not yet completed)

1. Query for additional `4625` events for the same target account over an appropriate time window.
2. Query for `4624` successful logons for the same account on `CLIENT01` after the failure.
3. Compare exact timestamps, logon types and workstation context before making a final disposition.
4. Do not label the event a confirmed brute-force attack solely because the custom rule maps to T1110.

## Step 3 — Failed authentication followed by successful workstation unlock (verified)

A second Wazuh alert was examined and correlated with the Windows `4625` failure described above. Both refer to the **same target domain account** (redacted here) on the same **CLIENT01** workstation.

| Evidence | Failed logon | Subsequent successful logon |
|---|---|---|
| Windows event ID | `4625` | `4624` |
| Windows event timestamp (UTC) | `2026-12-06 03:11:09.3355955` | `2026-12-06 03:11:22.8006504` |
| Wazuh rule | Custom `100102` (level 7) | `67022` (level 3) |
| Account | Same domain user, redacted | Same domain user, redacted |
| Host | `CLIENT01` | `CLIENT01` |
| Logon type | `2` — interactive logon attempt | `7` — workstation unlock |
| Authentication package | `Negotiate` | `Negotiate` |
| Process reported | `svchost.exe` | `lsass.exe` |
| Source address | `127.0.0.1` (loopback) | Unspecified (`-`) |
| Result | `0xC000006D`, substatus `0xC000006A` — incorrect password | Audit success |

**Elapsed time:** approximately **13.47 seconds** between the source Windows event timestamps. Wazuh ingestion timestamps differ slightly and should not be used in place of original Windows timestamps when the latter are available.

### Analyst assessment

- **Confirmed:** a failed interactive authentication was followed by a successful **workstation unlock** for the same account on the same host.
- **Plausible explanation:** a mistyped password followed by a successful retry. This is **not** proof of the user's actual actions.
- **Not established:** brute-force activity, a remote attacker, lateral movement, or compromise. MITRE ATT&CK T1110 on the failed-logon Wazuh rule is contextual detection metadata, **not an incident verdict**.
- The successful event's `Logon Type 7` is a significant distinction from a fresh `Logon Type 2` sign-in.
- No underlying account SID, private domain identifiers, event GUIDs, or raw full event exports are published here.

**Current disposition:** Benign Positive — Expected User Activity, confirmed by the lab user; case closed for the reviewed event sequence.

### Recommended completion checks

1. Review further `4625` alerts for the same target account in the surrounding window.
2. Check for repeated failures from other hosts or identities that would change the assessment.
3. If available, validate whether the unlock was an expected authorized user action.
4. Record a final classification after the above checks.


## Final triage disposition — user-confirmed benign positive

The authorized lab user confirmed: **"Yes, I entered the wrong password."** This provides independent operational context for the documented failed interactive authentication followed by successful workstation unlock.

**Final classification:** **Benign Positive — Expected User Activity** (within the reviewed case). The detector correctly identified a genuine `4625` authentication failure; its rule-level MITRE ATT&CK T1110 mapping should **not** be interpreted as evidence of a brute-force attack.

**Key evidence:**
- A Windows `4625` failure, logon type 2, with substatus `0xC000006A` on CLIENT01.
- A subsequent `4624` success, logon type 7 (workstation unlock), for the same account and workstation approximately 13.47 seconds later.
- A search for custom Wazuh rule `100102` returned one matching alert in the selected 24-hour window.
- The lab user confirmed having entered an incorrect password.

**Scope limitation:** This classification applies to the investigated event sequence, not to all authentication events across the environment. No evidence of brute-force activity was established in the reviewed records.

**Case disposition:** Investigation completed; no containment or remediation required for the confirmed user mistake. Continue routine authentication monitoring.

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

**Initial visibility and one interactive failed-logon event confirmed; incident classification pending.**

Wazuh is presenting Windows logon success alerts from the domain controller, and the relevant endpoints were reported connected. The initial view does **not** yet establish a suspicious sequence, a brute-force attempt, or an incident requiring response.

## Portfolio and privacy notes

This is a **work in progress**, to be updated when full event data is reviewed. Raw screenshots, private IP addresses, credentials, local user information, and sensitive infrastructure identifiers are intentionally not committed.

---
*Hands-on defensive training. Results reflect the reviewed dashboard evidence, not an independently verified production incident.*
