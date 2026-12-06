### Wazuh — Authentication Threat Hunting (Lab 7 · In Progress)

Initial Wazuh authentication-alert discovery from a local Active Directory SOC lab: 66 search hits in a 24-hour window, with visible domain controller alerts from rule 60106 (Windows Logon Success, level 3). Individual event analysis and correlation are still pending.

[View Lab 7 case study](investigations/wazuh-authentication-threat-hunting/)

---

### Microsoft Sentinel — Authentication Threat Hunting & RDP Hardening (Exercise 5)

Investigated Windows 4624/4625 authentication records, identified repeated account-not-found failures across public source addresses, restricted RDP ingress in Azure NSG, and successfully reconnected after the change.

[Read the Exercise 5 case study](investigations/azure-sentinel-authentication-hunting-rdp-hardening/)

---


### Microsoft Sentinel — Parent–Child Process Behavioral Baseline (Exercise 4)

Investigated process ancestry, identified Azure Guest Agent components launching console processes, analyzed their hourly recurrence, and assessed command-line audit completeness.

[Read the Exercise 4 case study](investigations/azure-sentinel-parent-child-process-baseline/)

---


### Azure Microsoft Sentinel — PowerShell Threat Hunting & Command-Line Auditing

Investigated Windows Event ID 4688 and PowerShell process ancestry, found a command-line visibility gap, enabled argument auditing, and verified ingestion in Sentinel using a safe test.

[View PowerShell Threat Hunting case study](investigations/azure-sentinel-powershell-threat-hunting/)

---

# SOC Lab — Blue Team & Security Monitoring

## Certification

[![CompTIA Security+ ce Certification](https://images.credly.com/images/80d8a06a-c384-42bf-ad36-db81bce5adce/blob)](https://www.credly.com/badges/afc6be46-c53a-4313-b5ca-5bffb832ab66/public_url)

**CompTIA Security+ ce Certification** — verified digital credential issued by CompTIA.  
[Verify credential on Credly](https://www.credly.com/badges/afc6be46-c53a-4313-b5ca-5bffb832ab66/public_url)

Hands-on cybersecurity lab focused on Security Operations Center (SOC) activities, log analysis, network monitoring, incident detection and defensive security.

## Objectives

This lab is designed to develop practical skills in:

- Security monitoring
- SIEM
- Log analysis
- Incident detection
- Incident response
- Network security
- Threat investigation
- Windows event analysis
- Defensive security
- Detection engineering
- MITRE ATT&CK mapping

## SOC Investigations

### Windows Failed Logon — Event ID 4625

Investigation of failed Windows logon attempts collected by Wazuh from `CLIENT01`.

The exercise covered:

- Windows Security Event ID 4625
- Failed interactive logon analysis
- Wazuh Rule ID 60122
- Authentication failure status codes
- Repeated failed logon detection
- SOC triage and event interpretation

[View investigation](investigations/failed-logon-event-4625/)

---

### Domain Credential Validation Failure — Event ID 4776

Investigation of failed Active Directory credential validation attempts generated from `CLIENT01` and processed by the Domain Controller `NTS-YTO-AD01`.

The exercise covered:

- Windows Security Event ID 4776
- Active Directory credential validation
- Status code `0xC000006A`
- Windows Advanced Audit Policy
- Wazuh EventChannel collection
- Analysis of Wazuh default Rule ID 60104
- Creation of custom Wazuh Rule ID 100100
- Level 7 SIEM alert
- Wazuh Threat Hunting validation
- MITRE ATT&CK T1110 contextual mapping
- SOC authentication-event analysis

[View investigation](investigations/domain-credential-validation-4776/)

---

### Domain Credential Brute Force Correlation — Event ID 4776

Custom Wazuh correlation use case that elevates repeated Active Directory credential validation failures into a Level 10 possible brute-force alert.

The exercise covered:

- Windows Security Event ID `4776`
- Status `0xC000006A` — valid user / incorrect password
- Base custom Rule `100100`
- Correlated custom Rule `100101`
- Frequency/timeframe correlation
- Level 10 alert validation in Wazuh Threat Hunting
- MITRE ATT&CK `T1110 — Brute Force`
- Credential Access tactic
- Correlation troubleshooting and threshold tuning
- Production-tuning limitations and false-positive considerations

[View investigation](investigations/domain-credential-brute-force-4776/)

---

### Brute Force Followed by Successful Logon — Correlated Detection

Custom Wazuh detection engineering use case that correlates repeated Windows authentication failures for the same account with a later successful logon.

The exercise covered:

- Windows Security Event IDs `4625` and `4624`
- Windows Logon Types `2`, `7`, and `11`
- Custom Wazuh Rules `100102`, `100103`, and `100104`
- Same-user correlation with `same_field`
- Time-based correlation using `frequency` and `timeframe`
- Level 10 possible brute-force alert
- Level 12 successful-logon-after-brute-force alert
- Identity normalization between UPN and NetBIOS username formats
- Alert-noise reduction and duplicate suppression by refining Logon Types
- MITRE ATT&CK `T1110 — Brute Force`
- MITRE ATT&CK `T1078 — Valid Accounts`
- SOC Tier 1 triage workflow

[View investigation](investigations/brute-force-successful-logon/)

---

### Sysmon Event ID 3 — PowerShell Network Connection Investigation

Endpoint-to-network investigation correlating PowerShell network telemetry across Sysmon, pfSense, Wireshark and Wazuh.

The exercise covered:

- Enabling Sysmon NetworkConnect telemetry for `powershell.exe`
- Generating controlled HTTPS traffic with PowerShell
- Capturing `CLIENT01` traffic on the pfSense LAN interface
- Analyzing TCP three-way handshake in Wireshark
- Inspecting TLS handshake metadata with Wireshark
- Identifying SNI values in TLS ClientHello traffic
- Reviewing offered and negotiated cipher suites
- Using `Follow TCP Stream` and `Statistics → Conversations`
- Correlating the same session by source IP, source port, destination IP and destination port
- Attributing the network session to `powershell.exe` with Sysmon Event ID 3
- Confirming raw ingestion in Wazuh `archives.json`
- Reviewing native Wazuh rules `60004`, `61600`, and `61605`
- Building and troubleshooting custom rule `100202`
- Validating rule `100202` with `wazuh-logtest`
- Documenting a live-alert limitation despite healthy telemetry and successful rule-engine validation
- MITRE ATT&CK `T1059.001 — PowerShell` context

[View investigation](investigations/sysmon-event3-powershell-network/)

---

### PowerShell File Creation and Execution — Correlated Detection

Behavioral detection engineering use case that correlates suspicious file creation with later PowerShell script execution using `ExecutionPolicy Bypass`.

The exercise covered:

- Enabling and validating Sysmon Event ID `11 — File Create`
- Correlating Sysmon Event IDs `11` and `1`
- Native Wazuh rules `61613` and `92028`
- Custom Wazuh Rules `100203`, `100204`, `100205`, `100206`, and `100207`
- File-extension-based detection enrichment
- Safe file triage using SHA256, file size, content inspection, and PE `MZ` header validation
- Same-user correlation with `same_field`
- Time-based correlation using `frequency` and `timeframe`
- Detection of `ExecutionPolicy Bypass`
- High-confidence execution from a temporary directory
- Progressive severity from Level 8 to Level 14
- MITRE ATT&CK `T1059.001 — PowerShell`
- SOC investigation and benign true-positive disposition

[View investigation](investigations/powershell-file-creation-execution-correlation/)

---

### Scheduled Task Persistence and SYSTEM Execution — Correlated Detection

Persistence-focused detection engineering use case that correlates scheduled-task creation with later execution of the same task and confirms the resulting process execution as `NT AUTHORITY\SYSTEM` through Sysmon.

The exercise covered:

- Windows Task Scheduler Operational telemetry
- Event IDs `106`, `129`, `200`, `201`, and `102`
- Native Wazuh Rule `67014`
- Custom Wazuh Rules `100300`, `100301`, `100302`, and `100303`
- Same-task correlation using `win.eventdata.taskName`
- PID correlation between Task Scheduler Event ID `129` and Sysmon Event ID `1`
- Detection of `svchost.exe -s Schedule` as the parent service
- Process execution as `NT AUTHORITY\SYSTEM`
- High-integrity execution context analysis
- Progressive severity from Level 7/8 to Level 12 and Level 14
- MITRE ATT&CK `T1053.005 — Scheduled Task`
- SOC investigation and benign true-positive disposition

[View investigation](investigations/scheduled-task-persistence-system-execution/)

### PowerShell EncodedCommand and File Creation — Correlated Investigation

SOC investigation of a Base64-encoded PowerShell execution detected by Wazuh and correlated with the resulting Sysmon file-creation event.

The exercise covered:

- PowerShell `-EncodedCommand` execution
- Sysmon Event ID `1 — Process Create`
- Native Wazuh Rule `92057` — Level 12
- UTF-16LE Base64 decoding
- Sysmon Event ID `11 — File Create`
- Custom Wazuh Rule `100203` — Level 8
- Correlation using `ProcessGuid` and `ProcessId`
- MITRE ATT&CK `T1059.001 — PowerShell`
- SOC triage from detection through final disposition
- Benign true-positive classification after payload validation

[View investigation](investigations/powershell-encoded-command-file-creation-correlation/)

---



---

### Azure Microsoft Sentinel — Failed RDP Authentication Detection & Incident Response

Azure-hosted Windows Server authentication monitoring with Azure Monitor Agent, Log Analytics, KQL, and Microsoft Sentinel. A controlled test generated Windows Event ID 4625 failures, which were investigated in Microsoft Defender. The test incident was classified as **Benign Positive — Security testing** and resolved. The scheduled analytics rule was returned to its normal five-failure/ten-minute threshold.

[View the Azure Sentinel case study](investigations/azure-sentinel-rdp-failed-logons/)


### Azure Microsoft Sentinel — Entity Mapping Validation

Follow-up detection-engineering exercise documenting IP and Host mapping, validation of entities in the Microsoft Defender incident graph, investigation of a controlled authentication test, and incident closure.

[View Entity Mapping case study](investigations/azure-sentinel-entity-mapping/)

---

## Lab Environment

The environment includes:

- Windows endpoint (`CLIENT01`)
- Active Directory Domain Controller (`NTS-YTO-AD01`)
- Wazuh SIEM / security monitoring (`sec-wazuh01`)
- pfSense firewall
- Segmented virtual network
- Network traffic monitoring
- Security logs and alerts

## Activities

The lab includes practical exercises such as:

- Monitoring Windows authentication events
- Investigating failed login attempts
- Analyzing security alerts
- Creating and validating custom Wazuh rules
- Correlating events into higher-confidence detections
- Reviewing firewall and network logs
- Simulating controlled suspicious activity
- Identifying Indicators of Compromise (IOCs)
- Mapping detections to MITRE ATT&CK
- Performing SOC Tier 1 triage
- Reducing false positives and alert fatigue
- Documenting incident investigation steps

## Tools

- Wazuh
- Sysmon
- pfSense
- Windows Event Viewer
- Active Directory
- Wireshark
- VMware virtualization
- Windows Terminal / SSH
- TCP/IP
- Security logs

## Project Roadmap

- [x] Build initial lab architecture
- [x] Configure Wazuh monitoring
- [x] Connect Windows endpoint to Wazuh
- [x] Configure pfSense network segmentation
- [x] Generate and analyze Windows authentication events
- [x] Investigate Event ID 4625 failed logons
- [x] Investigate Event ID 4776 domain credential validation failures
- [x] Create custom Wazuh authentication rules
- [x] Build Event ID 4776 brute-force correlation (Rule 100101)
- [x] Build brute-force correlation for the same user
- [x] Correlate brute force with a subsequent successful logon
- [x] Map detections to MITRE ATT&CK T1110 and T1078
- [x] Validate detections in Wazuh Threat Hunting
- [x] Enable and validate Sysmon Event ID 3 network telemetry
- [x] Capture CLIENT01 HTTPS traffic through pfSense
- [x] Analyze TCP and TLS traffic with Wireshark
- [x] Correlate Wireshark session metadata with Sysmon Event ID 3
- [x] Validate Wazuh ingestion of the same network telemetry
- [x] Validate custom Event ID 3 rule logic with wazuh-logtest
- [x] Document live-alert limitation for Sysmon Event ID 3
- [x] Enable and investigate Sysmon Event ID 11 file creation
- [x] Build PowerShell suspicious-file creation detection
- [x] Correlate suspicious file creation with PowerShell script execution
- [x] Add same-user and temporary-path enrichment to correlated detections
- [x] Validate Level 14 high-confidence PowerShell alert in Wazuh Threat Hunting
- [x] Collect Windows Task Scheduler Operational telemetry
- [x] Detect scheduled-task creation and process launch events
- [x] Correlate creation and execution of the same scheduled task
- [x] Link Task Scheduler PID telemetry with Sysmon Event ID 1
- [x] Detect Task Scheduler process execution as NT AUTHORITY\\SYSTEM
- [x] Validate Level 14 Scheduled Task persistence alert in Wazuh Threat Hunting
- [x] Investigate Base64-encoded PowerShell execution and correlate it with Sysmon file creation
- [ ] Add pfSense firewall-focused detection use cases
- [ ] Build controlled beaconing / periodic network-traffic investigation
- [ ] Build additional SOC investigation playbooks
- [ ] Expand incident-response documentation

## Disclaimer

This lab is used exclusively for educational and defensive cybersecurity purposes in a controlled environment.
