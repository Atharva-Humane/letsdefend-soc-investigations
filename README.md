# LetsDefend SOC Investigations
 
Three alert investigations from the LetsDefend SOC simulation, written up the way an L1/L2 analyst would hand them over: verdict, timeline, evidence, MITRE ATT&CK mapping, IOCs and remediation.
 
![Platform](https://img.shields.io/badge/Platform-LetsDefend-1f6feb?style=for-the-badge)
![Focus](https://img.shields.io/badge/Focus-Incident%20Investigation-2da44e?style=for-the-badge)
![Framework](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-8B0000?style=for-the-badge)
 
> **Disclaimer:** All three cases come from LetsDefend's simulated SOC environment, built for training. Hosts, users, IPs and artifacts belong to the lab scenarios. Nothing here is from a production environment.
 
---
 
## Cases at a glance

| # | Case | Scenario | Verdict | Key techniques | Evidence |
|---|------|----------|---------|----------------|--------|
| 1 | **SOC163** | Suspicious `certutil.exe` usage: post-exploitation discovery, tool download, subnet scanning | True Positive, host contained | T1218.010, T1105, T1046, T1552.001, T1059.001 | [PDF](https://github.com/Atharva-Humane/letsdefend-soc-investigations/blob/main/Sus%20Powershell.pdf.pdf) |
| 2 | **SOC176** | RDP brute force leading to a rogue local admin account | True Positive | T1110, T1021.001, T1136.001, T1078 | [PDF](https://github.com/Atharva-Humane/letsdefend-soc-investigations/blob/main/brute%20force.pdf.pdf) |
| 3 | **SOC140 (Phishing)** | Spoofed email, payload execution, scheduled task persistence | True Positive | T1566.002, T1204.002, T1053.005 | [PDF](https://github.com/Atharva-Humane/letsdefend-soc-investigations/blob/main/pishing%20email.pdf.pdf) |

---
 
## Skills demonstrated
 
- Alert triage and true/false positive verdicts
- Windows process lineage and command-line analysis
- Windows Event Log analysis (Event ID 4624 and related logon and account events)
- Email header analysis (SPF and DKIM validation)
- Threat intelligence enrichment (VirusTotal, AbuseIPDB) and reconciling conflicting results with host evidence
- Detection of LOLBin abuse (`certutil.exe`) and persistence (scheduled tasks, rogue local accounts)
- Scoping and lateral movement checks
- IOC extraction, MITRE ATT&CK mapping and containment and remediation planning
- Documenting evidence gaps and clock skew instead of forcing a clean timeline
 
---
 
## Case 1: SOC163, Certutil.exe abuse and post-exploitation
 
| Field | Details |
|-------|---------|
| Alert | SOC163, Suspicious Certutil.exe Usage (Event ID 113) |
| Date (simulated) | March 1, 2022 |
| Host | `EricProd` (`172.16.17.22`) |
| Severity | High |
| Verdict | True Positive, host contained |
 
### What happened
The alert fired on `certutil.exe` run with the `-f` flag. The process chain showed interactive, human-driven activity rather than an automated worm:
 
```
explorer.exe
 └── cmd.exe
      └── certutil.exe
```
 
### Attack timeline
 
| Phase | Activity | Examples |
|-------|----------|----------|
| 1. Local discovery | Identified the user, accounts, network config, services, processes and OS details | `whoami`, `net user`, `ipconfig /all`, `net Localgroup`, `net start`, `netstat`, `tasklist`, `systeminfo` |
| 2. Tool transfer (LOLBin abuse) | Used `certutil.exe` to download Nmap and Windows Exploit Suggester, renaming the files | `certutil.exe -urlcache -split -f <url> nmap.zip` and `check.py` |
| 3. Scanning and patch check | Scanned the internal network and checked for missing patches and privilege-escalation paths | `nmap -sV 192.168.0.0/24 -p 80`, `python3 check.py` |
| 4. Sweeps and credential search | Swept an internal range, viewed the ARP cache, searched files for passwords | `arp -a`, `findstr /si pass *.txt *.xml *.ini` |
| 5. Execution policy bypass | Launched PowerShell with the profile and execution policy bypassed | `powershell.exe -nop -exec bypass` |
 
### Correlated firewall telemetry
Firewall logs matched the endpoint commands: outbound downloads of the Nmap installer and the exploit-suggester script, followed by port 80 scanning traffic from `172.16.17.22` to `192.168.0.10`, `.12` and `.13`.
 
> **Telemetry note:** Firewall timestamps (13:36 to 13:43) are offset from the command history (10:11 to 21:36). I documented this as unverified clock or timezone skew rather than forcing the two sources into one timeline.
 
### MITRE ATT&CK mapping
 
| Tactic | Technique | ID |
|--------|-----------|----|
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 |
| Defense Evasion | Masquerading: Match Legitimate Name or Location | T1036.005 |
| Defense Evasion | System Binary Proxy Execution | T1218 |
| Defense Evasion | Deobfuscate/Decode Files or Information | T1140 |
| Command and Control | Ingress Tool Transfer | T1105 |
| Credential Access | Unsecured Credentials: Credentials in Files | T1552.001 |
| Discovery | System Owner/User Discovery | T1033 |
| Discovery | Account Discovery: Local Account | T1087.001 |
| Discovery | System Information Discovery | T1082 |
| Discovery | System Network Configuration Discovery | T1016 |
| Discovery | System Network Connections Discovery | T1049 |
| Discovery | Process Discovery | T1057 |
| Discovery | System Service Discovery | T1007 |
| Discovery | Network Service Discovery | T1046 |
 
### Indicators of compromise
 
| Type | Value |
|------|-------|
| Source host | `EricProd` (`172.16.17.22`, source port `14552`) |
| Download destinations | `45.33.49.119`, `185.199.109.133` |
| Internal scan targets | `192.168.0.10`, `192.168.0.12`, `192.168.0.13` (port 80); `192.168.1.58` to `192.168.1.74` |
| URLs | `https://nmap.org/dist/nmap-7.92-setup.exe`, `https://raw.githubusercontent.com/AonCyberLabs/Windows-Exploit-Suggester/master/windows-exploit-suggester.py` |
| Abused binary | `C:/Windows/System32/certutil.exe` (MD5 `f17616ec0522fc5633151f7caa278caa`) |
| Staged files | `nmap.zip`, `check.py` |
 
### Response and lessons
- **Containment:** Host isolated through Endpoint Security (Request Containment).
- **Remediation:** Remove the staged files and any Nmap components, rotate credentials exposed on the host, audit matching `.txt`, `.xml` and `.ini` files.
- **Detection ideas:** Alert on `certutil.exe` with `-urlcache`, `-split` or `-f`; on `powershell.exe -nop -exec bypass`; and on `findstr /si pass`.
- **Open item:** Investigate initial access before 10:11 and verify clock synchronisation between the firewall and endpoint.
- **Lesson:** A legitimate, signed Windows binary can still be abused. The download destinations were ordinary sites, so the signal was the behaviour, not the reputation.
 
---
 
## Case 2: SOC176, RDP brute force and privilege escalation
 
| Field | Details |
|-------|---------|
| Alert | SOC176 |
| Verdict | True Positive |
| Attack vector | RDP brute force (external to internal) |
| Targeted user | `Matthew` |
| Source IP | `218.92.0.56` (external) |
| Lateral movement | None observed |
 
### What happened
An external address made repeated failed RDP logons against the `Matthew` account. Windows Event ID **4624** then showed a successful logon right after the failures. On the endpoint, command-line history showed the attacker spawning `cmd.exe` and using `net.exe` to:
 
1. Create a new local account, `letsdefend`, so access would survive a password reset on `Matthew`.
2. Add `letsdefend` to the local **Administrators** group, giving full control of the host.
 
Surrounding Windows background processes were reviewed and ruled out as normal operating system activity.
 
### Scope check
Outbound and internal connections from the endpoint were reviewed in Log Manager. There was no pivoting to other hosts or accounts, so the incident was scoped to a single endpoint.
 
### Threat intelligence: conflicting signals
 
| Source | Result |
|--------|--------|
| AbuseIPDB | Low or zero recent reports |
| VirusTotal | Flagged as malicious |
 
The reputation tools disagreed. The IP was confirmed as an active threat by combining the VirusTotal detections with the malicious behaviour observed on the endpoint, not by trusting either tool alone.
 
### MITRE ATT&CK mapping
 
| Tactic | Technique | ID |
|--------|-----------|----|
| Credential Access | Brute Force | T1110 |
| Initial Access / Lateral Movement | Remote Services: Remote Desktop Protocol | T1021.001 |
| Defense Evasion / Persistence | Valid Accounts | T1078 |
| Persistence | Create Account: Local Account | T1136.001 |
 
### Indicators of compromise
 
| Type | Indicator | Description |
|------|-----------|-------------|
| IP address | `218.92.0.56` | External source of the brute force |
| Local account | `letsdefend` | Rogue administrator account created for persistence |
| Processes | `cmd.exe`, `net.exe` | Used to create the account and change group membership |
| Event ID | `4624` | Successful logon after the failures |
 
### Response
- **Performed in the lab:** Isolated the endpoint.
- **Recommended in production:** Block `218.92.0.56` at the perimeter, delete `letsdefend` and audit the Administrators group, force a password reset for `Matthew`.
- **Hardening:** Remove public-facing RDP (use a VPN and enable NLA), enforce MFA and account lockout thresholds, sweep scheduled tasks, startup entries and services before restoring the host, and verify NTP synchronisation across endpoints.
 
---
 
## Case 3: Spoofed phishing email to scheduled task persistence
 
| Field | Details |
|-------|---------|
| Scenario | Spoofed phishing email leading to payload execution and scheduled task persistence |
| Date (simulated) | September 26, 2023 |
| Host | `rachel` (Windows) |
| Severity | High |
| Verdict | True Positive |
 
### What happened
1. **Initial access:** An email from `may.vn@ctsfreight.com.sg`, sent from SMTP IP `79.110.48.251`, carried a download link. Header analysis showed both **SPF and DKIM failed**, confirming the sender was spoofed.
2. **Execution:** `explorer.exe` launched `59Bggwqtmb5EV3H.exe` (PID 4692) from `C:\Users\LetsDefend\Downloads\`.
3. **Persistence:** The payload spawned `schtasks.exe` (PID 4120) to register the scheduled task `LiXtNjGagNEER` from an XML template.
 
All findings came from static log inspection and header analysis, without detonating the binary.
 
> **Timestamp note:** The email header time (11:00 AM) and the endpoint process logs (08:35 to 08:36) come from different sources with unsynchronised clocks, so they are not directly comparable. The sequence was established from process lineage (`explorer.exe` → payload → `schtasks.exe`), not from the email timestamp.
 
### MITRE ATT&CK mapping
 
| Tactic | Technique | ID |
|--------|-----------|----|
| Initial Access | Phishing: Spearphishing Link | T1566.002 |
| Execution | User Execution: Malicious File | T1204.002 |
| Persistence / Execution / Privilege Escalation | Scheduled Task/Job: Scheduled Task | T1053.005 |
 
### Indicators of compromise
 
| Type | Value |
|------|-------|
| Host | `rachel` |
| Sender / Return-Path | `may.vn@ctsfreight.com.sg` |
| SMTP IP | `79.110.48.251` |
| File | `59Bggwqtmb5EV3H.exe` |
| Scheduled task | `LiXtNjGagNEER` |
 
### Recommended response
- **Containment:** Isolate `rachel`, terminate PID 4692 and PID 4120.
- **Eradication:** Delete the scheduled task and its XML template, remove the executable, purge the email from all mailboxes.
- **Blocking:** Block the sender, the SMTP IP, the malicious download URL and the payload hash (once collected). Enforce strict SPF, DKIM and DMARC reject policies at the email gateway.
 
### Limitations
The file hash (MD5/SHA-256) was not recorded during this walkthrough, and the Network, Terminal and Browser History tabs were not checked for secondary downloads or C2 activity.
 
---
 
## Repository structure
 
```
letsdefend-soc-investigations/
├── README.md
└── reports/
    ├── SOC163_Certutil_Abuse.pdf
    ├── SOC176_RDP_Brute_Force.pdf
    └── Phishing_Scheduled_Task_Persistence.pdf
```
 
## Related work
 
- [Active Directory SOC Lab](https://github.com/Atharva-Humane/active-directory-soc-lab): Splunk and Sysmon detection lab with Atomic Red Team simulations
- [Profile and portfolio](https://github.com/Atharva-Humane)
 
---
 
*Atharva Humane | CompTIA Security+ (SY0-701) | [LinkedIn](http://www.linkedin.com/in/atharva-humane-6715232b3)*
 
