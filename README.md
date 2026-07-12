# MultiOS-ActiveDirectory-DFIR-Detection-Lab
An isolated, multi-OS virtual laboratory simulating enterprise Active Directory infrastructure to evaluate multi-stage threat campaigns, design custom Suricata IDS/IPS signatures, and perform host-based DFIR artifact analysis.

## Project Overview & Technical Objective
This repository documents the production-grade engineering, deployment, and validation of an isolated, multi-OS virtual security laboratory. The primary objective of this sandbox is to build an environment simulating enterprise IT infrastructure, providing a deterministic testing ground to evaluate multi-stage threat campaigns, design custom network-level IDS/IPS defensive signatures, and execute host-based digital forensics and incident response (DFIR) artifact analysis[cite: 1, 2].

Rather than utilizing disconnected virtual machines, this architecture bridges real-world enterprise infrastructure monitoring with deep platform diagnostics[cite: 1, 2]. The entire lab environment was engineered natively on an **Ubuntu Linux host system** using **Oracle VM VirtualBox** as the hypervisor layer[cite: 1, 2].

---

## Repository Directory Structure
To maintain source control discipline, configurations, rulesets, and automation scripts are strictly organized:

```text
├── README.md                   # Master project documentation, tool definitions, and validation narrative
├── architecture/               # Network topology diagrams and vectorized network layout maps
├── screenshots/                # Evidence verification captures, telemetry logs, and dashboard views
├── configs/
│   ├── suricata/
│   │   └── suricata.yaml       # Tuned engine definitions and localized HOME_NET scoping variables
│   └── sysmon/
│       └── sysmonconfig.xml    # Advanced Sysmon schema for deep process lineage monitoring
├── rules/
│   └── local.rules             # Custom signature files featuring TCP SYN and SSH threshold drop controls
└── scripts/
    └── anomaly_detector.py     # Independent Python script for rolling standard deviation statistical modeling
```

---

## Lab Architecture & Network Blueprint

The network is engineered with absolute isolation barriers using a VirtualBox Host-Only network adapter to control internal traffic flow and prevent vulnerable services from leaking to external interfaces[cite: 1, 2]. The hypervisor DHCP server was manually disabled to maintain strict control over static IP addressing, ensuring consistent and reproducible telemetry aggregation across the subnet[cite: 1, 2].

### Time Synchronization Profile
All assets are normalized to the local timezone (**Australia/Perth, AWST, UTC+8**) to eliminate time drift, establish precise micro-temporal log correlation, and maintain chain-of-custody timing discipline across systems[cite: 1, 2].

| VM Name | Role / Component | Subnet IP Address | OS Platform | RAM Allocation | Storage |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **DFIR01** | Forensic Analyst Workstation & Adversary Simulation Point | `192.168.58.10` | Kali Linux | 4 GB | 60 GB |
| **Ubuntu Server** | Network Monitoring Sensor (Inline IDS/IPS Stack) | `192.168.58.20` | Ubuntu Server | 4 GB | 40 GB |
| **LX01** | Target Linux Workstation / Subnet Endpoint | `192.168.58.30` | Ubuntu Client | 2 GB | 20 GB |
| **DC01** | Centralized AD Domain Controller (`azwad.local`) | `192.168.58.40` | Windows Server 2019 | 4 GB | 60 GB |
| **WS01** | Target Corporate Workstation (Telemetry Node) | `192.168.58.50` | Windows 10 Pro | 4 GB | 60 GB |

### Vector Topology Diagram

Working on it...

---

## Detailed Tool Stack, Configurations, and Implementation Actions

### 1. Active Directory Domain Services (AD DS)
* **Purpose:** To establish a centralized authorization boundary, manage group policies, and log domain-wide authentication patterns[cite: 1].
* **Configuration Actions:** Installed the AD DS and DNS roles via Windows Server Manager on `DC01`[cite: 1]. Created a new forest infrastructure with the root domain `azwad.local`[cite: 1]. 
* **What Was Done:** Engineered corporate Organizational Units (OUs) for `Workstations`, `Servers`, and `Admins`[cite: 1]. Provisioned a custom security group named `IT-Admins`, an administrative user account `itadmin`, and a standard domain user `student1`[cite: 1]. Manually assigned static IPv4 parameters on `WS01`, pointing its primary DNS suffix to `DC01` (`192.168.58.40`), and successfully joined the workstation to the domain under local administrative rights[cite: 1].

### 2. Windows Event Forwarding (WEF) & WinRM
* **Purpose:** To centralize host security telemetry onto `DC01` without third-party agents, mirroring enterprise security collection[cite: 1].
* **Configuration Actions:** Initialized and configured the Windows Remote Management (WinRM) service on both `DC01` and `WS01`[cite: 1]. Added the `DC01` computer account directly into the local `Event Log Readers` built-in group on `WS01` to grant reading privileges[cite: 1].
* **What Was Done:** Applied manual Channel Access (CA) permission string hardening via `wevtutil` to allow the network service to forward highly protected Security logs[cite: 1]. Adjusted internal Windows Firewall parameters to permit the WinRM handshake[cite: 1]. Configured a collector-initiated event subscription on `DC01`, verifying that forensic telemetry from `WS01` actively logs into the centralized `Forwarded Events` container[cite: 1].

### 3. Microsoft Sysmon64
* **Purpose:** To extract granular, low-level endpoint telemetry missing from native Windows logs, such as process GUID creation maps, network sockets, and file hashes[cite: 1, 2].
* **Configuration Actions:** Deployed the Sysmon64 service from the administrative command line using a customized XML configuration file mapping (`configs/sysmonconfig.xml`)[cite: 2].
* **What Was Done:** Validated the file configuration with schema version 4.20 against the Sysmon driver version 4.91[cite: 2]. Monitored the `Microsoft-Windows-Sysmon/Operational` channel to verify active logging[cite: 2]. Triggered an obfuscated Base64 PowerShell simulation payload (`-EncodedCommand dwBoAGg...`), verifying that Sysmon peeled back the obfuscation to log the child target process `whoami.exe` alongside its MD5/SHA256 file hashes and parent process lineages[cite: 2].

### 4. Linux Audit Daemon (auditd)
* **Purpose:** To provide system-level auditing, access logging, and modification tracking across the Linux platform endpoint infrastructure[cite: 1].
* **Configuration Actions:** Installed and enabled the `auditd` service subsystem on the `LX01` workstation environment[cite: 1].
* **What Was Done:** Authored and injected a real-time system monitoring rule via the command line (`sudo auditctl -w /etc/passwd -p wa -k passwd_changes`) to watch for write or attribute changes on core account credential data[cite: 1]. Executed a verification test using `touch /etc/passwd`, and successfully queried the generated security trail using the `ausearch -k passwd_changes` tracking engine[cite: 1]. Additionally, modified the `systemd-journald` configuration state to `Storage=persistent` to prevent audit logs from wiping on a hypervisor reboot[cite: 1].

### 5. Suricata NIDS/IPS Engine
* **Purpose:** To enforce perimeter network visibility, analyze transport layer flags, and drop malicious traffic across lab subnets[cite: 2].
* **Configuration Actions:** Deployed Suricata version 8.0.3 on the dedicated Ubuntu Server gateway appliance[cite: 2]. Edited the global `suricata.yaml` file to explicitly define the `HOME_NET` address space as `[192.168.58.0/24]`[cite: 2].
* **What Was Done:** Configured a custom alert file (`rules/local.rules`) inside the engine layout[cite: 2]. Tested rule execution mapping via the `suricata -T` checking command to verify that `fast.log` and `eve.json` output channels loaded properly[cite: 2]. Swapped the hypervisor network driver acquisition state into an active inline prevention mode (`copy-mode: ips` via `af-packet` configurations) to enable packet dropping[cite: 2].
* **IPS Rules Implemented:** Engineered dynamic threshold drop criteria to block automated infrastructure exploitation attempts:
    * *SYN Reconnaissance Defense:* Engineered to discard inbound TCP traffic when an external asset exceeds a frequency threshold of 50 SYN packets within a rolling 10-second window[cite: 2].
        ```text
        drop tcp any any -> $HOME_NET any (msg:"SYN scan initial"; flags:S; threshold:type both, track by_src, count 50, seconds 10; sid:1000003; rev:1;)
        ```
    * *SSH Password Spray Defense:* Configured to restrict inbound connections after identifying 10 authentication attempts targeting port 22 within a 30-second boundary[cite: 2].
        ```text
        drop tcp any any -> $HOME_NET any (msg:"Excess SSH attempts to LX01"; threshold:type both, track by_src, count 10, seconds 30; sid:1000004; rev:1;)
        ```

### 6. Velociraptor (Endpoint Triage & Remote Interrogation)
* **Purpose:** Deployed to achieve rapid domain-wide incident triage, live remote hunting sweeps, and automated system asset collection across endpoints from a central forensic station[cite: 1].
* **Configuration Actions:** Configured the Velociraptor server framework natively on `DFIR01`, establishing communication ports on port 8000 and binding the local secure graphical interface dashboard to port 8889[cite: 1]. Generated client configuration files (`client.config.yaml`) embedded with cryptographically encrypted server signatures[cite: 1].
* **What Was Done:** Deployed the endpoint deployment configurations onto target hosts (`WS01` and `LX01`), verifying activePolling handshakes via green connection heartbeats on the server console[cite: 1]. Executed deep interrogations using custom Velociraptor Query Language (VQL) artifacts, processing running process states via `Windows.System.Pslist`[cite: 1] and collecting active persistence configurations via `Windows.System.TaskScheduler`[cite: 1].

### 7. Ingestion, Normalization, & Dashboarding (ELK Stack)
* **Purpose:** To build an enterprise Security Information and Event Management (SIEM) pipeline for search, analysis, and data normalization[cite: 2].
* **Configuration Actions:** Installed Elasticsearch, Logstash, Filebeat, and Kibana on an OpenJDK 17 environment[cite: 2]. Linked Kibana (`server.host: 0.0.0.0`) to run on port 5601 and mapped Logstash to listen on port 5044[cite: 2].
* **What Was Done:** Engineered custom pipeline parameters within `/etc/logstash/conf.d/` to ingest network streams[cite: 2]. Configured Filebeat to hook directly into Suricata’s `eve.json` logs, parsing raw data matrices into the standardized Elastic Common Schema (ECS) format[cite: 2]. Verified the index creation of over 57,000 document alerts and mapped fields like `source.ip` and `destination.ip`[cite: 2]. Developed a centralized Kibana Security Posture Dashboard compiling alert counts, interactive donut charts, and high-severity event tracking charts[cite: 2].

### 8. Advanced Digital Forensics (DFIR Stack)
* **Plaso Framework (`log2timeline`):** Ingested raw Master File Table records ($MFT) and Windows Registry hives (`SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `NTUSER.DAT`) extracted from bit-for-bit forensic images to sort and map over 1.7 million discrete event timestamps into a single, comprehensive CSV forensic timeline table (`final_timeline.plaso`)[cite: 1].
* **Volatility Framework:** Used to analyze raw volatile RAM captures[cite: 1]. Verified memory dumps using the `imageinfo` plugin, audited the process tree (`pslist`), tracked open network connections (`connections`), and ran `malfind` to flag hidden or hollowed injection processes that were marked as executable and read-write (`PAGE_EXECUTE_READWRITE`)[cite: 1].
* **Wireshark & NetworkMiner:** Used to analyze raw packet captures (`.pcap`)[cite: 1, 2]. Wireshark was used to analyze SMTP TCP streams and isolate Base64 authentication strings[cite: 1]. NetworkMiner was used to reconstruct files sent over the network stream, successfully recovering a document (`secretrendezvous.docx`) that revealed attacker maps and destination coordinates[cite: 1].

---

## Validated Defensive Scenarios (Proof of Work)

### Scenario A: Active Perimeter Threat Blocking (IPS Inline Drops)
To validate the prevention mechanics of the lab network, the Suricata sensor was tested under an active drop posture[cite: 2].

*   **The Signature Action:** Authored a high-velocity signature to stop network-wide stealth scanning:
    ```text
    drop tcp any any -> $HOME_NET any (msg:"SYN scan initial"; flags:S; threshold:type both, track by_src, count 50, seconds 10; sid:1000003; rev:1;)
    ```
*   **The Emulation:** Fired an aggressive, full 65,535-port stealth TCP SYN scan (`nmap -sS -p- -Pn`) from `DFIR01` targeting the `LX01` endpoint[cite: 2].
*   **The Evidence Outcome:** The inline IPS engine analyzed the packet velocities, matched the signature pattern, and discarded the traffic[cite: 2]. The attacker console logged the ports as closed, while the Suricata sensor logged live dropping updates marked with the explicit **`[wDrop]`** prevention tag in the fast log file[cite: 2].


### Scenario B: Post-Compromise Host Forensics & Timeline Reconstruction
An advanced multi-stage attack was simulated across the environment, including unauthorized RDP logons, administrative privilege escalation, and credential staging[cite: 1].

*   **The Evidence Capture:** Generated an exact bit-for-bit `.E01` disk image of the compromised drive and ran cryptographic MD5 hashes (`c1d89b4...`) to verify data integrity[cite: 1].
*   **Forensic Artifact Discovery:** Extracted the user registry hives[cite: 1]. Ingested data into the forensic timeline, highlighting exact execution paths of binaries inside the user's profile[cite: 1]. The script flagged the execution of `powershell.exe` recorded at exactly 08:25:00 via hidden `FeatureUsage\AppLaunch` keys and `MuiCache` system settings[cite: 1].
*   **Live Memory Carving:** Dumped volatile memory using `WinPmem` and ran Volatility's `hashdump` to extract local account NTLM password hashes from the registry structure[cite: 1].


### Scenario C: Behavioral Automation via Python Data Science
*   **The Analytics Script:** Wrote a modular automated parsing script (`scripts/anomaly_detector.py`) using the Pandas and NumPy data science libraries[cite: 2].
*   **The Logic Execution:** Ingested raw network flow records, processed timestamps, and established a 60-minute moving rolling baseline mean for authentication activities[cite: 2]. 
*   **The Result:** The system automatically identified volume anomalies—such as data exfiltration rushes and automated C2 beacon loops—while ignoring minor background user friction[cite: 2].

---

## MITRE ATT&CK Control Mapping
Defensive visibility and rule enforcement coverage are mapped directly across the adversary lifecycle:

| ATT&CK Tactic | Technique Implemented | Telemetry Source | Verification Artifact |
| :--- | :--- | :--- | :--- |
| **Initial Access** | Phishing (T1566) | Suricata Network Stream | Custom signature match in `fast.log`[cite: 1, 2] |
| **Execution** | PowerShell Scripting (T1059.001) | Sysmon (Operational Event ID 1) | Captured parent-child processes tree details[cite: 1, 2] |
| **Persistence** | Scheduled Task (T1053.005) / Registry Run Key (T1547.001) | Windows Security Auditing / Plaso Timeline | Registry hive extraction validation[cite: 1] |
| **Credential Access** | LSASS Memory Targeting (T1003.001) | Sysmon (ID 10) / Volatility Framework | Active detection rule logging[cite: 1, 2] |
| **Lateral Movement** | Remote Services / SMB Admin Shares (T1021) | Centralized WEF Ingestion (Event ID 4624) | Remote logon success logs[cite: 1, 2] |
```
