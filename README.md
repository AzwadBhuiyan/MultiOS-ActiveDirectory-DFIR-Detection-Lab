# Active Directory detection and forensics lab

[![Lab checks](https://github.com/AzwadBhuiyan/MultiOS-ActiveDirectory-DFIR-Detection-Lab/actions/workflows/lab-checks.yml/badge.svg)](https://github.com/AzwadBhuiyan/MultiOS-ActiveDirectory-DFIR-Detection-Lab/actions/workflows/lab-checks.yml)

A small company network on one computer: a Windows domain, Linux machines, a Kali attacker, a network sensor and a SIEM, cut off from the internet. I built it to practise both halves of an incident: noticing the attack, and proving afterwards what happened.

The detection rules, configurations and script in this repo are tested automatically on every push, with the real Suricata engine.

![Network diagram: Kali attacker, Ubuntu sensor, Ubuntu desktop, Windows domain controller and Windows workstation on one isolated subnet](architecture/network_topology.png)

| Machine | Role | Address | System | RAM |
|---|---|---|---|---|
| **DFIR01** | Attacker, and the workstation for forensics | `192.168.58.10` | Kali Linux | 4&nbsp;GB |
| **Ubuntu Server** | Network sensor: Suricata and the ELK stack | `192.168.58.20` | Ubuntu Server | 4&nbsp;GB |
| **LX01** | Linux workstation and scan target | `192.168.58.30` | Ubuntu Desktop | 2&nbsp;GB |
| **DC01** | Domain controller for `azwad.local`, collects Windows logs | `192.168.58.40` | Windows Server 2019 | 4&nbsp;GB |
| **WS01** | Domain workstation with Sysmon, the victim | `192.168.58.50` | Windows 10 Pro | 4&nbsp;GB |

**What each part watches**

- **Network:** Suricata 8 with custom rules, feeding an ELK dashboard (over 57,000 events indexed)
- **Windows:** Sysmon for process starts, hashes and parents. Windows Event Forwarding keeps a second copy of the Security log on DC01
- **Linux:** auditd on the account file
- **After the attack:** Velociraptor for live questions, Plaso for the disk timeline, Volatility for memory

Setup, step by step: **[Build guide](docs/build-guide.md)**

## Scenario A: the alert that did not block anything

I wrote Suricata rules with the action `drop`, scanned all 65,535 ports of LX01 with Nmap, and saw the alerts arrive. I took that as proof that the scan had been blocked. It had not.

Three details give it away:

1. The alerts were tagged `[wDrop]`. That is short for "**would** have dropped". An inline sensor writes `[Drop]`.
2. Nmap listed the ports as **closed**. A closed port has answered. If the packets had been dropped, Nmap would have said **filtered**.
3. The sensor had one network card and was listening on the side, as the diagram shows. It got a copy of the traffic, so there was nothing it could stop.

To be sure, the attacker, the target and both kinds of sensor are rebuilt as a test that anyone can run ([`tests/inline_demo.sh`](tests/inline_demo.sh)). Same rules, same scan of 1,000 ports:

| Sensor | Ports shown as open | Closed | Filtered | Tag in the log | Web page afterwards |
|---|---:|---:|---:|---|---|
| Passive, as in the lab | 1 | 999 | 0 | `[wDrop]` | still works |
| Inline | 1 | 195 | 804 | `[Drop]` | still works |

Inline, the sensor let the first connection attempts through, recognised the scan, and dropped most of the rest. Ordinary web traffic was not affected. The inline configuration is in [`suricata-ips.yaml`](configs/suricata/suricata-ips.yaml).

**The second mistake was in my SSH rule.** I had left out the port, so it counted connections to *every* service. A busy web page set off "Excess SSH attempts". The [fixed rule](rules/local.rules) looks at port 22 only. The [first version](rules/local-v1.rules) is kept, with a test that shows the false alarm.

> **The lesson:** an alert says that a rule matched, not that the attack was stopped. Check the result from the attacker's side as well.

## Scenario B: rebuilding a break-in on the workstation

I played an attack on WS01: remote desktop logons that should not have happened, a step up to administrator rights, and collecting credentials. Then I switched sides and investigated it.

1. **Preserve.** Took a bit-for-bit disk image (`.E01`) and recorded its MD5 hash, so any later change to the evidence would show. Captured memory with WinPmem while the machine was still on.
2. **Build the timeline.** Plaso combined the file system table and the registry hives (`SYSTEM`, `SOFTWARE`, `SAM`, `SECURITY`, `NTUSER.DAT`) into one timeline of more than 1.7 million events.
3. **Find the activity.** PowerShell showed up in the user's `FeatureUsage\AppLaunch` and `MuiCache` registry keys at 08:25:00. These keys tie the program to that user account. The time is when the key was last written, so it supports the timeline but does not prove the exact second on its own.
4. **Read the memory.** Volatility showed which programs were running, code placed inside other processes, and which local password hashes the attacker could have read.

Sysmon fills the gap that a disk image leaves. Running an encoded command such as `powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA` (it just says `whoami`) left a full trail: the command line, the parent and child process, and the hash of each file.

## Scenario C: finding trouble without a signature

Rules only find what somebody has already described. [`scripts/anomaly_detector.py`](scripts/anomaly_detector.py) looks at behaviour instead:

- **Volume spikes.** Compares what each machine sends with its own average over the previous 60 minutes. Catches large uploads.
- **Beacons.** Finds connections that repeat on a timer, the way malware calls home. People are irregular. Timers are not.

It reads a CSV or Suricata's own `eve.json`. On the [sample data](sample-data/flows.csv), a generated day of traffic with two problems hidden in it, it finds both and nothing else:

```text
$ python3 scripts/anomaly_detector.py sample-data/flows.csv
1,112 flows from 3 machines

Volume spikes
      machine                      time  bytes_out  average_before
192.168.58.50 2026-07-06 02:10:00+08:00  330043116            1194

Beacons
      machine       destination  connections  every_seconds  jitter
192.168.58.50 203.0.113.50:8443           72          300.9   0.011
```

## MITRE ATT&CK coverage

| Technique | How the lab covers it | Tested here |
|---|---|:---:|
| T1046 Network Service Discovery | Suricata rule 1000003, port scan | ✅ |
| T1110 Brute Force | Suricata rule 1000004, repeated SSH logins | ✅ |
| T1048 Exfiltration Over Alternative Protocol | Anomaly detector: volume spikes | ✅ |
| T1071 Application Layer Protocol | Anomaly detector: beacons to a control server | ✅ |
| T1136.001 Create Account: Local Account | auditd rule on `/etc/passwd` | ✅ |
| T1059.001 PowerShell | Sysmon event 1: command line and parent process | |
| T1003.001 LSASS Memory | Sysmon event 10: another process opens `lsass.exe` | |
| T1547.001 Registry Run Keys | Sysmon events 12 to 14, and the registry in the Plaso timeline | |
| T1053.005 Scheduled Task | Velociraptor artifact `Windows.System.TaskScheduler` | |
| T1021 Remote Services | Logon events (4624) forwarded to DC01 | |

✅ means GitHub runs an automated test of it on every push. The other rows, and scenario B, come from my work in the lab.

## Run the checks yourself

```bash
git clone https://github.com/AzwadBhuiyan/MultiOS-ActiveDirectory-DFIR-Detection-Lab.git
cd MultiOS-ActiveDirectory-DFIR-Detection-Lab
pip install -r requirements.txt
python3 -m pytest tests -v                 # rules, configs and detector

sudo apt install suricata nmap ethtool     # on a Linux machine you can experiment on
sudo bash tests/inline_demo.sh             # passive sensor against inline sensor
```

## Repository layout

```text
├── architecture/     Network diagram
├── configs/          Suricata (passive and inline), Sysmon, auditd
├── docs/             Build guide
├── rules/            Suricata rules: current, and the first version with its mistake
├── sample-data/      Generated flow records for the detector
├── scripts/          Anomaly detector and sample data generator
└── tests/            Automated checks, including the live inline test
```

## What I would do next

- Move the sensor inline in the virtual machines, using the configuration that the test proves.
- Turn the encoded PowerShell and LSASS events into alerts in Kibana, not just searchable logs.
- Give Kibana a login and TLS. It is open to the whole lab network, which only isolation makes acceptable.

## Safety

All attacks ran on my own virtual machines on an isolated network. Do not scan or attack systems that you do not own or have written permission to test.

Built by [Azwad Bhuiyan](https://www.linkedin.com/in/azwad-bhuiyan/). MIT licence.
