# Build guide

How the lab is put together, machine by machine. I set up the Windows parts through Server Manager and the other graphical tools. The commands below do the same thing and are easier to repeat.

The files in `configs/`, `rules/` and `scripts/` were written afterwards from the description of the lab, so that someone else can repeat the setup. They are not exports from the virtual machines.

- [1. Network and virtual machines](#1-network-and-virtual-machines)
- [2. Active Directory](#2-active-directory)
- [3. Central Windows logs with Event Forwarding](#3-central-windows-logs-with-event-forwarding)
- [4. Sysmon on the workstation](#4-sysmon-on-the-workstation)
- [5. auditd on Linux](#5-auditd-on-linux)
- [6. Suricata network sensor](#6-suricata-network-sensor)
- [7. ELK stack](#7-elk-stack)
- [8. Velociraptor](#8-velociraptor)
- [9. Disk, memory and packet analysis](#9-disk-memory-and-packet-analysis)

## 1. Network and virtual machines

Host: Ubuntu Linux with Oracle VirtualBox. The five machines need 18 GB of RAM in total, so run only the ones you need if the host is small.

1. Create a **host-only network** `192.168.58.0/24` and turn its DHCP server off. Every machine gets a fixed address, so the same address always means the same machine in the logs.
2. Attach each VM to that network only. Nothing in the lab can reach the internet, and nothing outside can reach the lab.
3. Set promiscuous mode to **Allow All** on the sensor's network card. Without it, VirtualBox hides traffic between the other machines and Suricata sees almost nothing.
4. Set every machine to **Australia/Perth (AWST, UTC+8)** and check the clocks. Rebuilding a timeline across machines only works if they agree on the time.

## 2. Active Directory

On DC01 (Windows Server 2019, `192.168.58.40`):

```powershell
Install-WindowsFeature AD-Domain-Services -IncludeManagementTools
Install-ADDSForest -DomainName "azwad.local" -InstallDns

# After the restart: organisational units, one admin group, one admin, one normal user
"Workstations", "Servers", "Admins" | ForEach-Object { New-ADOrganizationalUnit -Name $_ }
New-ADGroup -Name "IT-Admins" -GroupScope Global -Path "OU=Admins,DC=azwad,DC=local"

$password = Read-Host -AsSecureString "Password for the lab users"
New-ADUser -Name "itadmin"  -SamAccountName "itadmin"  -AccountPassword $password -Enabled $true
New-ADUser -Name "student1" -SamAccountName "student1" -AccountPassword $password -Enabled $true
Add-ADGroupMember -Identity "IT-Admins" -Members "itadmin"
```

On WS01 (Windows 10 Pro, `192.168.58.50`), point DNS at the domain controller first. If DNS is wrong, joining the domain fails.

```powershell
New-NetIPAddress -InterfaceAlias "Ethernet" -IPAddress 192.168.58.50 -PrefixLength 24
Set-DnsClientServerAddress -InterfaceAlias "Ethernet" -ServerAddresses 192.168.58.40
Add-Computer -DomainName "azwad.local" -Restart
```

## 3. Central Windows logs with Event Forwarding

Goal: Security events from WS01 arrive on DC01 without installing an agent. Attackers often clear the logs on the machine they break into, so a second copy matters.

On WS01, the machine that sends:

```bat
winrm quickconfig -quiet

rem Let the collector read event logs on this machine
net localgroup "Event Log Readers" AZWAD\DC01$ /add

rem The Security log is protected separately. This adds read access for Network Service (S-1-5-20),
rem the account that WinRM runs under. The rest is the Windows default.
wevtutil sl Security /ca:O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)(A;;0x1;;;S-1-5-20)
```

On DC01, the machine that collects:

```bat
wecutil qc /quiet
```

Then open **Event Viewer > Subscriptions > Create Subscription**, choose **Collector initiated**, add WS01, and select the Security log. Events appear under **Windows Logs > Forwarded Events**. If nothing arrives, right-click the subscription and check **Runtime Status**. Access denied usually means the Security log permission above is missing.

## 4. Sysmon on the workstation

Windows does not record full command lines, file hashes or parent processes by default. Sysmon does.

```bat
Sysmon64.exe -accepteula -i sysmonconfig.xml
```

Config: [`configs/sysmon/sysmonconfig.xml`](../configs/sysmon/sysmonconfig.xml). A quick test that it works:

```powershell
powershell.exe -EncodedCommand dwBoAG8AYQBtAGkA
```

The encoded text is just `whoami`. Attackers encode commands to hide them from people reading logs. In **Applications and Services Logs > Microsoft > Windows > Sysmon > Operational**, event 1 shows `powershell.exe` with the encoded command line, followed by `whoami.exe` with `powershell.exe` as its parent, plus the MD5 and SHA-256 hash of each.

## 5. auditd on Linux

On LX01, watch the account file for changes:

```bash
sudo apt install auditd
sudo cp configs/auditd/lab.rules /etc/audit/rules.d/
sudo augenrules --load
sudo touch /etc/passwd                 # harmless change of the file's timestamp
sudo ausearch -k passwd_changes -i     # shows who did it, when, and with which program
```

I also set `Storage=persistent` in `/etc/systemd/journald.conf`, so the system journal survives a reboot.

## 6. Suricata network sensor

On the Ubuntu Server (`192.168.58.20`), Suricata 8.0.3:

```bash
sudo cp rules/local.rules /etc/suricata/rules/
sudo suricata -T -c configs/suricata/suricata-ids.yaml            # check config and rules first
sudo suricata -c configs/suricata/suricata-ids.yaml --af-packet=enp0s3
tail -f /var/log/suricata/fast.log
```

From DFIR01 (Kali), create something to detect:

```bash
nmap -sS -p- -Pn 192.168.58.30
```

- [`suricata-ids.yaml`](../configs/suricata/suricata-ids.yaml) is the passive sensor. It listens on one card and can only raise alerts. This is how the lab ran.
- [`suricata-ips.yaml`](../configs/suricata/suricata-ips.yaml) is the inline sensor. It sits between two cards and can really block. See [scenario A](../README.md#scenario-a-the-alert-that-did-not-block-anything) for why the difference matters.

## 7. ELK stack

Elasticsearch, Logstash, Filebeat and Kibana, on OpenJDK 17.

| Part | Job in the lab | Port |
|---|---|---|
| Filebeat | Reads Suricata's `eve.json` and ships each line | |
| Logstash | Turns raw lines into named fields that follow the Elastic Common Schema, such as `source.ip` and `destination.ip` | 5044 |
| Elasticsearch | Stores and searches the events (over 57,000 documents in my run) | 9200 |
| Kibana | Dashboard with alert counts, alert types and high-severity events | 5601 |

I set `server.host: 0.0.0.0` so Kibana could be opened from another lab machine. That is acceptable only because the network is isolated. Anywhere else, Kibana needs a login and TLS.

## 8. Velociraptor

Velociraptor asks many machines the same question at once and collects the answers. The server runs on DFIR01, with agents on WS01 and LX01.

```bash
velociraptor config generate -i                                          # interactive: ports, addresses
velociraptor --config server.config.yaml config client > client.config.yaml
velociraptor --config server.config.yaml frontend -v                     # agents on 8000, web page on 8889
```

Artifacts I used on WS01:

- `Windows.System.Pslist`: what is running right now
- `Windows.System.TaskScheduler`: scheduled tasks, a common way for attackers to stay after a restart

The client configuration contains the server's certificate and keys, so it is not in this repo.

## 9. Disk, memory and packet analysis

**Timeline of everything on a disk.** Plaso reads the file system table, registry and logs from a disk image and sorts every timestamp it finds.

```bash
log2timeline.py --storage-file final_timeline.plaso evidence.E01
psort.py -o l2tcsv -w final_timeline.csv final_timeline.plaso
```

The `.plaso` file is a database. `psort.py` turns it into a CSV that opens in a spreadsheet. Mine held more than 1.7 million events, so filter by time before reading.

**Memory.** Some evidence only exists while the machine is on. I captured memory with WinPmem and read it with Volatility: the process list, network connections, code injected into other processes (`malfind`), and the local password hashes that were readable in memory (`hashdump`). `malfind` also flags harmless programs that generate code while they run, so each hit needs a second look.

**Packets.** To practise with Wireshark and NetworkMiner I used a public exercise, not lab traffic: "Ann Skips Bail", puzzle 2 of the [Network Forensics Puzzle Contest](https://forensicscontest.com/). From the capture I read the Base64 login in the email session and recovered the attached document.
