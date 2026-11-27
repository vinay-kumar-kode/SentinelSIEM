# SentinelSIEM

A lightweight, Wazuh-style **Security Information and Event Management** system that you run on Kali Linux
(or any Linux box) with one command. Start it, open the dashboard, type `nmap 127.0.0.1` in another
terminal, and the attack appears in the dashboard's live security-events feed within a second. Each alert
carries a Wazuh-style rule level, a severity (Critical / High / Medium / Low) and its MITRE ATT&CK
tactic and technique.

> Project type: educational SIEM for VAPT / SOC labs. It is not a replacement for a production SIEM.

## What it does

| SIEM function | SentinelSIEM component |
|---|---|
| **Host intrusion detection** | Process monitor: kernel exec events catch offensive tools the moment they start (nmap, masscan, hydra, sqlmap, nikto, gobuster, msfconsole, msfvenom, john, hashcat, bettercap, responder, linpeas, reverse shells, nc listeners, …) |
| **Network IDS** | Built-in sensor (scapy) on every interface, loopback included: port scans with an nmap fingerprint, stealth/OS-detection probes, sweeps, floods, ARP spoofing, Metasploit exploits, shells, SQLi/XSS in HTTP, cleartext passwords |
| **File integrity monitoring** | SHA-256 checks of passwd/shadow/group, sudoers, SSH `authorized_keys`, cron, systemd units, PAM, `ld.so.preload`, shell start-up files, with a line diff of what changed |
| **Log analysis** | systemd journal (Kali's default), `/var/log/auth.log`, Apache/Nginx logs, syslog receiver (UDP+TCP 514) for other machines, HTTP ingest API |
| **Correlation** | 75 rules mapped to MITRE ATT&CK with Wazuh levels 0-15, thresholds, sequences (brute force → successful login), de-duplication |
| **Dashboard** | Overview, Threat Hunting, MITRE ATT&CK matrix, Incidents (triage + notes), Discover, File Integrity, Agents, Rules, Server status. Light and dark theme, live alert toasts, login |
| **Reporting** | CSV export of alerts, incidents and raw events; `data/alerts.json` (one JSON alert per line, like Wazuh's `alerts.json`) |

Everything runs offline (no CDN, no internet), so it also works on isolated host-only lab networks.

### Severity, the same bands as Wazuh

| Severity | Rule level | Examples |
|---|---|---|
| **Critical** | 15 or higher | `nmap -A` / `--script`, reverse shell, ARP spoofing, Metasploit backdoor exploits, login after brute force, sqlmap |
| **High** | 12 to 14 | `nmap` port scan, TCP port scan on the wire, stealth scan, hydra, SSH brute force, new user, sudoers / SSH key changes |
| **Medium** | 7 to 11 | ping sweep tools, nc listener, UDP scan, XSS, password crackers, privileged group change |
| **Low** | 0 to 6 | sudo to root, packet sniffer started, searchsploit, SSH banner grab |

## Quick start on Kali Linux

```bash
# 1. dependencies (normally already installed on Kali)
sudo apt install -y python3-flask python3-scapy

# 2. get the code
git clone https://github.com/vinay-kumar-kode/SIEM-Dashboard.git
cd SIEM-Dashboard

# 3. run it (root is needed for the network sensor and real-time process monitoring)
sudo python3 sentinel.py run
```

The terminal prints the dashboard address and the first login:

```
  Dashboard : http://192.168.56.102:8000/   (on this machine: http://127.0.0.1:8000/)
  Login     : admin / admin      change it:  python3 sentinel.py passwd admin
  Sensor    : ON   sniffing lo, eth0
  Processes : ON   real-time (kernel exec events)
  FIM       : ON   every 10s
  Logs      : ON   systemd journal
  Syslog    : ON   udp+tcp/514
```

Open **http://127.0.0.1:8000** in Firefox, log in with **admin / admin**, then change the password
(user menu → *Server status & password*, or `python3 sentinel.py passwd admin`).

To run it in the background instead: `sudo sh start.sh` (log in `data/sentinel.log`) and `sudo sh stop.sh`.

### Try it: detect nmap

Open a second terminal on Kali and run any of these, then watch the Overview page:

| Command | Alerts you get |
|---|---|
| `nmap 127.0.0.1` | **PROC-001** Port scanner executed (High, T1046 Network Service Discovery) + **NET-001** TCP port scan detected with *nmap SYN-scan fingerprint* (High) |
| `sudo nmap -A 127.0.0.1` | **PROC-002** Aggressive / scripted nmap scan (Critical, T1595.002) + **NET-003** Stealth scan / OS fingerprinting (High) |
| `nmap -sn 192.168.56.0/24` | **PROC-003** Host discovery tool (Medium, T1018) + **NET-002** sweep (ARP/ICMP) |
| `sudo nmap <IP>` 3 times, 30 s apart | **NET-011** Sustained scanning from one source (Critical, correlation) |
| `nc -lvnp 4444` | **PROC-012** Netcat listener (Medium, T1571) |
| `sudo cat /etc/shadow` | **PROC-021** Credential store accessed (High, T1003.008) |
| `sudo useradd hacker` | **PERS-001** New local user (High) + **FIM-001** user database modified |

`sudo sh tools/selftest.sh` runs a safe set of these against 127.0.0.1 for you.
`python3 tools/demo_logs.py` (with `--port 514`) replays a whole lab's worth of SSH/FTP brute force, DVWA SQLi/XSS/LFI,
sqlmap, dirb, account-manipulation and firewall logs.

## The dashboard

| Page | What it shows |
|---|---|
| **Overview** | Agents summary, Critical/High/Medium/Low alert tiles, module cards, a **live table of the latest security events**, alert level evolution, top MITRE techniques and tactics, top attackers and agents, alerts summary by rule, events ingested |
| **Threat Hunting** | Every rule hit with technique, tactic, description, level and rule ID; search box, severity filter, KPIs (total, level ≥ 12, authentication failures / successes), click a row for the full alert document (JSON) |
| **MITRE ATT&CK** | All 14 enterprise tactics as a matrix; each technique cell is shaded by its alert count; click a technique for its rules and alerts |
| **Incidents** | Alerts grouped by rule + attacker. Triage: Investigating / Close / False positive, assignee, analyst notes, evidence and related events |
| **Discover** | All raw events (logs, sensor, process monitor, FIM) with a histogram and expandable JSON rows |
| **File Integrity** | Recent file changes with a diff, and the list of monitored files with their hashes |
| **Agents** | Machines reporting to the SIEM (000 = this server), status, collectors, and copy-paste commands to add more |
| **Rules** | All 75 detection rules with level, MITRE mapping, logic and how to trigger each one in a lab |
| **Server status** | State of every module, pipeline statistics, database size, password change |

New alerts of level 7 or higher pop up as notifications on every page; the bell keeps the latest 40.
Links such as `#/hunting?det=12`, `#/incidents?inc=3` and `#/mitre?tech=T1046` open a specific alert, incident or technique.

### Search syntax (Threat Hunting and Discover)

```
process:nmap                 exact field match (case-insensitive)
level:>=12                   numeric comparison  (>, >=, <, <=)
technique:T1046              MITRE technique (prefix match, includes sub-techniques)
tactic:"Credential Access"   quotes for values with spaces
ip:192.168.56.101            source OR destination IP
agent:kali  source:procmon   AND of several conditions
user:*root*                  wildcard
"union select"               free text
-source:netsensor            exclude
```

Alert fields: `rule_id level severity tactic technique name agent source action src_ip dst_ip dst_port user process incident ip`.
Event fields: `agent source category action severity src_ip dst_ip dst_port user service process path pid method url status ua ip`.

## Adding other machines (agents)

The **Agents** page shows these commands with your SIEM's IP filled in.

```bash
# Metasploitable 2 / any old Linux: syslog + Apache, vsftpd, Samba logs
wget http://<SIEM>:8000/agent/forward_logs.sh -O /tmp/f.sh && sudo sh /tmp/f.sh <SIEM>

# Ubuntu / Debian / Kali with rsyslog
echo '*.* @<SIEM>:514' | sudo tee /etc/rsyslog.d/90-sentinelsiem.conf && sudo systemctl restart rsyslog

# anything else: HTTP JSON
curl -X POST http://<SIEM>:8000/api/ingest -H 'Content-Type: application/json' \
     -d '{"source":"sshd","message":"Failed password for root from 10.0.0.66 port 4242 ssh2"}'
```

Lab layouts: on a single Kali VM the sensor sees your own attack traffic and victims forward their logs to Kali.
With a separate SOC VM, set its VirtualBox adapter to *Promiscuous mode: Allow All* so the sensor sees the traffic
between the attacker and the victim. Allow UDP/TCP 514 and TCP 8000 into the SIEM.

## Command reference

```bash
sudo python3 sentinel.py run [options]        # start everything
python3 sentinel.py passwd [user]             # set a password (creates the user)
python3 sentinel.py ingest-pcap capture.pcap  # analyse a Wireshark capture offline
python3 sentinel.py ingest-file access.log --type apache
python3 sentinel.py reset                     # wipe all data and accounts (fresh lab)
```

| `run` option | Meaning |
|---|---|
| `--web-port 8000`, `--bind 0.0.0.0` | dashboard address (`--bind 127.0.0.1` = only this machine) |
| `--sniff any` | sensor interfaces: `any` (default when root), `eth0`, `eth0,lo` |
| `--bpf "host 192.168.56.101"` | limit what the sensor looks at |
| `--no-sniff`, `--no-procmon`, `--no-fim`, `--no-local-logs`, `--no-syslog` | turn a module off |
| `--fim-interval 10` | seconds between file-integrity scans |
| `--syslog-port 514` | syslog port (`5514` works without root) |
| `--tail FILE[:TYPE]` | also follow a log file (`auth`, `apache`, `vsftpd`, `syslog`, `auto`) |
| `--admin-password PW` | set the admin password at start-up |
| `--no-auth` | no login (isolated labs only) |
| `--token T` | require `X-Token: T` on `/api/ingest` |
| `--retention-days 30` | delete events older than this (0 = keep everything) |
| `--db data/sentinel.db` | database file (global option, before `run`) |

## Writing your own rule

Add a dict to `RULES` in `sentinelsiem/rules.py` and restart:

```python
{"id": "CUST-001", "name": "Telnet usage", "level": 8,
 "tactic": "Lateral Movement", "technique": "T1021 Remote Services",
 "description": "Someone connected to telnet (cleartext protocol).",
 "lab": "telnet <IP>",
 "match": {"source": "netsensor", "dst_port": 23}},
```

`match` supports equality, lists, regex `R(r"...")` and negation `"!field"`. `threshold`, `requires_prior` and `ignore`
give counting, sequence correlation and suppression (examples in the file). To recognise a new offensive tool, add its
name to `TOOLS` in `sentinelsiem/procmon.py`.

## How it works

```
 journald / auth.log ─┐
 syslog :514 (agents) ─┤                        ┌─> incidents  (grouped, triage)
 HTTP /api/ingest ─────┼─> parsers ─> pipeline ─> rule engine ─┼─> detections (one per hit)  ─> dashboard / alerts.json
 network sensor ───────┤      (normalized events)               └─> events     (everything)
 process monitor ──────┤
 file integrity ───────┘                         SQLite (data/sentinel.db)
```

```
sentinel.py                 command line (run, passwd, ingest-pcap, ingest-file, reset)
sentinelsiem/rules.py       75 detection rules (edit me)
sentinelsiem/engine.py      rule engine: thresholds, sequences, suppression, incidents
sentinelsiem/procmon.py     process monitor (kernel exec events / /proc)
sentinelsiem/sensor.py      network IDS (scapy)
sentinelsiem/fim.py         file integrity monitoring
sentinelsiem/collectors.py  pipeline, syslog, journald, file tail, retention
sentinelsiem/parsers.py     log parsing and normalization
sentinelsiem/db.py          SQLite schema
sentinelsiem/web.py         Flask: login + JSON API
sentinelsiem/static/        dashboard (HTML, CSS, JS, SVG charts; no external libraries)
agent/forward_logs.sh       log forwarder for victims
tools/                      self-test, demo log generator, demo pcap builder
docs/SOC_LAB_GUIDE.md       student exercises
data/                       created at run time: sentinel.db, alerts.json, secret.key, sentinel.log
```

## Security notes

- Dashboard login with salted password hashes, a 12-hour session cookie (HttpOnly, SameSite=Lax), and a limit of
  5 failed logins per minute per IP. Failed dashboard logins are themselves alerts (AUTH-001 brute force, AUTH-002 login after brute force).
- Every value from logs is HTML-escaped; a strict Content-Security-Policy forbids inline scripts. CSV exports neutralise
  spreadsheet formulas.
- Passwords seen on the wire are masked (`p*******`), and the content of `/etc/shadow` is never stored by FIM.
- The dashboard listens on all interfaces by default so lab VMs can reach it. Change the default password, or use
  `--bind 127.0.0.1` on untrusted networks.

## Troubleshooting

| Symptom | Fix |
|---|---|
| No network alerts | Start with `sudo`. Check *Server status*: the sensor must be ON. `--sniff any` covers loopback, so scans of 127.0.0.1 are seen |
| Process monitor says "poll" | You are not root; very short commands can be missed. Use `sudo` for real-time detection |
| Inside Docker / WSL | The process monitor detects this and switches to exec events + /proc scan automatically |
| `cannot bind port 514` | Another syslog daemon owns it, or no root: use `--syslog-port 5514` |
| Empty charts | Pick a wider time range (top right), e.g. *Last 7 days* or *All time* for imported pcaps |
| Forgot the password | `python3 sentinel.py passwd admin` |

## Limitations (good discussion points)

- No TLS inspection: HTTPS attacks are only visible through web server logs, not the sensor.
- Slow scans (`nmap -T0/-T1`) stay below the 10-second scan window. The process monitor still sees the nmap command.
- The process monitor sees what runs on the SIEM host itself; for other machines use their logs or the network sensor.
- The sensor inspects single TCP segments; payloads split across packets can be missed.

## Author

**Vinay Kumar Kode** · GitHub: https://github.com/vinay-kumar-kode · Repository: https://github.com/vinay-kumar-kode/SIEM-Dashboard
