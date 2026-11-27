# SOC Lab: Detecting Your Own Attacks with SentinelSIEM

**Goal:** you've attacked Metasploitable as the Red Team. Now switch seats and work as the Blue Team / SOC
analyst: collect the evidence, triage the alerts, build the attack timeline and write an incident report.

**Setup**
1. Start SentinelSIEM on Kali: `sudo python3 sentinel.py run` (or `sudo sh start.sh`), then open
   `http://<SIEM-IP>:8000` and log in.
2. On Metasploitable: `wget http://<SIEM-IP>:8000/agent/forward_logs.sh -O /tmp/f.sh && sudo sh /tmp/f.sh <SIEM-IP>`
3. Check data is arriving: **Discover** → search `forwarder installed`. The green dot in the header shows the
   live event rate, and **Agents** lists Metasploitable as *Active*.
4. Note the IPs: Kali = ________  Metasploitable = ________  SIEM = ________

Before each exercise, write down the **time** you start the attack. You'll need it to correlate later.

---

## Exercise 1: Reconnaissance (Discovery)
Run: `nmap -sn <network>`, `sudo nmap -sS <IP>`, `sudo nmap -sV -O <IP>`, `whatweb http://<IP>`

1. Which alerts fired? Note rule ID, level, severity and MITRE technique for each (**Threat Hunting**).
2. The same nmap run produced a **PROC-** and a **NET-** alert. What is the difference between host-based
   (process monitor) and network-based (sensor) detection? Which one would still work if the attacker
   scanned from a machine you do not control?
3. Open the **TCP port scan detected** alert. How many distinct ports were seen in 10 s? Why does the message
   say *nmap SYN-scan fingerprint*?
4. Run `sudo nmap -sS -T1 -p 1-50 <IP>`. Which of the two detections still fires? What does this tell you
   about threshold-based network detection?
5. Which log source detected the `nmap -sV` banner grab of SSH (SSH-003), and why does `-sV` leave traces in
   the SSH log?

## Exercise 2: Passive and active sniffing
Run the ARP spoofing lab with bettercap. Then log into FTP and DVWA from another machine.

1. Open the **ARP spoofing** alert. Which IP was impersonated, and which MAC/IP did the attack come from?
2. Search `action:cleartext_creds` in **Discover**. Which protocols leaked credentials? Why is the password
   masked in the SIEM, and why is that good practice?
3. Recommend two controls that would prevent the attack (e.g. Dynamic ARP Inspection, static ARP for the
   gateway, HTTPS/SFTP).

## Exercise 3: Brute force → compromise
Run: `msfconsole` → `auxiliary/scanner/ssh/ssh_login` (or hydra) with a wordlist that contains `msfadmin`.

1. Which alerts fired, and in what order? Build a timeline: tool started (PROC-004 / PROC-008), first failed
   login, threshold reached (SSH-001), successful login (AUTH-002).
2. Why is **AUTH-002 Successful login after brute force** level 15 (critical) while SSH-001 is level 12?
3. SSH is encrypted. How could **NET-008** detect the brute force from the network anyway?
4. Search `source:sshd src_ip:<KALI>` in Discover. How many attempts were made? Export the CSV for your report.

## Exercise 4: Metasploit exploitation
Run, one at a time: `exploit/unix/ftp/vsftpd_234_backdoor`, `exploit/multi/samba/usermap_script`,
`exploit/unix/irc/unreal_ircd_3281_backdoor`. Type `id` and `whoami` in each shell.

| Exploit | Alert(s) | CVE | Evidence (what exactly was seen?) | Shell port |
|---|---|---|---|---|
| vsftpd | | | | |
| Samba | | | | |
| UnrealIRCd | | | | |

1. In the vsftpd case, what string in the FTP USER command triggers the backdoor?
2. For usermap_script, the **Connection on backdoor/shell port** alert has the *victim* as source. Explain
   why (bind shell vs reverse shell).
3. Change the payload's LPORT to 443. Which alert disappears? How would a real SOC still catch it?

## Exercise 5: Web attacks (DVWA, security = low)
Run: manual SQLi, blind SQLi, then `sqlmap -u "<url>" --cookie="<cookie>" --batch --dbs`

1. Compare WEB-001, WEB-002 and WEB-003. What distinguishes each? (Look at **Detection logic** in the alert panel.)
2. Search `category:web source:apache` and `category:web source:netsensor` in Discover. Why do you see the same
   request twice? Which source would still work if DVWA used HTTPS?
3. Find the exact payload that dumped the `users` table.
4. Set DVWA security to *high* and repeat. Do the alerts still fire? (Detection ≠ prevention.)

## Exercise 6: Post-exploitation on the SIEM host
On Kali: `sudo useradd labuser`, `sudo usermod -aG sudo labuser`, `sudo cat /etc/shadow`, `nc -lvnp 4444`.
Then clean up with `sudo userdel labuser`.

1. Which alerts came from logs, which from the process monitor and which from **File Integrity**?
2. Open the FIM change of `/etc/group`. What exactly changed? Why does SentinelSIEM not show a diff for
   `/etc/shadow`?
3. Find these alerts in the **MITRE ATT&CK** matrix. Which tactics are now covered?

## Exercise 7: Write a detection rule
Add a rule to `sentinelsiem/rules.py` that detects **any connection to Telnet (port 23)** or a **MySQL login
from a remote host (3306)**. Give it a level and a MITRE technique, restart, trigger it, and screenshot the alert.

## Exercise 8: Incident report (deliverable)
Pick the most serious incident you produced and triage it on the **Incidents** page: set it to
*Investigating*, assign it to yourself, write analyst notes, then *Close*. Submit a 1 to 2 page report with:

* Executive summary (2 to 3 sentences, non-technical)
* Timeline (timestamps from the SIEM)
* Indicators of compromise: attacker IP, ports, payloads, accounts, tools
* MITRE ATT&CK mapping (tactic → technique) from the alerts
* Impact assessment and containment / remediation recommendations
* Screenshots: Overview, the alert panel, the MITRE matrix, Threat Hunting results
* Attach the exported `sentinelsiem_incidents.csv`

---

### Analyst cheat sheet
| Question | Where to look |
|---|---|
| What's happening right now? | Overview → Latest security events, severity tiles, notifications bell |
| Everything one IP did | click the IP, or Threat Hunting `ip:<addr>` |
| Which tools were run on the box? | Threat Hunting `source:procmon` |
| Was the attack successful? | AUTH-002, NET-006, EXP-004, PROC-011, PRIV-002, PERS-001, FIM-003 |
| Raw evidence | Alert panel → Full log, Incident → Evidence and Related events, Discover |
| Report data | Export CSV on Threat Hunting, Incidents and Discover |
