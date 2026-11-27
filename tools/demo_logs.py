#!/usr/bin/env python3
"""
Attack-log simulator: sends realistic Metasploitable / Linux syslog lines to
SentinelSIEM so you can test the dashboard WITHOUT a lab (or demo it in class).

  python3 tools/demo_logs.py                    # -> 127.0.0.1:514
  python3 tools/demo_logs.py --siem 192.168.56.10 --scenario ssh
Scenarios: ssh, ftp, web, blind, sqlmap, dirb, xss, lfi, cmdi, post, accounts, firewall, all
"""
import argparse
import random
import socket
import time

ATTACKER = "192.168.56.102"
UA_FF = "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"


class Sender:
    def __init__(self, host, port, delay):
        self.addr = (host, port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.delay = delay
        self.n = 0

    def send(self, prog, msg, pri=38, pid=None):
        lt = time.localtime()
        ts = time.strftime("%b ", lt) + f"{lt.tm_mday:>2} " + time.strftime("%H:%M:%S", lt)
        tag = f"{prog}[{pid or random.randint(1000, 9999)}]" if pid is not False else prog
        self.sock.sendto(f"<{pri}>{ts} {tag}: {msg}".encode(), self.addr)  # sysklogd style: no hostname
        self.n += 1
        time.sleep(self.delay)

    def apache(self, path, status=200, ua=UA_FF, method="GET", ip=ATTACKER):
        now = time.strftime("%d/%b/%Y:%H:%M:%S +0530")
        line = f'{ip} - - [{now}] "{method} {path} HTTP/1.1" {status} {random.randint(200, 5000)} "-" "{ua}"'
        self.send("apache_access", line, pri=182, pid=False)


def ssh(s):
    print("[*] SSH brute force (msf ssh_login) followed by success")
    for u in ["root", "admin", "test", "oracle", "msfadmin"] * 2:
        if u in ("admin", "test", "oracle"):
            s.send("sshd", f"Invalid user {u} from {ATTACKER}")
        s.send("sshd", f"Failed password for {'invalid user ' if u in ('admin', 'test', 'oracle') else ''}{u} from {ATTACKER} port {random.randint(30000, 60000)} ssh2")
    s.send("sshd", f"Accepted password for msfadmin from {ATTACKER} port 44321 ssh2")
    s.send("sshd", "pam_unix(sshd:session): session opened for user msfadmin by (uid=0)")
    s.send("sudo", "msfadmin : TTY=pts/1 ; PWD=/home/msfadmin ; USER=root ; COMMAND=/bin/bash", pri=85)
    s.send("useradd", "new user: name=hacker, UID=1003, GID=1003, home=/home/hacker, shell=/bin/sh", pri=86)
    s.send("sshd", f"Did not receive identification string from {ATTACKER}")


def ftp(s):
    print("[*] FTP brute force (hydra) via vsftpd.log")
    for u in ["admin", "ftp", "root", "user", "test", "msfadmin"]:
        s.send("vsftpd_log", f'{time.strftime("%a %b %d %H:%M:%S %Y")} [pid {random.randint(3000, 4000)}] [{u}] FAIL LOGIN: Client "{ATTACKER}"', pri=182, pid=False)
    s.send("vsftpd_log", f'{time.strftime("%a %b %d %H:%M:%S %Y")} [pid 3999] [msfadmin] OK LOGIN: Client "{ATTACKER}"', pri=182, pid=False)


def web(s):
    print("[*] DVWA SQL injection (manual)")
    s.apache("/dvwa/login.php", 200, method="POST")
    for p in ["1", "1'", "1' OR '1'='1", "1' ORDER BY 2#", "1' UNION SELECT null, version()#",
              "1' UNION SELECT user, password FROM users#",
              "1' UNION SELECT table_name, null FROM information_schema.tables#"]:
        s.apache(f"/dvwa/vulnerabilities/sqli/?id={p.replace(' ', '+').replace('#', '%23').replace(chr(39), '%27')}&Submit=Submit")


def blind(s):
    print("[*] DVWA blind SQL injection")
    for p in ["1' AND 1=1#", "1' AND 1=2#", "1' AND SLEEP(5)#", "1' AND LENGTH(DATABASE())=4#",
              "1' AND ASCII(SUBSTRING(DATABASE(),1,1))>100#"]:
        s.apache(f"/dvwa/vulnerabilities/sqli_blind/?id={p.replace(' ', '%20').replace('#', '%23')}&Submit=Submit")


def sqlmap(s):
    print("[*] sqlmap automated scan")
    ua = "sqlmap/1.8.4#stable (https://sqlmap.org)"
    for i in range(25):
        payload = random.choice([f"1 AND {i}={i}", "1' AND SLEEP(5)-- -", f"1 UNION ALL SELECT NULL,CONCAT(0x7171,0x{i:02x}7178)-- -",
                                 f"1' AND (SELECT {i} FROM (SELECT(SLEEP(5)))a)-- -", "1' OR 1=1-- -"])
        s.apache(f"/dvwa/vulnerabilities/sqli/?id={payload.replace(' ', '%20')}&Submit=Submit", ua=ua)


def dirb(s):
    print("[*] dirb directory brute force")
    for w in ["admin", "backup", "cgi-bin", "config", "db", "images", "includes", "login", "old", "phpmyadmin",
              "private", "secret", "test", "tmp", "uploads", "wp-admin", "xmlrpc.php", ".git", ".svn", "server-status",
              "logs", "data", "dev", "api", "v1", "console", "manager", "shell", "web", "files", "dump", "sql"]:
        s.apache(f"/{w}/", 404, ua="Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1) dirb")
    s.apache("/", 200, ua="Mozilla/5.00 (Nikto/2.5.0) (Evasions:None) (Test:Port Check)")


def xss(s):
    print("[*] DVWA XSS")
    s.apache("/dvwa/vulnerabilities/xss_r/?name=%3Cscript%3Ealert(document.cookie)%3C/script%3E")


def lfi(s):
    print("[*] DVWA file inclusion")
    s.apache("/dvwa/vulnerabilities/fi/?page=../../../../../etc/passwd")


def cmdi(s):
    print("[*] DVWA command injection")
    s.apache("/dvwa/vulnerabilities/exec/?ip=127.0.0.1%3B+cat+/etc/passwd&Submit=Submit")


def post(s):
    print("[*] Post-exploitation: su to root")
    s.send("su", "Successful su for root by msfadmin", pri=37)
    s.send("su", "+ pts/2 msfadmin:root", pri=37)


def accounts(s):
    print("[*] Account manipulation: sudo failures, backdoor user in the sudo group, cleanup")
    s.send("sudo", "www-data : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh", pri=85)
    s.send("sudo", "www-data : user NOT in sudoers ; TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/sh", pri=85)
    s.send("useradd", "new user: name=backdoor, UID=1004, GID=1004, home=/home/backdoor, shell=/bin/bash", pri=86)
    s.send("usermod", "add 'backdoor' to group 'sudo'", pri=86)
    s.send("passwd", "pam_unix(passwd:chauthtok): password changed for backdoor", pri=86)
    s.send("userdel", "delete user 'oldadmin'", pri=86)


def firewall(s):
    print("[*] Firewall (ufw) blocks from an nmap scan")
    for port in random.sample(range(1, 1024), 25):
        s.send("kernel", f"[UFW BLOCK] IN=eth0 OUT= MAC=08:00:27:bb:bb:bb SRC={ATTACKER} DST=192.168.56.101 LEN=44 "
                         f"TOS=0x00 PREC=0x00 TTL=44 ID=31337 PROTO=TCP SPT=45000 DPT={port} WINDOW=1024 RES=0x00 SYN URGP=0",
               pri=4, pid=False)


SCEN = {"ssh": ssh, "ftp": ftp, "web": web, "blind": blind, "sqlmap": sqlmap, "dirb": dirb,
        "xss": xss, "lfi": lfi, "cmdi": cmdi, "post": post, "accounts": accounts, "firewall": firewall}

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--siem", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=514)
    ap.add_argument("--scenario", default="all", choices=["all"] + list(SCEN))
    ap.add_argument("--delay", type=float, default=0.05)
    a = ap.parse_args()
    s = Sender(a.siem, a.port, a.delay)
    for name, fn in SCEN.items():
        if a.scenario in ("all", name):
            fn(s)
    print(f"[+] sent {s.n} syslog lines to {a.siem}:{a.port}")
