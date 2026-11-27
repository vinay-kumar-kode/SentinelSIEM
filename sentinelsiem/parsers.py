"""
Parsers: turn raw log lines into normalized events.

Every event is a dict with (some of) these fields:
  ts, host, source, category, action, severity, src_ip, dst_ip, dst_port,
  user, service, method, url, status, user_agent, path, process, pid, message, raw

Supported inputs
  * syslog (RFC3164 / RFC5424, with or without <PRI>, with or without hostname)
  * systemd journal entries (see collectors.follow_journald)
  * sshd / sshd-session, su, sudo, pkexec, login/telnet      (auth logs)
  * useradd, userdel, usermod, gpasswd, passwd, chpasswd      (account changes)
  * vsftpd                                                    (vsftpd.log or syslog)
  * Apache / Nginx "combined" access logs                     (DVWA, Mutillidae, ...)
  * kernel firewall lines (ufw / iptables LOG: SRC= DST= DPT=)
  * anything else is kept as a generic event (first IP found = src_ip)
"""
import os
import re
import time
from urllib.parse import unquote_plus

IP_RE = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")

SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?"
    r"(?:1 (?P<iso>\S+) (?P<h5424>\S+) (?P<app5424>\S+) \S+ \S+ (?:-|\[.*?\]) ?"  # RFC5424
    r"|(?P<bsd>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{1,2}:\d\d:\d\d)\s+)?"                     # RFC3164 timestamp
    r"(?P<rest>.*)$",
    re.S,
)
# "host prog[pid]: msg"  or  "prog[pid]: msg"
HOST_TAG_RE = re.compile(r"^(?P<host>[\w.\-]+)\s+(?P<tag>[\w./\-]+?)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$", re.S)
TAG_RE = re.compile(r"^(?P<tag>[\w./\-]+?)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$", re.S)

APACHE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S+)[^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<agent>[^"]*)")?'
)

# ---- auth.log patterns ------------------------------------------------------
SSH_PROGS = ("sshd", "sshd-session", "sshd-auth")   # OpenSSH 9.8+ logs as sshd-session
SSH_FAIL = re.compile(r"Failed (?:password|publickey|none|keyboard-interactive/pam) for (?:invalid user )?(\S+) from ([\d.]+) port (\d+)")
SSH_OK = re.compile(r"Accepted (\S+) for (\S+) from ([\d.]+) port (\d+)")
SSH_INVALID = re.compile(r"Invalid user (\S*) from ([\d.]+)")
SSH_PROBE = re.compile(r"(?:Did not receive identification string|Bad protocol version identification.*?|Protocol major versions differ.*?|banner exchange.*?) from ([\d.]+)")
PAM_FAIL = re.compile(r"authentication failure;.*?rhost=(\S*)(?:\s+user=(\S+))?")
LOGIN_FAIL = re.compile(r"FAILED LOGIN \(\d+\) on '?([^' ]+)'? FROM '?([^' ]+)'? FOR '?([^',]+)")
ROOT_LOGIN = re.compile(r"ROOT LOGIN\s+on '?([^' ]+)'?(?: FROM '?([^' ]+))?")
# su: "Successful su for root by msfadmin" | "+ pts/2 msfadmin:root" | "(to root) kali on pts/0"
SU_OK = re.compile(r"(?:Successful su for (\S+) by (\S+)|^\+ \S+ (\S+):(\S+)|^\(to (\S+)\) (\S+) on)")
SU_FAIL = re.compile(r"(?:FAILED SU \(to (\S+)\) (\S+) on|^- \S+ (\S+):(\S+))")
SUDO_CMD = re.compile(r"^\s*(\S+) : .*?USER=(\S+) ; COMMAND=(.*)$")
SUDO_FAIL = re.compile(r"(\d+) incorrect password attempts?")
PKEXEC = re.compile(r"^(\S+): Executing command \[USER=([^\]]+)\].*?\[COMMAND=([^\]]*)\]")
NEW_USER = re.compile(r"new user: name=([^,\s]+)")
DEL_USER = re.compile(r"delete user '([^']+)'")
GROUP_ADD = re.compile(r"add '([^']+)' to (?:shadow )?group '([^']+)'|user (\S+) added by \S+ to group (\S+)")
PW_CHANGED = re.compile(r"password changed for (\S+)")
VSFTPD = re.compile(r'(?:\[pid \d+\]\s*)?\[([^\]]+)\]\s+(OK|FAIL) LOGIN: Client "([^"]+)"')
FIREWALL = re.compile(r"SRC=(\S+) DST=(\S+).*?PROTO=(\w+)(?:.*?SPT=(\d+))?(?:.*?DPT=(\d+))?")
FW_BLOCK = re.compile(r"BLOCK|DROP|REJECT|DENY", re.I)

ACCOUNT_PROGS = ("useradd", "adduser", "userdel", "deluser", "usermod", "gpasswd",
                 "groupadd", "groupmod", "passwd", "chpasswd", "chage")


def now():
    return time.time()


def decode_url(s):
    """URL-decode twice (attackers often double-encode)."""
    try:
        return unquote_plus(unquote_plus(s or ""))
    except Exception:
        return s or ""


def parse_syslog(line, peer_ip=None):
    """Split a syslog line into (host, program, pid, message)."""
    line = line.strip("\x00\r\n ")
    m = SYSLOG_RE.match(line)
    host, prog, pid, msg = peer_ip, "", None, line
    if not m:
        return host, prog, pid, msg
    if m.group("app5424"):
        h = m.group("h5424")
        host = h if h != "-" else peer_ip
        return host, m.group("app5424"), None, m.group("rest")
    rest = m.group("rest")
    # sysklogd (Metasploitable 2) forwards WITHOUT a hostname ("sshd[12]: msg"),
    # rsyslog / files have one ("metasploitable sshd[12]: msg").
    hm = HOST_TAG_RE.match(rest) if m.group("bsd") else None
    if hm:
        return hm.group("host") or peer_ip, hm.group("tag"), hm.group("pid"), hm.group("msg")
    tm = TAG_RE.match(rest)
    if tm:
        return peer_ip, tm.group("tag"), tm.group("pid"), tm.group("msg")
    return peer_ip, prog, pid, rest


def base_event(host, source, message, raw=None, ts=None):
    return {
        "ts": ts or now(), "host": host, "source": source, "category": "system",
        "action": "log", "severity": "info", "message": message, "raw": raw if raw is not None else message,
    }


def normalize(program, message, host=None, raw=None, ts=None):
    """Turn (program, message) into a normalized event dict."""
    prog = (program or "").split("/")[0]
    ev = base_event(host, prog or "syslog", message, raw, ts)
    p = prog.lower()

    if p in ("apache_access", "apache", "nginx", "access", "dvwa", "httpd"):
        web = parse_apache(message, host, raw, ts)
        if web:
            return web
    if p in SSH_PROGS:
        return _sshd(ev, message)
    if p in ("vsftpd", "vsftpd_log", "ftp"):
        return _vsftpd(ev, message)
    if p == "su":
        return _su(ev, message)
    if p == "sudo":
        return _sudo(ev, message)
    if p == "pkexec":
        return _pkexec(ev, message)
    if p in ("login", "in.telnetd", "in.rlogind"):
        return _login(ev, message)
    if p in ACCOUNT_PROGS or PW_CHANGED.search(message):
        return _accounts(ev, message)
    if p == "kernel" and "SRC=" in message and "DST=" in message:
        return _firewall(ev, message)
    if "pam_unix" in message or "authentication failure" in message:
        m = PAM_FAIL.search(message)
        if m:
            ev.update(category="auth", action="login_failed", src_ip=_ip(m.group(1)), user=m.group(2), service=p)
            return ev
    # generic: remember the first IP we see
    m = IP_RE.search(message)
    if m:
        ev["src_ip"] = m.group(1)
    if p in ("smbd", "nmbd", "samba_log"):
        ev["category"] = "network"
        ev["service"] = "smb"
    return ev


def _ip(s):
    m = IP_RE.search(s or "")
    return m.group(1) if m else (s or None)


def _sshd(ev, msg):
    ev.update(category="auth", service="ssh", dst_port=22, source="sshd")
    m = SSH_FAIL.search(msg)
    if m:
        ev.update(action="login_failed", user=m.group(1), src_ip=m.group(2), severity="low")
        return ev
    m = SSH_OK.search(msg)
    if m:
        ev.update(action="login_success", user=m.group(2), src_ip=m.group(3))
        return ev
    m = SSH_INVALID.search(msg)
    if m:
        ev.update(action="invalid_user", user=m.group(1), src_ip=m.group(2), severity="low")
        return ev
    m = SSH_PROBE.search(msg)
    if m:
        ev.update(action="service_probe", src_ip=m.group(1), severity="low")
        return ev
    if "authentication failure" in msg:  # pam line duplicates "Failed password" -> keep as info
        m = PAM_FAIL.search(msg)
        ev.update(action="pam_failure", src_ip=_ip(m.group(1)) if m else None, user=m.group(2) if m else None)
        return ev
    m = IP_RE.search(msg)
    if m:
        ev["src_ip"] = m.group(1)
    return ev


def _vsftpd(ev, msg):
    ev.update(category="auth", service="ftp", dst_port=21, source="vsftpd")
    m = VSFTPD.search(msg)
    if m:
        ev.update(user=m.group(1), src_ip=_ip(m.group(3)),
                  action="login_success" if m.group(2) == "OK" else "login_failed",
                  severity="info" if m.group(2) == "OK" else "low")
    else:
        m = IP_RE.search(msg)
        if m:
            ev["src_ip"] = m.group(1)
        if "CONNECT" in msg:
            ev["action"] = "connect"
    return ev


def _su(ev, msg):
    ev.update(category="auth", service="su")
    m = SU_FAIL.search(msg)
    if m or "authentication failure" in msg:
        if m:
            target, by = m.group(1) or m.group(4), m.group(2) or m.group(3)
            ev["user"] = f"{by}->{target}"
        ev.update(action="su_failed", severity="low")
        return ev
    m = SU_OK.search(msg)
    if m:
        target = m.group(1) or m.group(4) or m.group(5)
        by = m.group(2) or m.group(3) or m.group(6)
        ev.update(action="privilege_escalation" if target == "root" else "privilege_change", user=f"{by}->{target}")
        return ev
    if "session opened for user" in msg:
        ev["action"] = "session_opened"
    return ev


def _sudo(ev, msg):
    ev.update(category="auth", service="sudo")
    if "NOT in sudoers" in msg:
        m = re.match(r"^\s*(\S+) :", msg)
        ev.update(action="sudo_denied", user=m.group(1) if m else None, severity="low")
        return ev
    if SUDO_FAIL.search(msg):
        m = re.match(r"^\s*(\S+) :", msg)
        ev.update(action="sudo_failed", user=m.group(1) if m else None, severity="low")
        return ev
    m = SUDO_CMD.search(msg)
    if m:
        command = m.group(3).strip()
        ev.update(user=f"{m.group(1)}->{m.group(2)}",
                  action="privilege_escalation" if m.group(2) == "root" else "privilege_change",
                  process=os.path.basename(command.split()[0]) if command else None)
        return ev
    if "authentication failure" in msg:
        ev["action"] = "auth_failure"
    elif "session opened for user" in msg:
        ev["action"] = "session_opened"
    return ev


def _pkexec(ev, msg):
    ev.update(category="auth", service="pkexec")
    m = PKEXEC.search(msg)
    if m:
        command = m.group(3).strip()
        ev.update(user=f"{m.group(1)}->{m.group(2)}",
                  action="privilege_escalation" if m.group(2) == "root" else "privilege_change",
                  process=os.path.basename(command.split()[0]) if command else None)
    return ev


def _accounts(ev, msg):
    ev["category"] = "auth"
    m = NEW_USER.search(msg)
    if m:
        ev.update(action="user_created", user=m.group(1), severity="medium")
        return ev
    m = DEL_USER.search(msg)
    if m:
        ev.update(action="user_deleted", user=m.group(1), severity="medium")
        return ev
    m = GROUP_ADD.search(msg)
    if m:
        ev.update(action="group_member_added", user=m.group(1) or m.group(3), severity="low")
        return ev
    m = PW_CHANGED.search(msg)
    if m:
        ev.update(action="password_changed", user=m.group(1))
    return ev


def _login(ev, msg):
    ev.update(category="auth", service="telnet", dst_port=23)
    m = LOGIN_FAIL.search(msg)
    if m:
        ev.update(action="login_failed", src_ip=_ip(m.group(2)), user=m.group(3), severity="low")
        return ev
    m = ROOT_LOGIN.search(msg)
    if m:
        ev.update(action="login_success", user="root", src_ip=_ip(m.group(2)) if m.group(2) else None)
    return ev


def _firewall(ev, msg):
    m = FIREWALL.search(msg)
    if not m:
        return ev
    ev.update(category="network", source="firewall", src_ip=m.group(1), dst_ip=m.group(2),
              service=m.group(3).lower(), dst_port=int(m.group(5)) if m.group(5) else None,
              action="firewall_block" if FW_BLOCK.search(msg) else "firewall_log")
    return ev


def parse_apache(line, host=None, raw=None, ts=None):
    m = APACHE_RE.match(line.strip())
    if not m:
        return None
    url = decode_url(m.group("url"))
    ev = base_event(host, "apache", line, raw, ts)
    ev.update(
        category="web", action="http_request", service="http",
        src_ip=m.group("ip"), method=m.group("method"), url=url,
        status=int(m.group("status")), user_agent=m.group("agent") or "",
        user=None if m.group("user") == "-" else m.group("user"),
    )
    ev["message"] = f'{m.group("method")} {url} -> {m.group("status")}'
    return ev


def parse_line(line, hint="auto", host=None, ts=None):
    """Parse one line from a log FILE. hint: auto|syslog|auth|apache|vsftpd"""
    line = line.rstrip("\r\n")
    if not line.strip():
        return None
    if hint in ("apache", "nginx", "web") or (hint == "auto" and APACHE_RE.match(line)):
        ev = parse_apache(line, host, ts=ts)
        if ev:
            return ev
    if hint == "vsftpd" or (hint == "auto" and VSFTPD.search(line) and "]: " not in line[:40]):
        ev = base_event(host, "vsftpd", line, ts=ts)
        return _vsftpd(ev, line)
    h, prog, _pid, msg = parse_syslog(line, host)
    return normalize(prog, msg, h or host, raw=line, ts=ts)
