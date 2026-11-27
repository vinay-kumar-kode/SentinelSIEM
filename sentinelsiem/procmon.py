"""
Process monitor (host IDS) - spots offensive tools the moment they start.

Type `nmap 127.0.0.1` in a terminal and a "Port scanner executed" alert appears
on the dashboard within a second, with the full command line, the user (also
through sudo) and the target.

Back-ends (chosen automatically at start-up):
  netlink   Linux proc connector: the kernel reports every exec() instantly
            (needs root). Catches even very short runs such as `nmap -sn`.
            Inside a PID namespace (Docker, WSL) the kernel's PIDs differ from
            /proc, so each exec event triggers an immediate /proc scan instead.
  poll      fallback without root: scan /proc every 0.25 s for new PIDs
            (may miss processes that live for less than that).

Only processes that classify() recognises become events, so the database is
not flooded with every `ls` or `grep` on the box. Extend TOOLS / classify()
to teach it new tools; the matching rules are the PROC-* rules in rules.py.
"""
import errno
import logging
import os
import pwd
import re
import socket
import struct
import subprocess
import threading
import time

log = logging.getLogger("sentinel")

# ---- tool catalogue: executable name -> category --------------------------
TOOLS = {}
for _cat, _names in {
    "portscan": "nmap masscan rustscan zmap naabu unicornscan",
    "discovery": "netdiscover arp-scan fping nbtscan",
    "bruteforce": "hydra xhydra medusa ncrack patator crowbar legba kerbrute crackmapexec netexec nxc",
    "webfuzz": "gobuster dirb dirbuster ffuf wfuzz feroxbuster dirsearch",
    "vulnscan": "nikto nuclei wpscan whatweb wapiti skipfish joomscan droopescan",
    "webexploit": "sqlmap ghauri commix xsser nosqlmap",
    "exploitfw": "msfconsole msfrpcd armitage routersploit rsf beef-xss setoolkit",
    "exploitsearch": "searchsploit",
    "payload": "msfvenom veil shellter",
    "cracker": "john hashcat ophcrack fcrackzip rarcrack pdfcrack aircrack-ng",
    "mitm": "arpspoof bettercap ettercap responder mitm6 dnsspoof macof yersinia",
    "sniffer": "tcpdump tshark dumpcap wireshark dsniff ngrep tcpflow urlsnarf airodump-ng",
    "dos": "slowloris slowhttptest t50 thc-ssl-dos goldeneye hulk xerxes",
    "privesc_enum": "linpeas linenum lse pspy pspy64 pspy32 linux-exploit-suggester les "
                    "linux-exploit-suggester-2 unix-privesc-check linuxprivchecker beroot",
    "enum": "enum4linux enum4linux-ng smbmap smbclient rpcclient snmpwalk onesixtyone ldapsearch showmount",
    "osint": "theharvester amass subfinder dnsenum dnsrecon fierce recon-ng sublist3r assetfinder spiderfoot",
    "lateral": "evil-winrm impacket-psexec impacket-wmiexec impacket-smbexec impacket-atexec "
               "impacket-dcomexec psexec wmiexec smbexec atexec dcomexec",
    "credaccess": "impacket-secretsdump secretsdump mimikatz pypykatz lazagne unshadow",
    "tunnel": "chisel ligolo ligolo-ng ligolo-proxy sshuttle proxychains proxychains4",
    "fileserver": "updog",
}.items():
    for _n in _names.split():
        TOOLS[_n] = _cat

# categories whose command line names a remote target worth showing
NETWORK_CATEGORIES = {"portscan", "portscan_aggressive", "discovery", "bruteforce", "webfuzz", "vulnscan",
                      "webexploit", "revshell", "mitm", "dos", "enum", "osint", "lateral", "exfil", "tunnel"}

INTERPRETERS = re.compile(r"^(python[\d.]*|perl[\d.]*|ruby[\d.]*|bash|sh|dash|zsh|php[\d.]*|node)$")
NETCATS = {"nc", "ncat", "netcat", "nc.traditional", "nc.openbsd", "socat", "pwncat", "pwncat-cs"}
SHADOW_READERS = {"cat", "less", "more", "head", "tail", "cp", "grep", "strings", "base64", "xxd", "od",
                  "vi", "vim", "nano", "tac", "nl", "dd"}
ARCHIVERS = {"tar", "zip", "7z", "7za", "rar", "gzip"}
SENSITIVE_ARCHIVE = re.compile(r"(^|\s)(/etc/?|/etc/shadow|/root/?|/home/?|/home/\S+/\.ssh|/var/www/?)(\s|$)")
IPV4 = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})(?:/\d{1,2}|-\d{1,3})?\b")
URL_HOST = re.compile(r"\b[a-z][a-z0-9+.-]*://(?:[^@/\s]+@)?([^/:\s]+)", re.I)

# kernel proc connector constants (linux/connector.h, linux/cn_proc.h)
NETLINK_CONNECTOR = 11
CN_IDX_PROC = 1
CN_VAL_PROC = 1
NLMSG_DONE = 3
PROC_CN_MCAST_LISTEN = 1
PROC_EVENT_EXEC = 0x00000002


def _norm(name):
    name = os.path.basename(name or "").lower()
    for ext in (".py", ".sh", ".pl", ".rb"):
        if name.endswith(ext):
            name = name[: -len(ext)]
    return name


def _short_flags(args):
    """Letters of single-dash flag clusters: ['-lvnp', '-e'] -> 'lvnpe'."""
    return "".join(a[1:] for a in args if a.startswith("-") and not a.startswith("--") and len(a) > 1)


def classify(argv, comm="", has_tty=True):
    """Return (category, tool) for an interesting command line, else None."""
    if not argv:
        return None
    args = argv[1:]
    joined = " ".join(args)
    first, comm_n = _norm(argv[0]), _norm(comm)
    interp = first if INTERPRETERS.match(first or "") else None
    names = [first, comm_n]
    if interp:
        # `python3 /usr/bin/sqlmap ...` or `bash linpeas.sh`: the script is the tool.
        script = next((a for a in args if not a.startswith("-")), "")
        if script and " " not in script:
            names.insert(0, _norm(script))
    names = [n for n in names if n]
    name = names[0] if names else ""

    # --- interpreter one-liners (reverse shells, quick web servers)
    if interp:
        if "/dev/tcp/" in joined or "/dev/udp/" in joined:
            return "revshell", interp
        if re.search(r"socket", joined) and re.search(r"pty\.spawn|dup2|subprocess|os\.system|exec", joined):
            return "revshell", interp
        if re.search(r"mkfifo\s+\S+.*\b(nc|ncat|netcat|telnet)\b", joined):
            return "revshell", "mkfifo"
        if re.search(r"-m\s+(http\.server|SimpleHTTPServer|uploadserver|pyftpdlib)", joined) or \
                (interp.startswith("php") and "-S" in args):
            return "fileserver", interp

    for n in names:
        # --- nmap variants decide by flags
        if n == "nmap":
            if any(a in ("-sn", "-sP") for a in args):
                return "discovery", "nmap"
            if any(a in ("-A", "-O", "-sC") or a.startswith("--script") or a.startswith("--osscan") for a in args):
                return "portscan_aggressive", "nmap"
            return "portscan", "nmap"
        if n == "hping3":
            if "--flood" in args or "--faster" in args:
                return "dos", "hping3"
            return "portscan", "hping3"
        if n in NETCATS:
            flags = _short_flags(args)
            if "e" in flags or "c" in flags or "--exec" in args or "--sh-exec" in args or \
                    re.search(r"\b(exec|system):", joined, re.I):
                return "revshell", n
            if "l" in flags or "--listen" in args or re.search(r"\b(tcp|tcp4|udp)-listen:", joined, re.I):
                return "listener", n
            if "z" in flags:
                return "portscan", n           # nc -zv host 1-1000
            return None
        if n == "ssh" and has_tty and re.search(r"(^|\s)-[46AaCfGgKkMNnqsTtVvXxYy]*[DLR](\s|\d|$)", joined):
            return "tunnel", "ssh"
        if n in TOOLS:
            return TOOLS[n], n

    # --- living-off-the-land commands (only interactive ones, to avoid noise from scripts)
    if not has_tty:
        return None
    if name in SHADOW_READERS and re.search(r"/etc/g?shadow\b", joined):
        return "credaccess", name
    if name in ("rm", "truncate", "shred", "wipe", "srm") and re.search(r"/var/log/|\.bash_history|wtmp|btmp|lastlog", joined):
        return "logwipe", name
    if name in ("shred", "wipe", "srm"):
        return "logwipe", name
    if name == "journalctl" and re.search(r"--vacuum|--rotate|--flush", joined):
        return "logwipe", name
    if name == "touch" and re.search(r"(^|\s)(-[^\s]*[tdr]|--date|--reference)", joined):
        return "timestomp", name
    if name == "chattr" and re.search(r"(^|\s)[+-]\w*[ia]", joined):
        return "permmod", name
    if name in ARCHIVERS and SENSITIVE_ARCHIVE.search(" " + joined + " "):
        return "archive", name
    if name == "curl" and re.search(r"(^|\s)(-T|--upload-file)\s|(-F|--form)\s+\S*=@|--data-binary\s+@|(-d|--data)\s+@", joined):
        return "exfil", name
    if name == "wget" and re.search(r"--post-file|--body-file", joined):
        return "exfil", name
    return None


def target_of(args):
    """Best guess at the target of a tool from its arguments."""
    joined = " ".join(args)
    m = IPV4.search(joined)
    if m:
        return m.group(1)
    m = URL_HOST.search(joined)
    if m:
        return m.group(1)
    for a in reversed(args):
        if not a.startswith("-") and re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+|localhost", a, re.I):
            return a
    return None


def _read(path):
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        return None


def _pids():
    try:
        return {int(d) for d in os.listdir("/proc") if d.isdigit()}
    except OSError:
        return set()


_users = {}


def username(uid):
    if uid is None:
        return None
    if uid not in _users:
        try:
            _users[uid] = pwd.getpwuid(uid).pw_name
        except (KeyError, OverflowError):
            _users[uid] = str(uid)
    return _users[uid]


def inspect(pid):
    """Read what we need about a process from /proc, or None if it is gone / a kernel thread."""
    raw = _read(f"/proc/{pid}/cmdline")
    if not raw:
        return None
    argv = [a.decode("utf-8", "replace") for a in raw.rstrip(b"\0").split(b"\0")]
    comm = (_read(f"/proc/{pid}/comm") or b"").decode("utf-8", "replace").strip()
    ppid = uid = None
    for line in (_read(f"/proc/{pid}/status") or b"").decode("utf-8", "replace").splitlines():
        if line.startswith("PPid:"):
            ppid = int(line.split()[1])
        elif line.startswith("Uid:"):
            uid = int(line.split()[1])
    login = None
    lraw = _read(f"/proc/{pid}/loginuid")
    if lraw:
        try:
            v = int(lraw.strip())
            login = None if v == 4294967295 else v
        except ValueError:
            pass
    tty = 0
    stat = (_read(f"/proc/{pid}/stat") or b"").decode("utf-8", "replace")
    if ")" in stat:
        fields = stat.rsplit(")", 1)[1].split()
        if len(fields) > 4:
            try:
                tty = int(fields[4])
            except ValueError:
                pass
    parent = (_read(f"/proc/{ppid}/comm") or b"").decode("utf-8", "replace").strip() if ppid else ""
    # A child with exactly its parent's command line is a fork() copy (hydra workers,
    # sudo before it exec()s the command), not a new program being started.
    forked = bool(ppid) and _read(f"/proc/{ppid}/cmdline") == raw
    return {"pid": pid, "ppid": ppid, "uid": uid, "loginuid": login, "argv": argv, "comm": comm,
            "tty": tty, "parent": parent, "forked": forked}


class ProcessMonitor:
    def __init__(self, emit, host, local_ip=None, poll_interval=0.25):
        self.emit_cb = emit
        self.host = host
        self.local_ip = local_ip
        self.poll_interval = poll_interval
        self.mode = "off"
        self.seen_tools = 0
        self.recent = {}
        self.me = os.getpid()

    # ------------------------------------------------------------------
    def start(self, prefer_netlink=True):
        if not os.path.isdir("/proc/self"):
            self.mode = "unavailable (no /proc)"
            return self
        threading.Thread(target=self._run, args=(prefer_netlink,), daemon=True, name="procmon").start()
        return self

    def _run(self, prefer_netlink):
        self.known = _pids()          # baseline: ignore what was already running at start-up
        self.young = {}               # pid -> (first seen, cmdline): re-checked after fork -> exec
        if prefer_netlink:
            try:
                sock = self._netlink_socket()
            except OSError as e:
                log.warning("Process monitor: kernel proc connector unavailable (%s), polling /proc instead", e)
            else:
                how = self._probe(sock)
                if how == "none":
                    log.warning("Process monitor: no exec events from the kernel, polling /proc instead")
                    sock.close()
                else:
                    # "scan": this runs in a PID namespace (container, WSL), so kernel PIDs do not
                    # match /proc. Each exec event then triggers an immediate /proc scan instead.
                    self.mode = "real-time (kernel exec events)" if how == "direct" else \
                        "real-time (exec events + /proc scan, PID namespace)"
                    log.info("Process monitor: %s", self.mode)
                    try:
                        self._netlink_loop(sock, direct=how == "direct")
                    except Exception:
                        log.exception("Process monitor netlink loop failed, falling back to polling")
        self.mode = "poll (every %.2fs)" % self.poll_interval
        log.info("Process monitor polling /proc every %.2fs", self.poll_interval)
        self._poll_loop()

    # ------------------------------------------------------------------ netlink
    @staticmethod
    def _netlink_socket():
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        except OSError:
            pass
        s.bind((0, CN_IDX_PROC))
        op = struct.pack("=I", PROC_CN_MCAST_LISTEN)
        cn = struct.pack("=IIIIHH", CN_IDX_PROC, CN_VAL_PROC, 0, 0, len(op), 0) + op
        nl = struct.pack("=IHHII", 16 + len(cn), NLMSG_DONE, 0, 0, s.getsockname()[0]) + cn
        s.sendto(nl, (0, 0))
        return s

    @staticmethod
    def _exec_events(data):
        """Yield the TGID of every PROC_EVENT_EXEC in one netlink datagram."""
        off = 0
        while off + 16 <= len(data):
            nl_len = struct.unpack_from("=I", data, off)[0]
            if nl_len < 16:
                break
            body = off + 16                      # struct cn_msg (20 bytes) follows nlmsghdr
            if body + 20 + 24 <= len(data):
                what = struct.unpack_from("=I", data, body + 20)[0]
                if what == PROC_EVENT_EXEC:
                    yield struct.unpack_from("=ii", data, body + 20 + 16)[1]
            off += (nl_len + 3) & ~3

    def _probe(self, sock):
        """Start a throw-away child and see how its exec event looks:
        'direct' = kernel PIDs match /proc, 'scan' = events arrive but PIDs differ, 'none' = no events."""
        sock.settimeout(0.25)
        try:
            child = subprocess.Popen(["sleep", "3"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            return "direct"
        seen = False
        try:
            deadline = time.time() + 2
            while time.time() < deadline:
                try:
                    data = sock.recv(65536)
                except socket.timeout:
                    continue
                for tgid in self._exec_events(data):
                    seen = True
                    if tgid == child.pid:
                        return "direct"
            return "scan" if seen else "none"
        finally:
            child.kill()
            child.wait()
            sock.settimeout(1.0)

    def _netlink_loop(self, sock, direct):
        last_scan = time.time()
        while True:
            try:
                data = sock.recv(65536)
            except socket.timeout:
                data = b""
            except OSError as e:
                if e.errno != errno.ENOBUFS:      # a burst of execs overflowed the buffer: rescan
                    raise
                data = b""
                self._scan()
            execs = list(self._exec_events(data))
            if direct:
                for tgid in execs:
                    self.known.add(tgid)
                    self.check(tgid)
            elif execs:
                self._scan()
            if time.time() - last_scan >= 1.0:   # safety net for lost events
                self._scan()
                last_scan = time.time()

    # ------------------------------------------------------------------ poll
    def _poll_loop(self):
        while True:
            time.sleep(self.poll_interval)
            self._scan()

    def _scan(self):
        """Check PIDs that appeared since the last scan, and re-check young ones whose
        command line changed (fork of `sudo` / a shell, then exec of the real tool)."""
        now = time.time()
        cur = _pids()
        for pid in sorted(cur - self.known):
            self.young[pid] = (now, _read(f"/proc/{pid}/cmdline"))
            self.check(pid)
        for pid, (first, cmd) in list(self.young.items()):
            if pid not in cur or now - first > 3:
                del self.young[pid]
                continue
            again = _read(f"/proc/{pid}/cmdline")
            if again and again != cmd:
                self.young[pid] = (first, again)
                self.check(pid)
        self.known = cur

    # ------------------------------------------------------------------
    def check(self, pid):
        if pid == self.me:
            return
        info = inspect(pid)
        if not info or info["ppid"] == self.me or info["forked"]:
            return                 # gone, kernel thread, one of our own helpers, or a fork() copy
        hit = classify(info["argv"], info["comm"], has_tty=info["tty"] != 0)
        if not hit:
            return
        category, tool = hit
        now = time.time()
        user = username(info["uid"])
        login = username(info["loginuid"]) if info["loginuid"] is not None else None
        if login and login != user:
            user = f"{login}->{user}"
        # A wrapper script exec-ing the real binary (msfconsole -> ruby) is one launch.
        key = (category, tool, info["loginuid"], info["uid"])
        if now - self.recent.get(key, 0) < 2:
            return
        self.recent[key] = now
        if len(self.recent) > 2000:
            self.recent = {k: v for k, v in self.recent.items() if v > now - 60}
        cmdline = " ".join(info["argv"])
        self.seen_tools += 1
        target = target_of(info["argv"][1:]) if category in NETWORK_CATEGORIES else None
        self.emit_cb({
            "ts": now, "host": self.host, "source": "procmon", "category": "process",
            "action": "tool_exec", "severity": "info", "service": category, "process": tool,
            "pid": pid, "user": user, "src_ip": self.local_ip, "dst_ip": target,
            "message": f"{tool} started by {user} (pid {pid}, parent {info['parent'] or info['ppid']}): {cmdline}"[:2000],
            "raw": cmdline[:4000],
        })
