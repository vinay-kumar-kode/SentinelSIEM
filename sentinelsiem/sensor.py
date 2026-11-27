"""
Network sensor (a tiny IDS, think "Zeek/Suricata-lite") built on scapy.

It does NOT store every packet. It keeps short sliding windows in memory and
emits *events* only when something interesting happens:

  port_scan, udp_scan, horizontal_scan, host_sweep, stealth_scan, flood,
  arp_spoof, suspicious_port, conn_burst, ftp_backdoor, smb_exploit,
  irc_backdoor, shell_command, cleartext_creds, login_failed / login_success
  (FTP/Telnet replies), http_request (cleartext HTTP -> web rules), dir_bruteforce

Live:    sudo python3 sentinel.py run              (sniffs every interface, incl. loopback)
         sudo python3 sentinel.py run --sniff eth0
Offline: python3 sentinel.py ingest-pcap capture.pcap
"""
import ipaddress
import logging
import re
from collections import defaultdict, deque, Counter, OrderedDict
from functools import lru_cache

from .parsers import decode_url

log = logging.getLogger("sentinel")

SHELL_PORTS = {
    4444: "Metasploit default handler", 4445: "Metasploit handler", 5555: "common reverse shell",
    6200: "vsftpd 2.3.4 backdoor shell", 1524: "ingreslock bind shell (Metasploitable)",
    31337: "elite backdoor", 6666: "common backdoor", 9999: "common bind shell",
    1337: "common backdoor", 4433: "common reverse shell", 8888: "common reverse shell",
}
AUTH_PORTS = {21: "ftp", 22: "ssh", 23: "telnet", 139: "smb", 445: "smb", 3306: "mysql",
              5432: "postgresql", 5900: "vnc", 3389: "rdp", 512: "rexec", 513: "rlogin", 514: "rsh"}
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ")
SMB_EVIL = re.compile(rb"(/=`|`nohup|nohup\s|/bin/(ba)?sh|mkfifo|\bsh\s+-c|\$\(|telnet\s+\d)", re.I)
SHELL_CMDS = re.compile(rb"^(id|whoami|uname -a|hostname|cat /etc/(passwd|shadow)|ls -la?|pwd|ifconfig|ip a|ps aux|python -c|/bin/(ba)?sh -i)\s*$", re.M)
CRED_FIELDS = re.compile(r"(?:^|&)(user(?:name)?|login|email|uname|log|txtuser)=([^&]*)&?.*?(?:^|&)(pass(?:word)?|pwd|passwd|txtpass)=([^&]*)", re.I | re.S)
PASS_ANY = re.compile(r"(?:^|&)(pass(?:word)?|pwd|passwd)=([^&]*)", re.I)

# nmap's raw SYN probes (-sS, the default when root) use one of these TCP
# windows and carry a single MSS option; a kernel connect() never looks like that.
NMAP_WINDOWS = {1024, 2048, 3072, 4096}
# UDP source ports that are server replies, not a scanner (DNS, NTP, DHCP, mDNS, SSDP, STUN...)
UDP_SERVER_PORTS = {53, 67, 68, 123, 137, 138, 443, 1900, 3478, 5353, 5355}


@lru_cache(maxsize=4096)
def is_private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return False


class Window:
    """Sliding time window: total count + distinct values per key, O(1) amortized."""

    def __init__(self, seconds):
        self.seconds = seconds
        self.items = defaultdict(deque)
        self.vals = defaultdict(Counter)

    def add(self, key, ts, val=None):
        dq, c = self.items[key], self.vals[key]
        dq.append((ts, val))
        c[val] += 1
        while dq and dq[0][0] < ts - self.seconds:
            _, v = dq.popleft()
            c[v] -= 1
            if c[v] <= 0:
                del c[v]
        return len(dq), len(c)

    def sample(self, key, n=12):
        return sorted(k for k in self.vals[key] if k is not None)[:n]

    def gc(self, now):
        for key in [k for k, dq in self.items.items() if not dq or dq[-1][0] < now - self.seconds]:
            self.items.pop(key, None)
            self.vals.pop(key, None)


def mask(pw):
    if not pw:
        return ""
    return pw[0] + "*" * (len(pw) - 1) if len(pw) > 1 else "*"


class Sensor:
    def __init__(self, emit, ignore_ports=(), host="sensor", dedupe=False):
        self.emit_cb = emit
        self.host = host
        self.ignore_ports = set(ignore_ports)
        self.dedupe = dedupe                # several interfaces see the same packet (lo, bridges)
        self.recent = OrderedDict()
        self.scan_vertical = Window(10)     # (src,dst) -> distinct dst ports
        self.scan_horizontal = Window(10)   # (src,dport) -> distinct dst
        self.scan_udp = Window(10)
        self.sweep = Window(10)             # src -> distinct targets (ARP/ICMP)
        self.stealth = Window(10)
        self.synflood = Window(5)
        self.icmpflood = Window(5)
        self.burst = Window(60)             # (src,dst,port) -> SYN count
        self.http404 = Window(30)
        self.nmap_hint = {}                 # (src,dst) -> ts of last nmap-fingerprinted SYN
        self.cooldown = {}
        self.arp_table = {}                 # ip -> mac (first seen = baseline)
        self.mac_ip = {}                    # mac -> its own ip
        self.ftp_user = {}
        self.pkts = 0
        self.dups = 0

    # ------------------------------------------------------------------
    def emit(self, ts, action, key, severity="info", cooldown=30, **fields):
        """Emit an event, at most once per (action,key) per `cooldown` seconds."""
        ck = (action, key)
        if cooldown and ts - self.cooldown.get(ck, -1e18) < cooldown:
            return
        self.cooldown[ck] = ts
        ev = {"ts": ts, "host": self.host, "source": "netsensor", "category": "network",
              "action": action, "severity": severity}
        ev.update(fields)
        ev.setdefault("raw", ev.get("message"))
        self.emit_cb(ev)

    # ------------------------------------------------------------------
    def _duplicate(self, pkt, ts, IP, TCP, UDP, ARP):
        if ARP in pkt:
            a = pkt[ARP]
            key = ("arp", a.op, a.psrc, a.hwsrc, a.pdst)
        elif IP in pkt:
            ip = pkt[IP]
            key = (ip.src, ip.dst, ip.id, ip.proto, ip.len)
            if TCP in pkt:
                t = pkt[TCP]
                key += (t.sport, t.dport, t.seq, int(t.flags))
            elif UDP in pkt:
                key += (pkt[UDP].sport, pkt[UDP].dport)
        else:
            return False
        seen = self.recent.get(key)
        self.recent[key] = ts
        self.recent.move_to_end(key)
        if len(self.recent) > 8192:
            self.recent.popitem(last=False)
        return seen is not None and ts - seen < 1.0

    def handle(self, pkt):
        from scapy.layers.inet import IP, TCP, UDP, ICMP
        from scapy.layers.l2 import ARP
        self.pkts += 1
        ts = float(pkt.time)
        if self.pkts % 5000 == 0:
            for w in (self.scan_vertical, self.scan_horizontal, self.scan_udp, self.sweep, self.stealth,
                      self.synflood, self.icmpflood, self.burst, self.http404):
                w.gc(ts)
            self.nmap_hint = {k: v for k, v in self.nmap_hint.items() if v > ts - 30}
        try:
            if self.dedupe and self._duplicate(pkt, ts, IP, TCP, UDP, ARP):
                self.dups += 1
                return
            if ARP in pkt:
                self._arp(ts, pkt[ARP])
                return
            if IP not in pkt:
                return
            ip = pkt[IP]
            if ICMP in pkt:
                self._icmp(ts, ip, pkt[ICMP])
            elif TCP in pkt:
                t = pkt[TCP]
                if t.sport in self.ignore_ports or t.dport in self.ignore_ports:
                    return
                self._tcp(ts, ip, t)
            elif UDP in pkt:
                u = pkt[UDP]
                if u.sport in self.ignore_ports or u.dport in self.ignore_ports:
                    return
                self._udp(ts, ip, u)
        except Exception:
            log.debug("sensor error", exc_info=True)

    # ------------------------------------------------------------------ ARP
    def _arp(self, ts, a):
        ip, mac = a.psrc, (a.hwsrc or "").lower()
        if not ip or ip == "0.0.0.0" or not mac:
            return
        if a.op == 1:  # who-has -> sweep detection
            total, distinct = self.sweep.add(("arp", ip), ts, a.pdst)
            if distinct >= 15:
                self.emit(ts, "host_sweep", ip, "low", 60, src_ip=ip, service="arp",
                          message=f"ARP sweep: {ip} asked for {distinct} addresses in 10s "
                                  f"(e.g. {', '.join(self.sweep.sample(('arp', ip), 6))})")
        known = self.arp_table.get(ip)
        if known is None:
            self.arp_table[ip] = mac
            self.mac_ip.setdefault(mac, ip)
        elif known != mac:
            attacker = self.mac_ip.get(mac, mac)
            self.emit(ts, "arp_spoof", (ip, mac), "critical", 30, src_ip=attacker, dst_ip=ip, service="arp",
                      message=f"ARP: {ip} is-at {mac} (was {known}). MAC {mac} belongs to {attacker}. Possible MITM.")

    # ----------------------------------------------------------------- ICMP
    def _icmp(self, ts, ip, icmp):
        if icmp.type != 8:
            return
        total, distinct = self.sweep.add(("icmp", ip.src), ts, ip.dst)
        if distinct >= 10:
            self.emit(ts, "host_sweep", ip.src, "low", 60, src_ip=ip.src, service="icmp",
                      message=f"ICMP ping sweep: {ip.src} pinged {distinct} hosts in 10s")
        total, _ = self.icmpflood.add((ip.src, ip.dst), ts)
        if total >= 500:
            self.emit(ts, "flood", (ip.src, ip.dst, "icmp"), "high", 30, src_ip=ip.src, dst_ip=ip.dst,
                      service="icmp", message=f"ICMP flood: {total} echo requests in 5s to {ip.dst}")

    # ------------------------------------------------------------------ TCP
    def _tcp(self, ts, ip, t):
        flags = int(t.flags)
        F, S, P, A, U = 0x01, 0x02, 0x08, 0x10, 0x20
        src, dst, sport, dport = ip.src, ip.dst, t.sport, t.dport

        # --- connection attempts (SYN without ACK)
        if flags & S and not flags & A:
            if flags & F:
                self._stealth(ts, src, dst, "SYN+FIN")
            if t.window in NMAP_WINDOWS:
                try:
                    opts = t.options
                    if len(opts) == 1 and opts[0][0] == "MSS":
                        self.nmap_hint[(src, dst)] = ts
                except Exception:
                    pass
            _, ports = self.scan_vertical.add((src, dst), ts, dport)
            if ports >= 20:
                nmap = ts - self.nmap_hint.get((src, dst), -1e18) < 15
                hint = "  [nmap SYN-scan fingerprint: window 1024-4096, MSS-only]" if nmap else ""
                self.emit(ts, "port_scan", (src, dst), "medium", 30, src_ip=src, dst_ip=dst, service="tcp",
                          process="nmap" if nmap else None,
                          message=f"TCP port scan: {src} -> {dst}, {ports} distinct ports in 10s "
                                  f"(e.g. {', '.join(map(str, self.scan_vertical.sample((src, dst))))}){hint}")
            # Browsers open many HTTPS connections to CDNs; only count those for internal targets.
            if dport not in (80, 443) or is_private(dst):
                _, hosts = self.scan_horizontal.add((src, dport), ts, dst)
                if hosts >= 15:
                    self.emit(ts, "horizontal_scan", (src, dport), "medium", 30, src_ip=src, dst_port=dport,
                              service="tcp", message=f"Horizontal scan: {src} probed port {dport} on {hosts} hosts in 10s")
            total, _ = self.synflood.add(dst, ts, src)
            if total >= 1000:
                self.emit(ts, "flood", (dst, "syn"), "high", 30, src_ip=src, dst_ip=dst, dst_port=dport,
                          service="tcp", message=f"SYN flood: {total} SYNs in 5s to {dst}:{dport}")
            if dport in AUTH_PORTS:
                n, _ = self.burst.add((src, dst, dport), ts)
                if n >= 15:
                    self.emit(ts, "conn_burst", (src, dst, dport), "medium", 60, src_ip=src, dst_ip=dst,
                              dst_port=dport, service=AUTH_PORTS[dport],
                              message=f"{n} connections to {AUTH_PORTS[dport]} ({dst}:{dport}) from {src} in 60s")
            if dport in SHELL_PORTS:
                self.emit(ts, "suspicious_port", (src, dst, dport), "critical", 120, src_ip=src, dst_ip=dst,
                          dst_port=dport, service="shell",
                          message=f"Connection {src} -> {dst}:{dport} ({SHELL_PORTS[dport]})")
        elif flags == 0:
            self._stealth(ts, src, dst, "NULL")
        elif flags & F and not flags & A and (flags & (P | U)) == (P | U):
            self._stealth(ts, src, dst, "XMAS")
        elif flags == F:
            self._stealth(ts, src, dst, "FIN")

        payload = bytes(t.payload) if t.payload else b""
        if payload:
            self._payload(ts, src, dst, sport, dport, payload)

    def _stealth(self, ts, src, dst, kind):
        n, _ = self.stealth.add((src, dst), ts, kind)
        if n >= 3:
            self.emit(ts, "stealth_scan", (src, dst), "medium", 30, src_ip=src, dst_ip=dst, service="tcp",
                      message=f"{n} abnormal TCP probes ({', '.join(self.stealth.sample((src, dst)))}) {src} -> {dst} "
                              f"in 10s (nmap -O / -A / -sN / -sF / -sX)")

    # ------------------------------------------------------------------ UDP
    def _udp(self, ts, ip, u):
        # A UDP scan sends from one ephemeral port to many ports. Replies from
        # DNS/NTP/mDNS servers go to many client ports and must not count.
        if u.sport < 1024 or u.sport in UDP_SERVER_PORTS:
            return
        _, ports = self.scan_udp.add((ip.src, ip.dst), ts, u.dport)
        if ports >= 20:
            self.emit(ts, "udp_scan", (ip.src, ip.dst), "medium", 30, src_ip=ip.src, dst_ip=ip.dst,
                      service="udp", message=f"UDP port scan: {ip.src} -> {ip.dst}, {ports} ports in 10s")

    # ------------------------------------------------------------- payloads
    def _payload(self, ts, src, dst, sport, dport, p):
        # FTP client -> server
        if dport == 21:
            line = p.split(b"\r\n")[0].decode("latin-1", "replace")
            if line.upper().startswith("USER "):
                user = line[5:].strip()
                self.ftp_user[(src, dst)] = user
                if ":)" in user:
                    self.emit(ts, "ftp_backdoor", (src, dst), "critical", 60, src_ip=src, dst_ip=dst, dst_port=21,
                              service="ftp", user=user, message=f"vsftpd backdoor trigger: USER {user!r} from {src}")
            elif line.upper().startswith("PASS "):
                user = self.ftp_user.get((src, dst), "?")
                self.emit(ts, "cleartext_creds", (src, dst, "ftp", user), "medium", 30, src_ip=src, dst_ip=dst,
                          dst_port=21, service="ftp", user=user,
                          message=f"FTP cleartext login: user={user} pass={mask(line[5:].strip())}")
            return
        # FTP server -> client replies
        if sport == 21:
            if p.startswith(b"530"):
                self.emit(ts, "login_failed", None, "low", 0, src_ip=dst, dst_ip=src, dst_port=21, service="ftp",
                          category="auth", user=self.ftp_user.get((dst, src)),
                          message=f"FTP login failed for {self.ftp_user.get((dst, src), '?')} ({dst} -> {src})")
            elif p.startswith(b"230"):
                self.emit(ts, "login_success", None, "info", 0, src_ip=dst, dst_ip=src, dst_port=21, service="ftp",
                          category="auth", user=self.ftp_user.get((dst, src)),
                          message=f"FTP login OK for {self.ftp_user.get((dst, src), '?')} ({dst} -> {src})")
            return
        if sport == 23 and b"Login incorrect" in p:
            self.emit(ts, "login_failed", None, "low", 0, src_ip=dst, dst_ip=src, dst_port=23, service="telnet",
                      category="auth", message=f"Telnet login failed ({dst} -> {src})")
            return
        # Samba usermap_script (username may be UTF-16 -> strip NUL bytes)
        if dport in (139, 445):
            flat = p.replace(b"\x00", b"")
            m = SMB_EVIL.search(flat)
            if m:
                snippet = flat[max(0, m.start() - 10):m.end() + 40].decode("latin-1", "replace")
                self.emit(ts, "smb_exploit", (src, dst), "critical", 60, src_ip=src, dst_ip=dst, dst_port=dport,
                          service="smb", message=f"Shell metacharacters in SMB request: {snippet!r}")
            return
        # UnrealIRCd backdoor
        if dport in (6667, 6697) and p.startswith(b"AB;"):
            self.emit(ts, "irc_backdoor", (src, dst), "critical", 60, src_ip=src, dst_ip=dst, dst_port=dport,
                      service="irc", message=f"UnrealIRCd backdoor command: {p[:80]!r}")
            return
        # HTTP request
        if p.startswith(HTTP_METHODS):
            self._http_request(ts, src, dst, dport, p)
            return
        # HTTP response (count 404s per client)
        if p.startswith(b"HTTP/1.") and p[9:12] == b"404":
            n, _ = self.http404.add(dst, ts)
            if n >= 30:
                self.emit(ts, "dir_bruteforce", dst, "medium", 30, src_ip=dst, dst_ip=src, dst_port=sport,
                          service="http", category="web",
                          message=f"{n} HTTP 404 responses from {src}:{sport} to {dst} in 30s")
            return
        # commands typed into a shell session (bind/reverse shells are cleartext)
        if dport in SHELL_PORTS or sport in SHELL_PORTS or dport in (1524, 6200):
            m = SHELL_CMDS.search(p)
            if m:
                self.emit(ts, "shell_command", (src, dst), "high", 30, src_ip=src, dst_ip=dst, dst_port=dport,
                          service="shell",
                          message=f"Shell command over TCP {src}:{sport} -> {dst}:{dport}: {m.group(0)[:80].decode('latin-1')!r}")

    def _http_request(self, ts, src, dst, dport, p):
        head, _, body = p.partition(b"\r\n\r\n")
        lines = head.decode("latin-1", "replace").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) < 2:
            return
        method, url = parts[0], decode_url(parts[1])
        headers = {}
        for h in lines[1:]:
            k, _, v = h.partition(":")
            headers[k.strip().lower()] = v.strip()
        body_s = decode_url(body[:2000].decode("latin-1", "replace")) if body else ""
        msg = f"{method} http://{headers.get('host', dst)}{url}"
        if body_s:
            msg += f"  body: {body_s[:500]}"
        self.emit(ts, "http_request", None, "info", 0, category="web", src_ip=src, dst_ip=dst, dst_port=dport,
                  service="http", method=method, url=url, user_agent=headers.get("user-agent", ""),
                  message=body_s[:1500], raw=msg)
        if body_s and method == "POST":
            m = CRED_FIELDS.search(body_s)
            pm = m or PASS_ANY.search(body_s)
            if pm:
                user = m.group(2) if m else "?"
                pw = m.group(4) if m else pm.group(2)
                self.emit(ts, "cleartext_creds", (src, dst, "http", user), "medium", 30, src_ip=src, dst_ip=dst,
                          dst_port=dport, service="http", user=user, url=url,
                          message=f"HTTP form login in cleartext to {headers.get('host', dst)}{url}: "
                                  f"user={user} pass={mask(pw)}")


def list_interfaces():
    """Every interface except veth* (their traffic is also seen on the docker bridge)."""
    from scapy.all import get_if_list
    return [i for i in get_if_list() if not i.startswith("veth")]


def sniff_live(ifaces, sensor, bpf=None, started=None):
    """Blocking capture loop. `started` (a threading.Event) is set once the sockets are open."""
    from scapy.all import sniff
    names = ", ".join(ifaces) if isinstance(ifaces, list) else ifaces

    def ready():
        log.info("Network sensor sniffing on %s", names)
        if started:
            started.set()

    try:
        sniff(iface=ifaces, prn=sensor.handle, store=False, filter=bpf, started_callback=ready)
    except TypeError:            # scapy older than 2.4.3 has no started_callback
        ready()
        sniff(iface=ifaces, prn=sensor.handle, store=False, filter=bpf)


def read_pcap(path, sensor):
    from scapy.all import PcapReader  # loads all layers (Ether, IP, ...)
    n = 0
    with PcapReader(path) as r:
        for pkt in r:
            sensor.handle(pkt)
            n += 1
    return n
