"""
Collectors: syslog server (UDP + TCP), systemd journal reader, log-file
tailer, retention, and the pipeline thread that runs the rule engine and
writes to the database.
"""
import datetime
import json
import logging
import os
import queue
import shutil
import socket
import socketserver
import subprocess
import threading
import time

from . import db, parsers
from .engine import Engine
from .rules import split_technique

log = logging.getLogger("sentinel")

# host name -> IP the logs arrived from (shown on the Agents page)
AGENT_IPS = {}


class Pipeline(threading.Thread):
    """Single writer: events -> rule engine -> SQLite (batched commits)."""

    def __init__(self, db_path, alerts_json=None):
        super().__init__(daemon=True, name="pipeline")
        self.q = queue.Queue(maxsize=200000)
        self.db_path = db_path
        self.alerts_json = alerts_json
        self._json = None
        self.stats = {"received": 0, "dropped": 0, "stored": 0, "detections": 0, "incidents": 0,
                      "eps": 0.0, "started": time.time()}

    def submit(self, ev):
        if not ev:
            return
        try:
            self.q.put_nowait(ev)
            self.stats["received"] += 1
        except queue.Full:
            self.stats["dropped"] += 1

    def _on_detection(self, rule, ev, det_id, inc_id, is_new):
        self.stats["detections"] += 1
        if is_new:
            self.stats["incidents"] += 1
        log.warning("ALERT  level %-2d %-8s %-8s %s  src=%s dst=%s",
                    rule["level"], rule["severity"].upper(), rule["id"], rule["name"],
                    ev.get("src_ip") or "-", ev.get("dst_ip") or "-")
        if self.alerts_json:
            tid, tname = split_technique(rule.get("technique"))
            self._write_json({
                "timestamp": datetime.datetime.fromtimestamp(ev.get("ts") or time.time()).astimezone().isoformat(),
                "id": det_id, "incident_id": inc_id,
                "rule": {"id": rule["id"], "level": rule["level"], "description": rule["name"],
                         "severity": rule["severity"],
                         "mitre": {"id": [tid], "tactic": [rule.get("tactic")], "technique": [tname]}},
                "agent": {"name": ev.get("host")},
                "data": {k: ev.get(k) for k in ("src_ip", "dst_ip", "dst_port", "user", "process", "path", "service")
                         if ev.get(k) not in (None, "")},
                "location": ev.get("source"),
                "full_log": ev.get("raw") or ev.get("message"),
            })

    def _write_json(self, doc):
        """Append to data/alerts.json (JSON lines, like Wazuh's alerts.json)."""
        try:
            if self._json is None:
                self._json = open(self.alerts_json, "a", encoding="utf-8")
            if self._json.tell() > 50 * 1024 * 1024:
                self._json.close()
                os.replace(self.alerts_json, self.alerts_json + ".1")
                self._json = open(self.alerts_json, "a", encoding="utf-8")
            self._json.write(json.dumps(doc, default=str) + "\n")
            self._json.flush()
        except OSError:
            log.debug("cannot write %s", self.alerts_json, exc_info=True)

    def run(self):
        conn = db.init(self.db_path)
        engine = Engine(conn, on_detection=self._on_detection)
        batch, last = [], time.time()
        tick, at_tick = time.time(), 0
        while True:
            try:
                ev = self.q.get(timeout=0.5)
                batch.append(ev)
                try:
                    engine.process(ev)
                except Exception:
                    log.exception("rule engine error on %r", ev)
            except queue.Empty:
                pass
            now = time.time()
            if batch and (len(batch) >= 500 or now - last > 0.5):
                try:
                    db.insert_events(conn, batch)
                    conn.commit()
                    self.stats["stored"] += len(batch)
                except Exception:
                    log.exception("db write failed")
                batch, last = [], now
            if now - tick >= 5:
                self.stats["eps"] = round((self.stats["received"] - at_tick) / (now - tick), 2)
                tick, at_tick = now, self.stats["received"]


# ---------------------------------------------------------------- syslog ----
def _handle_syslog(data, peer_ip, pipeline):
    text = data.decode("utf-8", "replace")
    for line in text.splitlines():
        if not line.strip():
            continue
        host, prog, _pid, msg = parsers.parse_syslog(line, peer_ip)
        ev = parsers.normalize(prog, msg, host or peer_ip, raw=line)
        ev["host"] = ev.get("host") or peer_ip
        AGENT_IPS[ev["host"]] = peer_ip
        if ev.get("category") in ("auth", "web") and not ev.get("dst_ip"):
            ev["dst_ip"] = peer_ip          # the machine that sent the log is the target
        pipeline.submit(ev)


def start_syslog(pipeline, port=514, bind="0.0.0.0"):
    class UDP(socketserver.BaseRequestHandler):
        def handle(self):
            _handle_syslog(self.request[0], self.client_address[0], pipeline)

    class TCP(socketserver.StreamRequestHandler):
        def handle(self):
            for raw in self.rfile:
                _handle_syslog(raw, self.client_address[0], pipeline)

    class ThreadedUDP(socketserver.ThreadingMixIn, socketserver.UDPServer):
        allow_reuse_address = True
        daemon_threads = True

    class ThreadedTCP(socketserver.ThreadingMixIn, socketserver.TCPServer):
        allow_reuse_address = True
        daemon_threads = True

    servers = []
    for cls, handler, kind in ((ThreadedUDP, UDP, "udp"), (ThreadedTCP, TCP, "tcp")):
        try:
            srv = cls((bind, port), handler)
        except PermissionError:
            log.error("Cannot bind syslog %s/%d - run with sudo (ports < 1024 need root) or use --syslog-port 5514", kind, port)
            continue
        except OSError as e:
            log.error("Cannot bind syslog %s/%d: %s", kind, port, e)
            continue
        threading.Thread(target=srv.serve_forever, daemon=True, name=f"syslog-{kind}").start()
        servers.append(kind)
        log.info("Syslog listening on %s/%d", kind, port)
    return servers


# --------------------------------------------------------- systemd journal ----
def parse_journal_line(line, default_host=None):
    """One `journalctl -o json` line -> normalized event."""
    try:
        d = json.loads(line)
    except ValueError:
        return None
    msg = d.get("MESSAGE")
    if isinstance(msg, list):               # non-UTF-8 messages arrive as byte arrays
        try:
            msg = bytes(msg).decode("utf-8", "replace")
        except (TypeError, ValueError):
            return None
    if not msg or not isinstance(msg, str):
        return None
    if str(d.get("_PID")) == str(os.getpid()):
        return None
    prog = d.get("SYSLOG_IDENTIFIER") or d.get("_COMM") or "journal"
    pid = d.get("_PID") or d.get("SYSLOG_PID")
    try:
        ts = int(d["__REALTIME_TIMESTAMP"]) / 1e6
    except (KeyError, ValueError, TypeError):
        ts = time.time()
    host = d.get("_HOSTNAME") or default_host
    raw = f"{prog}[{pid}]: {msg}" if pid else f"{prog}: {msg}"
    return parsers.normalize(prog, msg, host, raw=raw, ts=ts)


def follow_journald(pipeline, host=None):
    """Follow the systemd journal (Kali keeps auth logs only there by default)."""
    exe = shutil.which("journalctl")
    if not exe or not os.path.isdir("/run/systemd/journal"):
        return False

    def run():
        while True:
            try:
                proc = subprocess.Popen([exe, "-f", "-o", "json", "-n", "0", "--no-pager"],
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                        text=True, errors="replace", bufsize=1)
                log.info("Reading the systemd journal")
                for line in proc.stdout:
                    ev = parse_journal_line(line, host)
                    if ev:
                        pipeline.submit(ev)
                proc.wait()
            except Exception:
                log.exception("journal reader failed")
            time.sleep(3)

    threading.Thread(target=run, daemon=True, name="journald").start()
    return True


# ------------------------------------------------------------- file tail ----
def tail_file(path, hint, pipeline, from_start=False):
    """Follow a log file like `tail -F` (handles rotation)."""
    def run():
        host = socket.gethostname()
        f, inode, start = None, None, from_start
        while True:
            try:
                if f is None:
                    f = open(path, "r", errors="replace")
                    inode = os.fstat(f.fileno()).st_ino
                    if not start:
                        f.seek(0, os.SEEK_END)
                    log.info("Tailing %s (%s)", path, hint)
                line = f.readline()
                if line:
                    pipeline.submit(parsers.parse_line(line, hint, host=host))
                    continue
                time.sleep(0.3)
                st = os.stat(path)
                if st.st_ino != inode or st.st_size < f.tell():  # rotated / truncated
                    f.close()
                    f, start = None, True
            except FileNotFoundError:
                start = True      # file created later -> read it from the beginning
                time.sleep(2)
            except Exception:
                log.exception("tail %s", path)
                time.sleep(2)
    threading.Thread(target=run, daemon=True, name=f"tail-{os.path.basename(path)}").start()


def ingest_file(path, hint, db_path, host=None):
    """One-shot import of a whole log file (for offline analysis)."""
    conn = db.init(db_path)
    engine = Engine(conn)
    host = host or os.path.basename(path)
    batch, n = [], 0
    with open(path, "r", errors="replace") as f:
        for line in f:
            ev = parsers.parse_line(line, hint, host=host)
            if not ev:
                continue
            engine.process(ev)
            batch.append(ev)
            n += 1
            if len(batch) >= 1000:
                db.insert_events(conn, batch)
                conn.commit()
                batch = []
    db.insert_events(conn, batch)
    conn.commit()
    return n, sum(engine.hits.values())


# ------------------------------------------------------------- retention ----
def start_retention(db_path, days):
    """Delete events and detections older than `days` (incidents are kept)."""
    if not days or days <= 0:
        return

    def run():
        while True:
            try:
                conn = db.connect(db_path)
                n1, n2 = db.prune(conn, time.time() - days * 86400)
                conn.close()
                if n1 or n2:
                    log.info("Retention: removed %d events and %d detections older than %d days", n1, n2, days)
            except Exception:
                log.exception("retention failed")
            time.sleep(3600)

    threading.Thread(target=run, daemon=True, name="retention").start()
