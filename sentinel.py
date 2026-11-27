#!/usr/bin/env python3
"""
SentinelSIEM - a lightweight, Wazuh-style SIEM for Kali Linux and SOC labs.

  sudo python3 sentinel.py run                  # dashboard + every detector (recommended)
  sudo python3 sentinel.py run --sniff eth0     # network sensor on one interface only
  python3 sentinel.py run --no-sniff            # without root (reduced coverage)
  python3 sentinel.py passwd admin              # change a dashboard password
  python3 sentinel.py ingest-file access.log --type apache
  python3 sentinel.py ingest-pcap capture.pcap
  python3 sentinel.py reset                     # wipe all data (fresh lab)
"""
import argparse
import getpass
import logging
import os
import socket
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from sentinelsiem import NAME, VERSION, collectors, db  # noqa: E402

DEFAULT_DB = os.path.join(HERE, "data", "sentinel.db")
BANNER = r"""
  ____             _   _            _ ____ ___ _____ __  __
 / ___|  ___ _ __ | |_(_)_ __   ___| / ___|_ _| ____|  \/  |
 \___ \ / _ \ '_ \| __| | '_ \ / _ \ \___ \| ||  _| | |\/| |
  ___) |  __/ | | | |_| | | | |  __/ |___) | || |___| |  | |
 |____/ \___|_| |_|\__|_|_| |_|\___|_|____/___|_____|_|  |_|   v{version}
"""
log = logging.getLogger("sentinel")


def my_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("10.255.255.255", 1))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "127.0.0.1"


def is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def ensure_admin(db_path, password=None):
    """Create the default admin account on first run. Returns True if admin/admin was created."""
    from werkzeug.security import generate_password_hash
    conn = db.init(db_path)
    try:
        if password:
            db.set_password(conn, "admin", generate_password_hash(password))
            return False
        if db.user_count(conn) == 0:
            db.set_password(conn, "admin", generate_password_hash("admin"))
            return True
        return False
    finally:
        conn.close()


def cmd_run(a):
    data_dir = os.path.dirname(os.path.abspath(a.db))
    os.makedirs(data_dir, exist_ok=True)
    root = is_root()
    linux = sys.platform.startswith("linux")
    host = socket.gethostname()
    ip = my_ip()

    pipe = collectors.Pipeline(a.db, alerts_json=None if a.no_alerts_json else os.path.join(data_dir, "alerts.json"))
    pipe.start()
    status = {}

    def mod(key, title, enabled, detail):
        status[key] = {"key": key, "name": title, "enabled": enabled, "detail": detail}

    # ---- syslog receiver (remote agents / victims)
    if a.no_syslog:
        mod("syslog", "Syslog receiver", False, "disabled (--no-syslog)")
    else:
        kinds = collectors.start_syslog(pipe, a.syslog_port)
        mod("syslog", "Syslog receiver", bool(kinds),
            f"{'+'.join(kinds)}/{a.syslog_port}" if kinds else
            f"cannot bind port {a.syslog_port} (needs sudo, or use --syslog-port 5514)")

    # ---- local logs: systemd journal (Kali default) or auth.log, plus web server logs
    local = []
    if linux and not a.no_local_logs:
        if collectors.follow_journald(pipe, host):
            local.append("systemd journal")
        elif os.path.exists("/var/log/auth.log"):
            collectors.tail_file("/var/log/auth.log", "auth", pipe)
            local.append("/var/log/auth.log")
        for path in ("/var/log/apache2/access.log", "/var/log/nginx/access.log"):
            if os.path.exists(path):
                collectors.tail_file(path, "apache", pipe)
                local.append(path)
    for spec in a.tail or []:
        path, _, hint = spec.partition(":")
        collectors.tail_file(path, hint or "auto", pipe, from_start=a.from_start)
        local.append(path)
    mod("logs", "Local log collector", bool(local),
        ", ".join(local) if local else ("disabled (--no-local-logs)" if a.no_local_logs else "no local logs found"))

    # ---- process monitor (detects nmap, hydra, sqlmap, msfconsole, reverse shells ...)
    procmon = None
    if a.no_procmon or not linux:
        mod("procmon", "Process monitor", False, "disabled (--no-procmon)" if a.no_procmon else "Linux only")
    else:
        from sentinelsiem.procmon import ProcessMonitor
        procmon = ProcessMonitor(pipe.submit, host, ip).start(prefer_netlink=root)
        mod("procmon", "Process monitor", True, "starting")

    # ---- file integrity monitoring
    fim = None
    if a.no_fim or not linux:
        mod("fim", "File integrity monitoring", False, "disabled (--no-fim)" if a.no_fim else "Linux only")
    else:
        from sentinelsiem.fim import FileIntegrityMonitor
        fim = FileIntegrityMonitor(pipe.submit, host, a.fim_interval).start()
        mod("fim", "File integrity monitoring", True, "starting")

    # ---- network IDS sensor
    sensor = None
    sensor_up = threading.Event()
    sniff = None if a.no_sniff else (a.sniff or ("any" if root else None))
    if sniff:
        try:
            from sentinelsiem.sensor import Sensor, list_interfaces, sniff_live
            ifaces = list_interfaces() if sniff == "any" else [i.strip() for i in sniff.split(",") if i.strip()]
            sensor = Sensor(pipe.submit, ignore_ports={a.web_port, a.syslog_port}, host=host, dedupe=len(ifaces) > 1)

            def run_sensor():
                try:
                    sniff_live(ifaces, sensor, a.bpf, started=sensor_up)
                except Exception as e:  # permission / missing interface
                    log.error("Network sensor stopped: %s", e)
                    mod("sensor", "Network IDS sensor", False, f"stopped: {e}")
                    sensor_up.set()

            threading.Thread(target=run_sensor, daemon=True, name="sensor").start()
            mod("sensor", "Network IDS sensor", True, "sniffing " + ", ".join(ifaces))
        except ImportError:
            mod("sensor", "Network IDS sensor", False, "scapy missing: sudo apt install python3-scapy")
    else:
        mod("sensor", "Network IDS sensor", False,
            "disabled (--no-sniff)" if a.no_sniff else "needs root: start with sudo")

    def modules():
        out = []
        for key in ("sensor", "procmon", "fim", "logs", "syslog"):
            m = dict(status[key])
            if key == "procmon" and procmon:
                m["detail"] = f"{procmon.mode}, {procmon.seen_tools} tool launches seen"
            elif key == "fim" and fim:
                m["detail"] = f"{len(fim.files)} files, checked every {fim.interval}s"
            elif key == "sensor" and sensor and m["enabled"]:
                m["detail"] += f" ({sensor.pkts:,} packets inspected)"
            out.append(m)
        out.append({"key": "web", "name": "Web dashboard", "enabled": True,
                    "detail": f"http://{ip}:{a.web_port}/" + ("" if not a.no_auth else " (no login: --no-auth)")})
        return out

    created = ensure_admin(a.db, a.admin_password)
    collectors.start_retention(a.db, a.retention_days)

    from sentinelsiem.web import create_app
    app = create_app(a.db, pipe, a.token, auth=not a.no_auth, modules=modules, fim=fim,
                     web_port=a.web_port, local_ip=ip, hostname=host)

    # Wait until the detectors are really listening, so "Try it" below is true when printed:
    # the process monitor probes the kernel (<= 2 s), scapy can take a few seconds to load.
    deadline = time.time() + 30
    while time.time() < deadline:
        if (not procmon or procmon.mode != "off") and (not sensor or sensor_up.is_set()):
            break
        time.sleep(0.1)

    print(BANNER.format(version=VERSION))
    print(f"  Dashboard : http://{ip}:{a.web_port}/   (on this machine: http://127.0.0.1:{a.web_port}/)")
    if a.no_auth:
        print("  Login     : disabled (--no-auth)")
    elif created:
        print("  Login     : admin / admin      change it:  python3 sentinel.py passwd admin")
    else:
        print("  Login     : your existing accounts (reset: python3 sentinel.py passwd admin)")
    for key, label in (("sensor", "Sensor"), ("procmon", "Processes"), ("fim", "FIM"), ("logs", "Logs"), ("syslog", "Syslog")):
        m = status[key]
        detail = m["detail"]
        if key == "procmon" and procmon:
            detail = procmon.mode + ("" if root else "  (start with sudo for real-time)")
        if key == "fim" and fim:
            detail = f"every {a.fim_interval}s"
        print(f"  {label:<10}: {'ON ' if m['enabled'] else 'OFF'}  {detail}")
    if not a.no_syslog and status["syslog"]["enabled"]:
        print(f"              victims forward logs with:  *.*  @{ip}")
    print(f"  Database  : {os.path.abspath(a.db)}")
    if not a.no_alerts_json:
        print(f"  Alerts    : {os.path.join(data_dir, 'alerts.json')}   (tail -f it for a live feed)")
    if not root and linux:
        print("\n  ! Not running as root: the network sensor is off and the process monitor polls /proc.")
        print("    Start with sudo for full detection coverage.")
    print("\n  Try it    : open another terminal and run   nmap 127.0.0.1\n")

    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    app.run(host=a.bind, port=a.web_port, threaded=True, use_reloader=False)


def cmd_passwd(a):
    from werkzeug.security import generate_password_hash
    name = a.username.strip().lower()
    pw = a.password
    if not pw:
        pw = getpass.getpass(f"New password for {name}: ")
        if pw != getpass.getpass("Repeat: "):
            sys.exit("Passwords do not match.")
    if len(pw) < 6:
        sys.exit("Use at least 6 characters.")
    os.makedirs(os.path.dirname(os.path.abspath(a.db)), exist_ok=True)
    conn = db.init(a.db)
    db.set_password(conn, name, generate_password_hash(pw))
    conn.close()
    print(f"Password for '{name}' saved. It takes effect immediately, no restart needed.")


def cmd_ingest_file(a):
    n, hits = collectors.ingest_file(a.file, a.type, a.db, a.host)
    print(f"Imported {n} events from {a.file}, {hits} rule hits. Dashboard range 'All time' shows them.")


def cmd_ingest_pcap(a):
    from sentinelsiem.engine import Engine
    from sentinelsiem.sensor import Sensor, read_pcap
    conn = db.init(a.db)
    engine = Engine(conn)
    batch = []

    def emit(ev):
        engine.process(ev)
        batch.append(ev)

    sensor = Sensor(emit, host=os.path.basename(a.file))
    n = read_pcap(a.file, sensor)
    db.insert_events(conn, batch)
    conn.commit()
    print(f"Read {n} packets -> {len(batch)} events, {sum(engine.hits.values())} rule hits. "
          "Dashboard range 'All time' shows them (timestamps come from the pcap).")


def cmd_reset(a):
    data_dir = os.path.dirname(os.path.abspath(a.db))
    for path in (a.db, a.db + "-wal", a.db + "-shm",
                 os.path.join(data_dir, "alerts.json"), os.path.join(data_dir, "alerts.json.1")):
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
    print("All events, alerts, incidents and accounts wiped:", a.db)
    print("The next start creates admin / admin again.")


def main():
    p = argparse.ArgumentParser(description=f"{NAME} {VERSION} - Wazuh-style SIEM for Kali / SOC labs")
    p.add_argument("--db", default=DEFAULT_DB, help="SQLite database path (default data/sentinel.db)")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="start the dashboard and all collectors / detectors")
    r.add_argument("--web-port", type=int, default=8000)
    r.add_argument("--bind", default="0.0.0.0", help="dashboard listen address (127.0.0.1 = this machine only)")
    r.add_argument("--syslog-port", type=int, default=514)
    r.add_argument("--no-syslog", action="store_true", help="do not receive syslog from other machines")
    r.add_argument("--sniff", metavar="IFACE", help="network sensor interface(s): any (default as root), eth0, 'eth0,lo'")
    r.add_argument("--no-sniff", action="store_true", help="disable the network sensor")
    r.add_argument("--bpf", help="BPF filter for the sensor, e.g. 'host 192.168.56.101'")
    r.add_argument("--no-procmon", action="store_true", help="disable the process monitor")
    r.add_argument("--no-fim", action="store_true", help="disable file integrity monitoring")
    r.add_argument("--fim-interval", type=int, default=10, help="seconds between FIM scans (default 10)")
    r.add_argument("--no-local-logs", action="store_true", help="do not read this machine's journal / auth.log")
    r.add_argument("--tail", action="append", metavar="FILE[:TYPE]",
                   help="also follow a log file; TYPE = auto|auth|syslog|apache|vsftpd (repeatable)")
    r.add_argument("--from-start", action="store_true", help="with --tail: read files from the beginning")
    r.add_argument("--token", help="require this X-Token header on /api/ingest")
    r.add_argument("--no-auth", action="store_true", help="dashboard without login (isolated labs only)")
    r.add_argument("--admin-password", help="set the admin password at start-up")
    r.add_argument("--retention-days", type=int, default=30, help="delete events older than this (0 = keep all)")
    r.add_argument("--no-alerts-json", action="store_true", help="do not write data/alerts.json")
    r.set_defaults(func=cmd_run)

    pw = sub.add_parser("passwd", help="set a dashboard password (creates the user if needed)")
    pw.add_argument("username", nargs="?", default="admin")
    pw.add_argument("--password", help="non-interactive")
    pw.set_defaults(func=cmd_passwd)

    f = sub.add_parser("ingest-file", help="import a log file once")
    f.add_argument("file")
    f.add_argument("--type", default="auto", choices=["auto", "auth", "syslog", "apache", "vsftpd"])
    f.add_argument("--host", help="host name to record")
    f.set_defaults(func=cmd_ingest_file)

    c = sub.add_parser("ingest-pcap", help="analyse a pcap / pcapng file (e.g. from Wireshark)")
    c.add_argument("file")
    c.set_defaults(func=cmd_ingest_pcap)

    z = sub.add_parser("reset", help="delete all events, alerts, incidents and accounts")
    z.set_defaults(func=cmd_reset)

    a = p.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(message)s", datefmt="%H:%M:%S")
    a.func(a)


if __name__ == "__main__":
    main()
