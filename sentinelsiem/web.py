"""
Flask web app: login, JSON API and the single-page SOC dashboard.
"""
import csv
import io
import json
import os
import platform
import re
import secrets
import socket
import sqlite3
import time
from collections import defaultdict, deque
from datetime import timedelta

from flask import Flask, Response, g, jsonify, redirect, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash

from . import NAME, VERSION, db
from .collectors import AGENT_IPS
from .rules import RULES, TACTICS, mitre_url, rule_catalog, split_technique

HERE = os.path.dirname(os.path.abspath(__file__))
STATIC = os.path.join(HERE, "static")
AGENT_DIR = os.path.join(os.path.dirname(HERE), "agent")
ACTIVE_WINDOW = 600            # an agent that sent nothing for 10 minutes is "disconnected"
SEVERITIES = ("critical", "high", "medium", "low")
AUTH_FAIL = ("login_failed", "invalid_user", "sudo_failed", "su_failed")
FIM_ACTIONS = ("fim_added", "fim_modified", "fim_deleted")
INCIDENT_STATUSES = ("new", "investigating", "closed", "false_positive")
IPV4 = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

# ------------------------------------------------------------ search language
EQ, PREFIX, IPS = "eq", "prefix", "ip"
EVENT_Q = {
    "host": ("host", EQ), "agent": ("host", EQ), "source": ("source", EQ), "category": ("category", EQ),
    "action": ("action", EQ), "severity": ("severity", EQ), "src_ip": ("src_ip", EQ), "src": ("src_ip", EQ),
    "dst_ip": ("dst_ip", EQ), "dst": ("dst_ip", EQ), "dst_port": ("dst_port", EQ), "port": ("dst_port", EQ),
    "user": ("user", EQ), "service": ("service", EQ), "method": ("method", EQ), "url": ("url", EQ),
    "status": ("status", EQ), "user_agent": ("user_agent", EQ), "ua": ("user_agent", EQ),
    "path": ("path", EQ), "file": ("path", EQ), "process": ("process", EQ), "pid": ("pid", EQ),
    "ip": (None, IPS),
}
EVENT_TEXT = ("message", "raw", "url", "path")
DET_Q = {
    "rule_id": ("rule_id", EQ), "rule": ("rule_id", EQ), "level": ("level", EQ), "severity": ("severity", EQ),
    "tactic": ("tactic", EQ), "technique": ("technique", PREFIX), "mitre": ("technique", PREFIX),
    "name": ("name", EQ), "host": ("host", EQ), "agent": ("host", EQ), "source": ("source", EQ),
    "action": ("action", EQ), "src_ip": ("src_ip", EQ), "src": ("src_ip", EQ), "dst_ip": ("dst_ip", EQ),
    "dst": ("dst_ip", EQ), "dst_port": ("dst_port", EQ), "port": ("dst_port", EQ), "user": ("user", EQ),
    "process": ("process", EQ), "incident": ("incident_id", EQ), "ip": (None, IPS),
}
DET_TEXT = ("name", "message", "technique", "tactic", "rule_id")
TOKEN_RE = re.compile(r'-?[\w.]+:"[^"]*"|-?[\w.]+:\S+|-?"[^"]*"|\S+')
CMP_RE = re.compile(r"^(>=|<=|>|<)(-?\d+(?:\.\d+)?)$")


def parse_query(q, fields, text_cols):
    """Mini search language:
        field:value   exact (case-insensitive)     field:val*   wildcard
        level:>=12    numeric comparison           ip:x         source OR destination
        "free text"   searched in the text columns -term        exclude
    Columns come from an allow-list and values are bound parameters."""
    where, args = [], []
    for tok in TOKEN_RE.findall(q or ""):
        neg = tok.startswith("-") and len(tok) > 1
        if neg:
            tok = tok[1:]
        m = re.match(r"([\w.]+):(.*)$", tok, re.S)
        key = m.group(1).lower() if m else None
        if m and key in fields:
            col, mode = fields[key]
            v = m.group(2).strip('"')
            if mode == IPS:
                if "*" in v:
                    clause, a = "(src_ip LIKE ? OR dst_ip LIKE ?)", [v.replace("*", "%")] * 2
                else:
                    clause, a = "(src_ip = ? OR dst_ip = ?)", [v, v]
            else:
                cmp = CMP_RE.match(v)
                if cmp:
                    clause, a = f"{col} {cmp.group(1)} ?", [float(cmp.group(2))]
                elif "*" in v:
                    clause, a = f"CAST({col} AS TEXT) LIKE ?", [v.replace("*", "%")]
                elif mode == PREFIX:
                    clause, a = f"{col} LIKE ?", [v + "%"]
                else:
                    clause, a = f"CAST({col} AS TEXT) = ? COLLATE NOCASE", [v]
        else:
            v = tok.strip('"')
            if not v:
                continue
            clause = "(" + " OR ".join(f"{c} LIKE ?" for c in text_cols) + ")"
            a = [f"%{v}%"] * len(text_cols)
        where.append(f"NOT COALESCE({clause}, 0)" if neg else clause)
        args += a
    return where, args


BUCKETS = [60, 300, 600, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 7 * 86400]


def pick_bucket(span, target=60):
    for b in BUCKETS:
        if span / b <= target:
            return b
    return BUCKETS[-1]


def os_name():
    try:
        with open("/etc/os-release") as f:
            for line in f:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return platform.platform()


def _secret(path):
    try:
        with open(path, "rb") as f:
            key = f.read()
        if len(key) >= 32:
            return key
    except OSError:
        pass
    key = secrets.token_bytes(32)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key)
    except OSError:
        pass
    return key


def create_app(db_path, pipeline=None, ingest_token=None, auth=True, modules=None, fim=None,
               web_port=8000, local_ip=None, hostname=None):
    app = Flask(__name__, static_folder=STATIC, static_url_path="/static")
    db.init(db_path).close()
    app.secret_key = _secret(os.path.join(os.path.dirname(os.path.abspath(db_path)), "secret.key"))
    app.config.update(SESSION_COOKIE_SAMESITE="Lax", SESSION_COOKIE_HTTPONLY=True,
                      PERMANENT_SESSION_LIFETIME=timedelta(hours=12), SEND_FILE_MAX_AGE_DEFAULT=0)
    try:
        app.json.sort_keys = False
    except AttributeError:
        pass
    started = time.time()
    hostname = hostname or socket.gethostname()
    modules = modules or (lambda: [])
    fails = defaultdict(deque)

    # ---------------------------------------------------------------- helpers
    def conn():
        if "db" not in g:
            g.db = db.connect(db_path)
        return g.db

    @app.teardown_appcontext
    def _close(_exc):
        c = g.pop("db", None)
        if c is not None:
            c.close()

    def rows(sql, *a):
        return [dict(r) for r in conn().execute(sql, a).fetchall()]

    def one(sql, *a):
        r = conn().execute(sql, a).fetchone()
        return r[0] if r else None

    def since():
        r = request.args.get("range", "86400")
        if r == "all":
            return 0.0
        try:
            return time.time() - max(60.0, float(r))
        except ValueError:
            return time.time() - 86400

    def frame(t0, table="detections"):
        """(start, end, bucket) for a timeline over the selected range."""
        now = time.time()
        start = t0
        if not t0:
            start = one(f"SELECT MIN(ts) FROM {table}") or now - 3600
        bucket = pick_bucket(max(60.0, now - start))
        return int(start // bucket * bucket), now, bucket

    def int_arg(name, default, lo, hi):
        try:
            return max(lo, min(hi, int(request.args.get(name, default))))
        except (TypeError, ValueError):
            return default

    def user():
        return session.get("user") or ("admin" if not auth else None)

    @app.after_request
    def _headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
            "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
        return resp

    # ------------------------------------------------------------------ auth
    public = {"/login", "/api/login", "/api/ingest", "/favicon.ico"}

    @app.before_request
    def _guard():
        if not auth:
            return None
        p = request.path
        if p in public or p.startswith(("/static/", "/agent/")):
            return None
        name = session.get("user")
        if name and db.get_user(conn(), name):
            return None
        session.clear()
        if p.startswith("/api/"):
            return jsonify(error="login required"), 401
        return redirect("/login")

    def audit(ok, name, ip):
        if pipeline:
            pipeline.submit({
                "ts": time.time(), "host": hostname, "source": "sentinel-web", "category": "auth",
                "action": "login_success" if ok else "login_failed", "service": "sentinel-web",
                "severity": "info" if ok else "low", "user": name or None, "src_ip": ip,
                "dst_ip": local_ip, "dst_port": web_port,
                "message": f"Dashboard login {'succeeded' if ok else 'failed'} for '{name}' from {ip}"})

    @app.route("/login")
    def login_page():
        if not auth or session.get("user"):
            return redirect("/")
        return send_from_directory(STATIC, "login.html")

    @app.post("/api/login")
    def api_login():
        if not auth:
            return jsonify(ok=True, user="admin")
        ip = request.remote_addr or "?"
        now = time.time()
        dq = fails[ip]
        while dq and dq[0] < now - 60:
            dq.popleft()
        if len(dq) >= 5:
            return jsonify(error="Too many failed attempts. Wait a minute and try again."), 429
        body = request.get_json(silent=True) or {}
        name = str(body.get("username", "")).strip().lower()[:64]
        password = str(body.get("password", ""))[:256]
        row = db.get_user(conn(), name) if name else None
        if not row or not check_password_hash(row["pw_hash"], password):
            dq.append(now)
            audit(False, name, ip)
            return jsonify(error="Invalid username or password"), 401
        session.clear()
        session.permanent = True
        session["user"] = name
        audit(True, name, ip)
        return jsonify(ok=True, user=name)

    @app.post("/api/logout")
    def api_logout():
        session.clear()
        return jsonify(ok=True)

    @app.get("/api/me")
    def api_me():
        return jsonify(user=user(), auth=auth, name=NAME, version=VERSION, hostname=hostname, ip=local_ip)

    @app.post("/api/password")
    def api_password():
        if not auth:
            return jsonify(error="Authentication is disabled (--no-auth)"), 400
        body = request.get_json(silent=True) or {}
        row = db.get_user(conn(), user())
        if not row or not check_password_hash(row["pw_hash"], str(body.get("current", ""))):
            return jsonify(error="Current password is wrong"), 400
        new = str(body.get("new", ""))
        if len(new) < 6:
            return jsonify(error="The new password must have at least 6 characters"), 400
        db.set_password(conn(), user(), generate_password_hash(new))
        return jsonify(ok=True)

    # ----------------------------------------------------------------- pages
    @app.route("/")
    def index():
        return send_from_directory(STATIC, "index.html")

    @app.route("/favicon.ico")
    def favicon():
        return send_from_directory(STATIC, "logo.svg", mimetype="image/svg+xml")

    @app.route("/agent/<path:name>")
    def agent_file(name):
        return send_from_directory(AGENT_DIR, name, mimetype="text/plain")

    # ---------------------------------------------------------------- status
    def agents_list(t0, details=True):
        now = time.time()
        base = {r["host"]: r for r in rows(
            "SELECT host, COUNT(*) n, MIN(ts) first, MAX(ts) last FROM events WHERE host IS NOT NULL GROUP BY host")}
        if hostname not in base:
            base[hostname] = {"host": hostname, "n": 0, "first": started, "last": now}
        srcs, dets = defaultdict(list), {}
        if details:
            for r in rows("SELECT host, source, COUNT(*) n FROM events WHERE host IS NOT NULL "
                          "GROUP BY host, source ORDER BY n DESC"):
                srcs[r["host"]].append(r["source"])
            dets = {r["host"]: r for r in rows(
                "SELECT host, COUNT(*) n, MAX(level) maxlvl FROM detections WHERE ts>=? GROUP BY host", t0)}
        out = []
        for i, r in enumerate(sorted(base.values(), key=lambda r: (r["host"] != hostname, r["first"] or 0))):
            h = r["host"]
            local = h == hostname
            last = now if local else r["last"]
            out.append({
                "id": f"{i:03d}", "name": h, "manager": local,
                "ip": local_ip if local else (AGENT_IPS.get(h) or (h if IPV4.match(h) else "")),
                "os": os_name() if local else "",
                "events": r["n"], "first_seen": r["first"], "last_seen": last,
                "status": "active" if local or now - (last or 0) < ACTIVE_WINDOW else "disconnected",
                "sources": [s for s in srcs.get(h, []) if s][:8],
                "alerts": dets.get(h, {}).get("n", 0), "max_level": dets.get(h, {}).get("maxlvl"),
            })
        return out

    @app.get("/api/live")
    def api_live():
        after = request.args.get("after", type=int)
        latest = one("SELECT COALESCE(MAX(id), 0) FROM detections")
        new = []
        if after is not None and 0 <= after < latest:
            new = rows("SELECT id, ts, rule_id, name, level, severity, tactic, technique, host, src_ip, dst_ip, "
                       "process, message, incident_id FROM detections WHERE id>? ORDER BY id LIMIT 50", after)
        return jsonify(latest_id=latest, new=new, now=time.time(),
                       last_event=one("SELECT MAX(ts) FROM events"),
                       stats=pipeline.stats if pipeline else None)

    @app.get("/api/status")
    def api_status():
        size = sum(os.path.getsize(db_path + s) for s in ("", "-wal") if os.path.exists(db_path + s))
        return jsonify(
            name=NAME, version=VERSION, hostname=hostname, ip=local_ip, os=os_name(),
            started=started, uptime=time.time() - started, auth=auth, user=user(),
            modules=modules(), stats=pipeline.stats if pipeline else None, rules=len(RULES),
            db={"path": os.path.abspath(db_path), "size": size,
                "events": one("SELECT COUNT(*) FROM events"),
                "detections": one("SELECT COUNT(*) FROM detections"),
                "incidents": one("SELECT COUNT(*) FROM incidents")})

    # -------------------------------------------------------------- overview
    @app.get("/api/overview")
    def api_overview():
        t0 = since()
        start, end, bucket = frame(t0)
        sev = {r["severity"]: r["n"] for r in rows(
            "SELECT severity, COUNT(*) n FROM detections WHERE ts>=? GROUP BY severity", t0)}
        agents = agents_list(t0, details=False)
        top_rules = rows("SELECT rule_id, name, MAX(level) level, COUNT(*) n FROM detections WHERE ts>=? "
                         "GROUP BY rule_id ORDER BY n DESC LIMIT 10", t0)
        return jsonify(
            start=start, end=end, bucket=bucket,
            severity={k: sev.get(k, 0) for k in SEVERITIES},
            detections=sum(sev.values()),
            events=one("SELECT COUNT(*) FROM events WHERE ts>=?", t0),
            open_incidents=one("SELECT COUNT(*) FROM incidents WHERE status NOT IN ('closed','false_positive')"),
            attackers=one("SELECT COUNT(DISTINCT src_ip) FROM detections WHERE ts>=? AND src_ip IS NOT NULL", t0),
            agents={"active": sum(a["status"] == "active" for a in agents),
                    "disconnected": sum(a["status"] != "active" for a in agents), "total": len(agents)},
            level_timeline=rows(f"SELECT CAST(ts/{bucket} AS INT)*{bucket} t, severity s, COUNT(*) n "
                                f"FROM detections WHERE ts>=? GROUP BY 1, 2", t0),
            event_timeline=rows(f"SELECT CAST(ts/{bucket} AS INT)*{bucket} t, COUNT(*) n "
                                f"FROM events WHERE ts>=? GROUP BY 1", t0),
            top_techniques=rows("SELECT technique k, tactic, COUNT(*) n FROM detections WHERE ts>=? AND technique!='' "
                                "GROUP BY technique ORDER BY n DESC LIMIT 6", t0),
            top_tactics=rows("SELECT tactic k, COUNT(*) n FROM detections WHERE ts>=? AND tactic!='' "
                             "GROUP BY tactic ORDER BY n DESC LIMIT 8", t0),
            top_rules=top_rules,
            top_attackers=rows("SELECT src_ip k, COUNT(*) n, MAX(level) level FROM detections WHERE ts>=? "
                               "AND src_ip IS NOT NULL GROUP BY src_ip ORDER BY n DESC LIMIT 8", t0),
            top_agents=rows("SELECT host k, COUNT(*) n FROM detections WHERE ts>=? AND host IS NOT NULL "
                            "GROUP BY host ORDER BY n DESC LIMIT 6", t0),
            by_module=rows("SELECT source k, COUNT(*) n FROM detections WHERE ts>=? GROUP BY source", t0),
            by_source=rows("SELECT source k, COUNT(*) n FROM events WHERE ts>=? GROUP BY source "
                           "ORDER BY n DESC LIMIT 8", t0),
            latest=rows("SELECT id, ts, rule_id, name, level, severity, tactic, technique, host, src_ip, dst_ip, "
                        "dst_port, user, process, message, incident_id FROM detections ORDER BY id DESC LIMIT 10"),
        )

    # ------------------------------------------------------------ detections
    def det_filter():
        where, args = parse_query(request.args.get("q", ""), DET_Q, DET_TEXT)
        where.insert(0, "ts>=?")
        args.insert(0, since())
        sev = request.args.get("severity")
        if sev in SEVERITIES:
            where.append("severity=?")
            args.append(sev)
        return " AND ".join(where), args

    @app.get("/api/detections")
    def api_detections():
        w, args = det_filter()
        limit = int_arg("limit", 50, 1, 500)
        offset = int_arg("offset", 0, 0, 10 ** 9)
        try:
            total = one(f"SELECT COUNT(*) FROM detections WHERE {w}", *args)
            data = rows(f"SELECT id, ts, rule_id, name, level, severity, tactic, technique, incident_id, host, "
                        f"source, action, src_ip, dst_ip, dst_port, user, process, message FROM detections "
                        f"WHERE {w} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?", *args, limit, offset)
        except sqlite3.Error as e:
            return jsonify(error=f"Query error: {e}"), 400
        out = {"total": total, "rows": data}
        if request.args.get("summary") == "1":
            t0 = since()
            start, end, bucket = frame(t0)
            out["summary"] = {
                "start": start, "end": end, "bucket": bucket, "total": total,
                "level12": one(f"SELECT COUNT(*) FROM detections WHERE {w} AND level>=12", *args),
                "auth_failed": one(f"SELECT COUNT(*) FROM events WHERE ts>=? AND action IN "
                                   f"({','.join('?' * len(AUTH_FAIL))})", t0, *AUTH_FAIL),
                "auth_success": one("SELECT COUNT(*) FROM events WHERE ts>=? AND action='login_success'", t0),
                "timeline": rows(f"SELECT CAST(ts/{bucket} AS INT)*{bucket} t, severity s, COUNT(*) n "
                                 f"FROM detections WHERE {w} GROUP BY 1, 2", *args),
                "tactics": rows(f"SELECT tactic k, COUNT(*) n FROM detections WHERE {w} AND tactic!='' "
                                f"GROUP BY tactic ORDER BY n DESC LIMIT 8", *args),
            }
        return jsonify(out)

    @app.get("/api/detections/<int:did>")
    def api_detection(did):
        r = conn().execute("SELECT * FROM detections WHERE id=?", (did,)).fetchone()
        if not r:
            return jsonify(error="not found"), 404
        d = dict(r)
        try:
            d["event"] = json.loads(d.get("event") or "{}")
        except ValueError:
            d["event"] = {}
        d["rule"] = next((x for x in rule_catalog() if x["id"] == d["rule_id"]), None)
        inc = conn().execute("SELECT id, status, count, assignee FROM incidents WHERE id=?",
                             (d.get("incident_id"),)).fetchone()
        d["incident"] = dict(inc) if inc else None
        tid, tname = split_technique(d.get("technique"))
        d.update(technique_id=tid, technique_name=tname, mitre_url=mitre_url(tid))
        return jsonify(d)

    # -------------------------------------------------------------- incidents
    @app.get("/api/incidents")
    def api_incidents():
        t0 = since()
        where, args = ["last_seen>=?"], [t0]
        st = request.args.get("status", "")
        if st == "open":
            where.append("status NOT IN ('closed','false_positive')")
        elif st in INCIDENT_STATUSES:
            where.append("status=?")
            args.append(st)
        sev = request.args.get("severity")
        if sev in SEVERITIES:
            where.append("severity=?")
            args.append(sev)
        for f in ("rule_id", "src_ip", "host"):
            v = request.args.get(f)
            if v:
                where.append(f"{f}=?")
                args.append(v)
        q = request.args.get("q", "").strip()
        if q:
            where.append("(name LIKE ? OR rule_id LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ? OR host LIKE ? OR notes LIKE ?)")
            args += [f"%{q}%"] * 6
        data = rows(f"SELECT id, first_seen, last_seen, rule_id, name, level, severity, tactic, technique, host, "
                    f"src_ip, dst_ip, count, status, assignee FROM incidents WHERE {' AND '.join(where)} "
                    f"ORDER BY status IN ('closed','false_positive'), level DESC, last_seen DESC LIMIT 500", *args)
        counts = {r["status"]: r["n"] for r in rows(
            "SELECT status, COUNT(*) n FROM incidents WHERE last_seen>=? GROUP BY status", t0)}
        return jsonify(incidents=data, counts=counts)

    @app.route("/api/incidents/<int:iid>", methods=["GET", "POST"])
    def api_incident(iid):
        c = conn()
        if request.method == "POST":
            body = request.get_json(silent=True)
            if not isinstance(body, dict):
                return jsonify(error="JSON body required"), 400
            if body.get("status") in INCIDENT_STATUSES:
                c.execute("UPDATE incidents SET status=?, updated_by=? WHERE id=?", (body["status"], user(), iid))
            if "notes" in body:
                c.execute("UPDATE incidents SET notes=?, updated_by=? WHERE id=?",
                          (str(body["notes"])[:10000], user(), iid))
            if "assignee" in body:
                c.execute("UPDATE incidents SET assignee=? WHERE id=?", (str(body["assignee"])[:64], iid))
            c.commit()
        r = c.execute("SELECT * FROM incidents WHERE id=?", (iid,)).fetchone()
        if not r:
            return jsonify(error="not found"), 404
        a = dict(r)
        a["evidence"] = json.loads(a.get("evidence") or "[]")
        if a["src_ip"]:
            a["related"] = rows("SELECT id, ts, host, source, action, src_ip, dst_ip, dst_port, user, message, raw "
                                "FROM events WHERE (src_ip=? OR dst_ip=?) AND ts BETWEEN ? AND ? "
                                "ORDER BY ts DESC LIMIT 200",
                                a["src_ip"], a["src_ip"], a["first_seen"] - 600, a["last_seen"] + 600)
        else:
            a["related"] = rows("SELECT id, ts, host, source, action, src_ip, dst_ip, dst_port, user, message, raw "
                                "FROM events WHERE host=? AND ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT 200",
                                a["host"], a["first_seen"] - 600, a["last_seen"] + 600)
        a["detections"] = rows("SELECT id, ts, level, severity, message FROM detections WHERE incident_id=? "
                               "ORDER BY ts DESC LIMIT 100", iid)
        a["rule"] = next((x for x in rule_catalog() if x["id"] == a["rule_id"]), None)
        return jsonify(a)

    # ------------------------------------------------------------------ MITRE
    @app.get("/api/mitre")
    def api_mitre():
        t0 = since()
        pair = {(r["tactic"], r["technique"]): r["n"] for r in rows(
            "SELECT tactic, technique, COUNT(*) n FROM detections WHERE ts>=? GROUP BY tactic, technique", t0)}
        catalog = defaultdict(dict)
        for r in RULES:
            catalog[r["tactic"]].setdefault(r["technique"], []).append(
                {"id": r["id"], "name": r["name"], "level": r["level"], "severity": r["severity"]})
        for tac, tech in pair:
            catalog[tac].setdefault(tech, [])
        tactics, flat = [], []
        for tid, tname in TACTICS:
            techs = []
            for text, rl in catalog.get(tname, {}).items():
                xid, xname = split_technique(text)
                item = {"key": text, "id": xid, "name": xname, "tactic": tname,
                        "count": pair.get((tname, text), 0), "rules": rl, "url": mitre_url(xid)}
                techs.append(item)
                flat.append(item)
            techs.sort(key=lambda t: (-t["count"], t["id"]))
            tactics.append({"id": tid, "name": tname, "count": sum(t["count"] for t in techs), "techniques": techs})
        top = sorted((t for t in flat if t["count"]), key=lambda t: -t["count"])[:10]
        return jsonify(tactics=tactics, top_techniques=top, total=sum(pair.values()))

    # -------------------------------------------------------------------- FIM
    @app.get("/api/fim")
    def api_fim():
        t0 = since()
        marks = ",".join("?" * len(FIM_ACTIONS))
        return jsonify(
            enabled=fim is not None, interval=fim.interval if fim else None,
            last_scan=fim.last_scan if fim else None, files=fim.snapshot() if fim else [],
            events=rows(f"SELECT id, ts, host, action, service, path, user, message, raw FROM events "
                        f"WHERE ts>=? AND action IN ({marks}) ORDER BY ts DESC LIMIT 300", t0, *FIM_ACTIONS),
            counts={r["action"]: r["n"] for r in rows(
                f"SELECT action, COUNT(*) n FROM events WHERE ts>=? AND action IN ({marks}) GROUP BY action",
                t0, *FIM_ACTIONS)},
            alerts=one("SELECT COUNT(*) FROM detections WHERE ts>=? AND source='fim'", t0))

    # ----------------------------------------------------------------- agents
    @app.get("/api/agents")
    def api_agents():
        return jsonify(agents=agents_list(since()), active_window=ACTIVE_WINDOW)

    # ------------------------------------------------------------------ rules
    @app.get("/api/rules")
    def api_rules():
        hits = {r["rule_id"]: r for r in rows("SELECT rule_id, COUNT(*) n, MAX(ts) last FROM detections GROUP BY rule_id")}
        cat = rule_catalog()
        for r in cat:
            h = hits.get(r["id"])
            r["hits"], r["last"] = (h["n"], h["last"]) if h else (0, None)
        return jsonify(rules=cat)

    # ----------------------------------------------------------- raw events
    @app.get("/api/events")
    def api_events():
        t0 = since()
        where, args = parse_query(request.args.get("q", ""), EVENT_Q, EVENT_TEXT)
        where.insert(0, "ts>=?")
        args.insert(0, t0)
        w = " AND ".join(where)
        limit = int_arg("limit", 100, 1, 1000)
        offset = int_arg("offset", 0, 0, 10 ** 9)
        try:
            total = one(f"SELECT COUNT(*) FROM events WHERE {w}", *args)
            data = rows(f"SELECT * FROM events WHERE {w} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?", *args, limit, offset)
            out = {"total": total, "events": data}
            if request.args.get("hist") == "1":
                start, end, bucket = frame(t0, "events")
                out["hist"] = {"start": start, "end": end, "bucket": bucket, "rows": rows(
                    f"SELECT CAST(ts/{bucket} AS INT)*{bucket} t, COUNT(*) n FROM events WHERE {w} GROUP BY 1", *args)}
        except sqlite3.Error as e:
            return jsonify(error=f"Query error: {e}"), 400
        return jsonify(out)

    # ----------------------------------------------------------------- ingest
    @app.post("/api/ingest")
    def api_ingest():
        """Agents / scripts POST JSON events: {"source":..,"message":..,"src_ip":..} or a list."""
        if ingest_token and request.headers.get("X-Token") != ingest_token:
            return jsonify(error="bad token"), 403
        if not pipeline:
            return jsonify(error="no pipeline"), 503
        body = request.get_json(silent=True)
        if body is None:
            return jsonify(error="JSON body required"), 400
        items = body if isinstance(body, list) else [body]
        from .parsers import normalize
        n = 0
        for it in items[:5000]:
            if not isinstance(it, dict):
                continue
            if "agent" in it and "user_agent" not in it:
                it["user_agent"] = it.pop("agent")
            host = it.get("host") or request.remote_addr
            if "action" not in it and "message" in it:
                ev = normalize(it.get("source", "api"), str(it["message"]), host)
                ev.update({k: v for k, v in it.items() if k in db.EVENT_FIELDS and v is not None})
            else:
                ev = {k: it.get(k) for k in db.EVENT_FIELDS}
                ev["ts"] = ev.get("ts") or time.time()
                ev["raw"] = ev.get("raw") or ev.get("message")
            ev["host"] = host
            AGENT_IPS[host] = request.remote_addr
            pipeline.submit(ev)
            n += 1
        return jsonify(accepted=n)

    # ----------------------------------------------------------------- export
    @app.get("/api/export/<what>.csv")
    def api_export(what):
        c = conn()
        t0 = since()
        if what == "incidents":
            cur = c.execute("SELECT id, datetime(first_seen,'unixepoch','localtime') first_seen, "
                            "datetime(last_seen,'unixepoch','localtime') last_seen, rule_id, name, level, severity, "
                            "tactic, technique, host, src_ip, dst_ip, count, status, assignee, notes "
                            "FROM incidents WHERE last_seen>=? ORDER BY first_seen", (t0,))
        elif what == "detections":
            w, args = det_filter()
            cur = c.execute(f"SELECT id, datetime(ts,'unixepoch','localtime') time, rule_id, name, level, severity, "
                            f"tactic, technique, host, source, src_ip, dst_ip, dst_port, user, process, message, "
                            f"incident_id FROM detections WHERE {w} ORDER BY ts LIMIT 100000", args)
        elif what == "events":
            where, args = parse_query(request.args.get("q", ""), EVENT_Q, EVENT_TEXT)
            where.insert(0, "ts>=?")
            args.insert(0, t0)
            cur = c.execute("SELECT id, datetime(ts,'unixepoch','localtime') time, host, source, category, action, "
                            "src_ip, dst_ip, dst_port, user, service, process, path, method, url, status, user_agent, "
                            f"message FROM events WHERE {' AND '.join(where)} ORDER BY ts LIMIT 100000", args)
        else:
            return jsonify(error="unknown export"), 404
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow([d[0] for d in cur.description])
        # Log data is attacker-controlled: a cell starting with = + - @ would run as
        # a formula when the report is opened in Excel / LibreOffice.
        w.writerows([["'" + v if isinstance(v, str) and v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
                      for v in row] for row in cur.fetchall()])
        return Response(buf.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": f"attachment; filename=sentinelsiem_{what}.csv"})

    return app
