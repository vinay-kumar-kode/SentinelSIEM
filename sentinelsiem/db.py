"""
Storage layer for SentinelSIEM (SQLite in WAL mode, one file, no server).

Tables
  events      every normalized log line / network observation / host event
  detections  one row per rule hit - the "security events" feed (like Wazuh alerts)
  incidents   detections grouped by rule + attacker, with an analyst workflow
  users       dashboard accounts
"""
import json
import sqlite3
import time

EVENT_FIELDS = [
    "ts", "host", "source", "category", "action", "severity",
    "src_ip", "dst_ip", "dst_port", "user", "service",
    "method", "url", "status", "user_agent", "path", "process", "pid",
    "message", "raw",
]

TABLES = """
CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         REAL NOT NULL,
    host       TEXT, source TEXT, category TEXT, action TEXT, severity TEXT,
    src_ip     TEXT, dst_ip TEXT, dst_port INTEGER, user TEXT, service TEXT,
    method     TEXT, url TEXT, status INTEGER, user_agent TEXT,
    path       TEXT, process TEXT, pid INTEGER,
    message    TEXT, raw TEXT
);
CREATE TABLE IF NOT EXISTS incidents (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    first_seen  REAL NOT NULL,
    last_seen   REAL NOT NULL,
    rule_id     TEXT, name TEXT, level INTEGER, severity TEXT,
    tactic      TEXT, technique TEXT,
    host        TEXT, src_ip TEXT, dst_ip TEXT, group_key TEXT,
    description TEXT,
    count       INTEGER DEFAULT 1,
    status      TEXT DEFAULT 'new',
    assignee    TEXT DEFAULT '',
    notes       TEXT DEFAULT '',
    updated_by  TEXT DEFAULT '',
    evidence    TEXT DEFAULT '[]'
);
CREATE TABLE IF NOT EXISTS detections (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          REAL NOT NULL,
    rule_id     TEXT, name TEXT, level INTEGER, severity TEXT,
    tactic      TEXT, technique TEXT,
    incident_id INTEGER,
    host        TEXT, source TEXT, action TEXT,
    src_ip      TEXT, dst_ip TEXT, dst_port INTEGER, user TEXT, process TEXT,
    message     TEXT,
    event       TEXT
);
CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    pw_hash  TEXT NOT NULL,
    role     TEXT DEFAULT 'admin',
    created  REAL
);
"""

# Columns added after the first release; added in place to older databases.
COLUMNS = {
    "events": [("user_agent", "TEXT"), ("path", "TEXT"), ("process", "TEXT"), ("pid", "INTEGER")],
}

INDEXES = """
CREATE INDEX IF NOT EXISTS ix_events_ts      ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_src     ON events(src_ip);
CREATE INDEX IF NOT EXISTS ix_events_host    ON events(host, ts);
CREATE INDEX IF NOT EXISTS ix_events_action  ON events(action, ts);
CREATE INDEX IF NOT EXISTS ix_inc_last       ON incidents(last_seen);
CREATE INDEX IF NOT EXISTS ix_inc_rule       ON incidents(rule_id, group_key);
CREATE INDEX IF NOT EXISTS ix_det_ts         ON detections(ts);
CREATE INDEX IF NOT EXISTS ix_det_rule       ON detections(rule_id, ts);
CREATE INDEX IF NOT EXISTS ix_det_incident   ON detections(incident_id);
"""

# An open incident for the same rule + same attacker is updated (count += 1)
# instead of creating a new row, as long as it was seen in the last 15 minutes.
DEDUP_WINDOW = 900
MAX_EVIDENCE = 20
MAX_RAW = 4000


def connect(path):
    conn = sqlite3.connect(path, timeout=30, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    return conn


def _ensure_columns(conn, table, cols):
    have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
    for name, decl in cols:
        if name not in have:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {decl}")


def init(path):
    conn = connect(path)
    conn.executescript(TABLES)
    for table, cols in COLUMNS.items():
        _ensure_columns(conn, table, cols)
    conn.executescript(INDEXES)
    conn.commit()
    return conn


def insert_events(conn, events):
    if not events:
        return
    cols = ",".join(EVENT_FIELDS)
    marks = ",".join("?" * len(EVENT_FIELDS))
    conn.executemany(
        f"INSERT INTO events ({cols}) VALUES ({marks})",
        [tuple(ev.get(f) for f in EVENT_FIELDS) for ev in events],
    )


def upsert_incident(conn, rule, ev, group_key):
    """Create a new incident or bump the matching open one. Returns (id, is_new)."""
    ts = ev.get("ts") or time.time()
    evidence_line = _evidence(ev)
    row = conn.execute(
        "SELECT id, evidence FROM incidents WHERE rule_id=? AND group_key=? "
        "AND status NOT IN ('closed','false_positive') AND last_seen>=? ORDER BY id DESC LIMIT 1",
        (rule["id"], group_key, ts - DEDUP_WINDOW),
    ).fetchone()
    if row:
        evidence = json.loads(row["evidence"] or "[]")
        evidence.append(evidence_line)
        evidence = evidence[-MAX_EVIDENCE:]
        conn.execute(
            "UPDATE incidents SET last_seen=MAX(last_seen, ?), count=count+1, evidence=? WHERE id=?",
            (ts, json.dumps(evidence), row["id"]),
        )
        return row["id"], False
    cur = conn.execute(
        "INSERT INTO incidents (first_seen,last_seen,rule_id,name,level,severity,tactic,technique,"
        "host,src_ip,dst_ip,group_key,description,count,evidence) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ts, ts, rule["id"], rule["name"], rule["level"], rule["severity"], rule.get("tactic", ""),
         rule.get("technique", ""), ev.get("host"), ev.get("src_ip"), ev.get("dst_ip"), group_key,
         rule.get("description", ""), 1, json.dumps([evidence_line])),
    )
    return cur.lastrowid, True


def insert_detection(conn, rule, ev, incident_id):
    """One row per rule hit, carrying a copy of the event that triggered it."""
    doc = {k: ev.get(k) for k in EVENT_FIELDS if ev.get(k) not in (None, "")}
    if len(str(doc.get("raw") or "")) > MAX_RAW:
        doc["raw"] = str(doc["raw"])[:MAX_RAW] + " [truncated]"
    msg = ev.get("message") or ev.get("raw") or ""
    if ev.get("url") and ev["url"] not in msg:
        msg = f'{ev.get("method") or ""} {ev["url"]}  {msg}'.strip()
    cur = conn.execute(
        "INSERT INTO detections (ts,rule_id,name,level,severity,tactic,technique,incident_id,host,source,action,"
        "src_ip,dst_ip,dst_port,user,process,message,event) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (ev.get("ts") or time.time(), rule["id"], rule["name"], rule["level"], rule["severity"],
         rule.get("tactic", ""), rule.get("technique", ""), incident_id, ev.get("host"), ev.get("source"),
         ev.get("action"), ev.get("src_ip"), ev.get("dst_ip"), ev.get("dst_port"), ev.get("user"),
         ev.get("process"), str(msg)[:1000], json.dumps(doc, default=str)),
    )
    return cur.lastrowid


def _evidence(ev):
    msg = ev.get("message") or ""
    if ev.get("url") and ev["url"] not in msg:
        msg = f'{ev.get("method") or ""} {ev["url"]}  {msg}'.strip()
    return {
        "ts": ev.get("ts"),
        "host": ev.get("host"),
        "source": ev.get("source"),
        "src": ev.get("src_ip"),
        "dst": ev.get("dst_ip"),
        "port": ev.get("dst_port"),
        "msg": str(msg)[:400],
    }


def prune(conn, before_ts):
    """Retention: drop events and detections older than before_ts."""
    n1 = conn.execute("DELETE FROM events WHERE ts < ?", (before_ts,)).rowcount
    n2 = conn.execute("DELETE FROM detections WHERE ts < ?", (before_ts,)).rowcount
    conn.commit()
    return n1, n2


# ---------------------------------------------------------------- users ----
def get_user(conn, username):
    return conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def user_count(conn):
    return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def set_password(conn, username, pw_hash, role="admin"):
    conn.execute(
        "INSERT INTO users (username, pw_hash, role, created) VALUES (?,?,?,?) "
        "ON CONFLICT(username) DO UPDATE SET pw_hash=excluded.pw_hash",
        (username, pw_hash, role, time.time()),
    )
    conn.commit()
