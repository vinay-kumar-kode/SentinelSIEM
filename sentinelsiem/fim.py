"""
File Integrity Monitoring (FIM), like Wazuh's syscheck.

Every `interval` seconds the monitored files are hashed (SHA-256) and compared
with the previous scan. Changes become events:

  fim_added     a file matching a watched pattern appeared
  fim_modified  content, size, permissions or owner changed
  fim_deleted   the file is gone

For small text files the event carries a unified diff of what changed
(never for /etc/shadow or /etc/gshadow: those hold password hashes).
The FIM-* rules in rules.py turn these events into alerts.
"""
import difflib
import glob
import grp
import hashlib
import logging
import os
import pwd
import stat
import threading
import time

log = logging.getLogger("sentinel")

# (glob pattern, category) - category is matched by the FIM-* rules
WATCH = [
    ("/etc/passwd", "accounts"), ("/etc/shadow", "accounts"),
    ("/etc/group", "accounts"), ("/etc/gshadow", "accounts"),
    ("/etc/sudoers", "sudoers"), ("/etc/sudoers.d/*", "sudoers"),
    ("/root/.ssh/authorized_keys", "ssh_keys"), ("/home/*/.ssh/authorized_keys", "ssh_keys"),
    ("/etc/crontab", "cron"), ("/etc/cron.d/*", "cron"), ("/etc/cron.hourly/*", "cron"),
    ("/etc/cron.daily/*", "cron"), ("/var/spool/cron/crontabs/*", "cron"),
    ("/etc/systemd/system/*.service", "systemd"), ("/etc/systemd/system/*.timer", "systemd"),
    ("/etc/ld.so.preload", "preload"),
    ("/etc/pam.d/*", "pam"),
    ("/etc/profile", "shell_init"), ("/etc/bash.bashrc", "shell_init"), ("/etc/rc.local", "shell_init"),
    ("/root/.bashrc", "shell_init"), ("/home/*/.bashrc", "shell_init"), ("/home/*/.profile", "shell_init"),
    ("/etc/hosts", "config"), ("/etc/ssh/sshd_config", "config"),
]
SECRET = {"/etc/shadow", "/etc/gshadow", "/etc/shadow-", "/etc/gshadow-"}
MAX_HASH = 5 * 1024 * 1024
MAX_DIFF_FILE = 64 * 1024
MAX_DIFF_LINES = 40


def _owner(uid, gid):
    try:
        u = pwd.getpwuid(uid).pw_name
    except KeyError:
        u = str(uid)
    try:
        g = grp.getgrgid(gid).gr_name
    except KeyError:
        g = str(gid)
    return u, g


class FileIntegrityMonitor:
    def __init__(self, emit, host, interval=10, watch=WATCH):
        self.emit_cb = emit
        self.host = host
        self.interval = max(2, int(interval))
        self.watch = watch
        self.files = {}          # path -> state dict
        self.lock = threading.Lock()
        self.scans = 0
        self.last_scan = None

    # ------------------------------------------------------------------
    def start(self):
        threading.Thread(target=self._run, daemon=True, name="fim").start()
        return self

    def snapshot(self):
        with self.lock:
            out = []
            for path, s in sorted(self.files.items()):
                out.append({k: v for k, v in s.items() if k != "text"} | {"path": path})
            return out

    def _run(self):
        self.scan(baseline=True)
        while True:
            time.sleep(self.interval)
            try:
                self.scan()
            except Exception:
                log.exception("FIM scan failed")

    # ------------------------------------------------------------------
    def _expand(self):
        found = {}
        for pattern, cat in self.watch:
            paths = glob.glob(pattern) if any(c in pattern for c in "*?[") else [pattern]
            for p in paths:
                if os.path.isfile(p) and p not in found:
                    found[p] = cat
        return found

    def _state(self, path, cat):
        try:
            st = os.lstat(path)
        except OSError:
            return None
        u, g = _owner(st.st_uid, st.st_gid)
        state = {"category": cat, "size": st.st_size, "mtime": st.st_mtime, "inode": st.st_ino,
                 "mode": stat.filemode(st.st_mode), "owner": u, "group": g, "sha256": None, "text": None}
        if st.st_size <= MAX_HASH:
            try:
                with open(path, "rb") as f:
                    data = f.read()
                state["sha256"] = hashlib.sha256(data).hexdigest()
                if path not in SECRET and len(data) <= MAX_DIFF_FILE and b"\0" not in data:
                    state["text"] = data.decode("utf-8", "replace")
            except OSError:
                state["sha256"] = None     # unreadable without root: stat changes still detected
        return state

    def scan(self, baseline=False):
        current = self._expand()
        events = []
        with self.lock:
            for path, cat in current.items():
                new = self._state(path, cat)
                if new is None:
                    continue
                old = self.files.get(path)
                self.files[path] = new
                if baseline:
                    continue
                if old is None:
                    events.append(self._event("fim_added", path, None, new))
                elif self._changed(old, new):
                    events.append(self._event("fim_modified", path, old, new))
            for path in [p for p in self.files if p not in current]:
                old = self.files.pop(path)
                if not baseline:
                    events.append(self._event("fim_deleted", path, old, None))
        self.scans += 1
        self.last_scan = time.time()
        if baseline:
            self.emit_cb({"ts": time.time(), "host": self.host, "source": "fim", "category": "file",
                          "action": "fim_baseline", "severity": "info",
                          "message": f"File integrity baseline: {len(self.files)} files monitored, "
                                     f"re-checked every {self.interval}s"})
            log.info("FIM baseline: %d files", len(self.files))
        for ev in events:
            self.emit_cb(ev)

    @staticmethod
    def _changed(old, new):
        if old["sha256"] and new["sha256"]:
            if old["sha256"] != new["sha256"]:
                return True
        elif (old["size"], old["mtime"]) != (new["size"], new["mtime"]):
            return True
        return (old["mode"], old["owner"], old["group"]) != (new["mode"], new["owner"], new["group"])

    def _event(self, action, path, old, new):
        cur = new or old
        what = {"fim_added": "File added", "fim_modified": "File modified", "fim_deleted": "File deleted"}[action]
        details = []
        if old and new:
            if old["sha256"] != new["sha256"]:
                details.append(f"sha256 {(old['sha256'] or '?')[:12]} -> {(new['sha256'] or '?')[:12]}")
            if old["size"] != new["size"]:
                details.append(f"size {old['size']} -> {new['size']}")
            if old["mode"] != new["mode"]:
                details.append(f"perms {old['mode']} -> {new['mode']}")
            if (old["owner"], old["group"]) != (new["owner"], new["group"]):
                details.append(f"owner {old['owner']}:{old['group']} -> {new['owner']}:{new['group']}")
        elif new:
            details.append(f"{new['size']} bytes, {new['mode']} {new['owner']}:{new['group']}")
        message = f"{what}: {path}" + (f" ({', '.join(details)})" if details else "")

        diff = ""
        if path in SECRET:
            diff = "(content not recorded: file holds password hashes)"
        else:
            a = (old or {}).get("text")
            b = (new or {}).get("text")
            if a is not None or b is not None:
                lines = list(difflib.unified_diff((a or "").splitlines(), (b or "").splitlines(),
                                                  fromfile=f"{path} (before)", tofile=f"{path} (after)",
                                                  lineterm="", n=1))
                if len(lines) > MAX_DIFF_LINES:
                    lines = lines[:MAX_DIFF_LINES] + [f"... {len(lines) - MAX_DIFF_LINES} more lines"]
                diff = "\n".join(lines)
        return {"ts": time.time(), "host": self.host, "source": "fim", "category": "file",
                "action": action, "severity": "info", "service": cur["category"], "path": path,
                "user": cur["owner"], "message": message, "raw": diff or message}
