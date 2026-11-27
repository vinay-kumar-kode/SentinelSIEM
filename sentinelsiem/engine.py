"""
Rule engine: evaluates every incoming event against RULES.

For each hit it
  1. updates (or opens) an incident  - grouped by rule + attacker, for triage
  2. writes a detection row          - the per-hit "security event" feed
unless the rule's `ignore` period suppresses repeated detections.
"""
import re
import time
from collections import defaultdict, deque, Counter

from . import db
from .rules import RULES


class Engine:
    GC_EVERY = 20000

    def __init__(self, conn, rules=RULES, on_detection=None):
        self.conn = conn
        self.rules = rules
        self.on_detection = on_detection
        self.windows = defaultdict(deque)   # (rule_id, key...) -> deque[(ts, distinct_value)]
        self.distinct = defaultdict(Counter)
        self.last_fire = {}                 # (rule_id, group_key) -> ts of last detection
        self.window_len = {r["id"]: r["threshold"]["window"] for r in rules if r.get("threshold")}
        self.hits = Counter()
        self.n = 0

    # ---- matching ---------------------------------------------------------
    @staticmethod
    def _value(ev, field):
        if field == "request":
            return f'{ev.get("url") or ""} {ev.get("message") or ""}' if ev.get("category") == "web" else None
        return ev.get(field)

    def _cond(self, ev, field, want):
        val = self._value(ev, field)
        if isinstance(want, re.Pattern):
            return val is not None and bool(want.search(str(val)))
        if isinstance(want, list):
            return val in want
        return val == want

    def matches(self, rule, ev):
        for field, want in rule["match"].items():
            if field.startswith("!"):
                if self._cond(ev, field[1:], want):
                    return False
            elif not self._cond(ev, field, want):
                return False
        return True

    # ---- main entry -------------------------------------------------------
    def process(self, ev):
        fired = []
        ts = ev.get("ts") or time.time()
        self.n += 1
        if self.n % self.GC_EVERY == 0:
            self._gc(ts)
        for rule in self.rules:
            if not self.matches(rule, ev):
                continue
            th = rule.get("threshold")
            if th:
                key = (rule["id"],) + tuple(str(ev.get(f)) for f in th["group_by"])
                dq, cnt = self.windows[key], self.distinct[key]
                dval = ev.get(th["distinct"]) if th.get("distinct") else None
                dq.append((ts, dval))
                cnt[dval] += 1
                while dq and dq[0][0] < ts - th["window"]:
                    _, old = dq.popleft()
                    cnt[old] -= 1
                    if cnt[old] <= 0:
                        del cnt[old]
                size = len(cnt) if th.get("distinct") else len(dq)
                if size < th["count"]:
                    continue
            pr = rule.get("requires_prior")
            if pr and not self._has_prior(pr, ev, ts):
                continue
            group = rule.get("group_by") or (th["group_by"] if th else ["src_ip"])
            group_key = "|".join(str(ev.get(f)) for f in group)
            inc_id, is_new = db.upsert_incident(self.conn, rule, ev, group_key)
            self.hits[rule["id"]] += 1

            # Wazuh-style "ignore": a threshold rule that keeps matching would
            # otherwise write one detection per event after the threshold.
            ignore = rule.get("ignore", th["window"] if th else 0)
            fk = (rule["id"], group_key)
            if ignore and not is_new and ts - self.last_fire.get(fk, -1e18) < ignore:
                continue
            self.last_fire[fk] = ts
            det_id = db.insert_detection(self.conn, rule, ev, inc_id)
            fired.append((det_id, inc_id, is_new, rule))
            if self.on_detection:
                self.on_detection(rule, ev, det_id, inc_id, is_new)
        return fired

    def _has_prior(self, pr, ev, ts):
        src = ev.get("src_ip")
        if not src:
            return False
        marks = ",".join("?" * len(pr["rules"]))
        row = self.conn.execute(
            f"SELECT 1 FROM incidents WHERE rule_id IN ({marks}) AND src_ip=? AND last_seen>=? LIMIT 1",
            (*pr["rules"], src, ts - pr["within"]),
        ).fetchone()
        return row is not None

    def _gc(self, now):
        """Forget idle threshold windows so memory does not grow forever."""
        for key in [k for k, dq in self.windows.items()
                    if not dq or dq[-1][0] < now - self.window_len.get(k[0], 3600)]:
            self.windows.pop(key, None)
            self.distinct.pop(key, None)
        for key in [k for k, t in self.last_fire.items() if t < now - 86400]:
            self.last_fire.pop(key, None)
