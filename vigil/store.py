"""SQLite storage, including an append-only audit log where each entry carries the hash of the one before it."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
from dataclasses import asdict

from .schema import SEVERITIES, Event

SCHEMA = """
CREATE TABLE IF NOT EXISTS files(name TEXT PRIMARY KEY, prefix TEXT UNIQUE, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, file TEXT NOT NULL, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS incidents(id TEXT PRIMARY KEY, body TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, status TEXT NOT NULL, payload TEXT NOT NULL,
  payload_hash TEXT NOT NULL, meta TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS approvals(action_id TEXT PRIMARY KEY, analyst TEXT NOT NULL, payload_hash TEXT NOT NULL, note TEXT, ts REAL NOT NULL);
CREATE TABLE IF NOT EXISTS audit(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL,
  detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit BEGIN SELECT RAISE(ABORT, 'the audit log is append-only'); END;
"""


def _digest(prev, ts, actor, event, detail) -> str:
    return hashlib.sha256(json.dumps([prev, ts, actor, event, detail]).encode()).hexdigest()


class Store:
    def __init__(self, path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        self.db.executescript(SCHEMA)

    def _q(self, sql, *args):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    # -- logs ------------------------------------------------------------------
    def add_file(self, record: dict, events: list[Event]) -> None:
        with self.lock:
            self.db.execute("BEGIN")
            try:
                self.db.execute("DELETE FROM events WHERE file=?", (record["name"],))
                self.db.execute("INSERT OR REPLACE INTO files VALUES(?,?,?)", (record["name"], record["prefix"], json.dumps(record)))
                self.db.executemany("INSERT INTO events VALUES(?,?,?)", [(e.id, record["name"], json.dumps(asdict(e))) for e in events])
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def files(self) -> list[dict]:
        return [json.loads(r["body"]) for r in self._q("SELECT body FROM files ORDER BY name")]

    def events(self) -> list[Event]:
        return [Event(**json.loads(r["body"])) for r in self._q("SELECT body FROM events")]

    def clear_logs(self) -> None:
        with self.lock:
            for t in ("files", "events", "incidents", "actions", "approvals"):
                self.db.execute(f"DELETE FROM {t}")

    # -- incidents -------------------------------------------------------------
    def save_incident(self, inc: dict) -> None:
        self._q("INSERT OR REPLACE INTO incidents VALUES(?,?)", inc["id"], json.dumps(inc))

    def keep_only(self, ids: list[str]) -> None:
        """Drop incidents that the latest analysis no longer produces, unless a person already acted on them."""
        for r in self._q("SELECT id FROM incidents"):
            acted = self._q("SELECT 1 FROM actions WHERE incident_id=? AND status!='proposed'", r["id"])
            if r["id"] not in ids and not acted:
                self._q("DELETE FROM actions WHERE incident_id=?", r["id"])
                self._q("DELETE FROM incidents WHERE id=?", r["id"])

    def incidents(self) -> list[dict]:
        rows = [json.loads(r["body"]) for r in self._q("SELECT body FROM incidents")]
        return sorted(rows, key=lambda i: (-SEVERITIES.index(i["severity"]), -i["score"], i["first_ts"]))

    def incident(self, iid: str) -> dict | None:
        r = self._q("SELECT body FROM incidents WHERE id=?", iid)
        return json.loads(r[0]["body"]) if r else None

    # -- actions ---------------------------------------------------------------
    def add_action(self, aid, incident_id, payload, digest, meta) -> bool:
        with self.lock:
            cur = self.db.execute("INSERT OR IGNORE INTO actions VALUES(?,?,?,?,?,?,?)",
                                  (aid, incident_id, "proposed", json.dumps(payload), digest, json.dumps(meta), time.time()))
            return cur.rowcount == 1

    def action(self, aid: str) -> dict | None:
        r = self._q("SELECT * FROM actions WHERE id=?", aid)
        return self._action(r[0]) if r else None

    def actions(self, incident_id: str | None = None) -> list[dict]:
        rows = self._q("SELECT * FROM actions WHERE incident_id=? ORDER BY created", incident_id) if incident_id else self._q("SELECT * FROM actions ORDER BY created")
        return [self._action(r) for r in rows]

    @staticmethod
    def _action(r) -> dict:
        return json.loads(r["meta"]) | dict(id=r["id"], incident_id=r["incident_id"], status=r["status"],
                                            payload=json.loads(r["payload"]), payload_hash=r["payload_hash"], created=r["created"])

    def set_status(self, aid: str, old: str, new: str, extra: dict) -> bool:
        """Compare-and-set, so only one caller can move an action out of a state."""
        with self.lock:
            r = self.db.execute("SELECT meta FROM actions WHERE id=? AND status=?", (aid, old)).fetchone()
            if not r:
                return False
            self.db.execute("UPDATE actions SET status=?, meta=? WHERE id=?", (new, json.dumps(json.loads(r["meta"]) | extra), aid))
            return True

    def drop_open_proposals(self, incident_id: str) -> None:
        self._q("DELETE FROM actions WHERE incident_id=? AND status='proposed'", incident_id)

    def approve(self, aid, analyst, digest, note) -> None:
        self._q("INSERT OR REPLACE INTO approvals VALUES(?,?,?,?,?)", aid, analyst, digest, note, time.time())

    def approval(self, aid) -> dict | None:
        r = self._q("SELECT * FROM approvals WHERE action_id=?", aid)
        return dict(r[0]) if r else None

    # -- audit -----------------------------------------------------------------
    def audit(self, actor: str, event: str, detail: dict) -> None:
        with self.lock:
            last = self.db.execute("SELECT hash FROM audit ORDER BY seq DESC LIMIT 1").fetchone()
            prev, ts, body = last["hash"] if last else "0" * 64, time.time(), json.dumps(detail, sort_keys=True)
            self.db.execute("INSERT INTO audit(ts,actor,event,detail,prev,hash) VALUES(?,?,?,?,?,?)",
                            (ts, actor, event, body, prev, _digest(prev, ts, actor, event, body)))

    def audit_log(self) -> list[dict]:
        return [dict(r) | dict(detail=json.loads(r["detail"]), detail_text=r["detail"]) for r in self._q("SELECT * FROM audit ORDER BY seq")]

    def verify_audit(self) -> dict:
        prev = "0" * 64
        n = 0
        for r in self._q("SELECT * FROM audit ORDER BY seq"):
            if r["prev"] != prev or r["hash"] != _digest(prev, r["ts"], r["actor"], r["event"], r["detail"]):
                return dict(intact=False, broken_at=r["seq"])
            prev = r["hash"]
            n += 1
        return dict(intact=True, entries=n, head=prev)
