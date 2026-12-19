"""Persistent scan history (SQLite, stdlib)."""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from pathlib import Path

DEFAULT_DB = Path(os.environ.get("SUPPLYTRACE_DB", Path.home() / ".supplytrace" / "history.db"))

SCHEMA = """
CREATE TABLE IF NOT EXISTS jobs (
  id TEXT PRIMARY KEY, kind TEXT, label TEXT, batch TEXT, created REAL,
  status TEXT, stage TEXT, dynamic INTEGER, error TEXT, result TEXT
);
CREATE INDEX IF NOT EXISTS jobs_created ON jobs(created);
"""


class History:
    def __init__(self, path: Path | None = None):
        self.path = Path(path or DEFAULT_DB)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.executescript(SCHEMA)
        # jobs that were running when the server stopped will never finish
        self.db.execute("UPDATE jobs SET status='error', stage='error', error='interrupted (server restarted)' "
                        "WHERE status IN ('queued','running')")
        self.db.commit()

    def save(self, job: dict, result_dict: dict | None):
        with self.lock:
            self.db.execute(
                "INSERT OR REPLACE INTO jobs VALUES (?,?,?,?,?,?,?,?,?,?)",
                (job["id"], job["kind"], job["label"], job.get("batch"), job["created"], job["status"],
                 job["stage"], int(job["dynamic"]), job.get("error"),
                 json.dumps(result_dict, default=str) if result_dict is not None else None))
            self.db.commit()

    def load(self) -> list[dict]:
        with self.lock:
            rows = self.db.execute("SELECT id, kind, label, batch, created, status, stage, dynamic, error, result "
                                   "FROM jobs ORDER BY created").fetchall()
        out = []
        for r in rows:
            out.append({"id": r[0], "kind": r[1], "label": r[2], "batch": r[3], "created": r[4], "status": r[5],
                        "stage": r[6], "dynamic": bool(r[7]), "error": r[8],
                        "result_dict": json.loads(r[9]) if r[9] else None})
        return out

    def delete(self, jid: str | None = None):
        with self.lock:
            if jid:
                self.db.execute("DELETE FROM jobs WHERE id=?", (jid,))
            else:
                self.db.execute("DELETE FROM jobs")
            self.db.commit()
