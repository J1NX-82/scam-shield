"""SQLite storage: settings, family links, and a log of checks.

Privacy: the full message text is NOT stored. Only the verdict, scam type and
the indicators (links, UPI IDs, phone numbers) from messages judged to be scams,
which builds a shared list of known scam indicators.
"""

from __future__ import annotations

import json
import secrets
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    user_id INTEGER PRIMARY KEY,
    name TEXT,
    language TEXT DEFAULT 'auto',
    guardian_id INTEGER,
    invite_code TEXT
);
CREATE TABLE IF NOT EXISTS checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER, user_id INTEGER, kind TEXT, verdict TEXT, scam_type TEXT,
    confidence REAL, rule_ids TEXT
);
CREATE TABLE IF NOT EXISTS indicators (
    value TEXT PRIMARY KEY, kind TEXT, scam_type TEXT, reports INTEGER DEFAULT 1, last_seen INTEGER
);
"""


class Store:
    def __init__(self, path: str | Path = "scamshield.db"):
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)

    def _ensure(self, user_id: int, name: str = "") -> None:
        self.db.execute("INSERT OR IGNORE INTO users(user_id, name) VALUES (?, ?)", (user_id, name))
        if name:
            self.db.execute("UPDATE users SET name=? WHERE user_id=?", (name, user_id))
        self.db.commit()

    def get_language(self, user_id: int) -> str:
        row = self.db.execute("SELECT language FROM users WHERE user_id=?", (user_id,)).fetchone()
        return row["language"] if row else "auto"

    def set_language(self, user_id: int, language: str) -> None:
        self._ensure(user_id)
        self.db.execute("UPDATE users SET language=? WHERE user_id=?", (language, user_id))
        self.db.commit()

    # --- family alerts -------------------------------------------------
    def create_invite(self, user_id: int, name: str) -> str:
        self._ensure(user_id, name)
        code = secrets.token_hex(3).upper()
        self.db.execute("UPDATE users SET invite_code=? WHERE user_id=?", (code, user_id))
        self.db.commit()
        return code

    def accept_invite(self, guardian_id: int, code: str) -> str | None:
        """Returns the protected person's name, or None if the code is unknown."""
        row = self.db.execute("SELECT user_id, name FROM users WHERE invite_code=?", (code.upper(),)).fetchone()
        if not row or row["user_id"] == guardian_id:
            return None
        self.db.execute("UPDATE users SET guardian_id=?, invite_code=NULL WHERE user_id=?", (guardian_id, row["user_id"]))
        self.db.commit()
        return row["name"] or "your family member"

    def get_guardian(self, user_id: int) -> int | None:
        row = self.db.execute("SELECT guardian_id FROM users WHERE user_id=?", (user_id,)).fetchone()
        return row["guardian_id"] if row else None

    def remove_guardian(self, user_id: int) -> None:
        self.db.execute("UPDATE users SET guardian_id=NULL WHERE user_id=?", (user_id,))
        self.db.commit()

    # --- logging -------------------------------------------------------
    def log_check(self, user_id: int, kind: str, analysis) -> None:
        now = int(time.time())
        self.db.execute(
            "INSERT INTO checks(ts, user_id, kind, verdict, scam_type, confidence, rule_ids) VALUES (?,?,?,?,?,?,?)",
            (now, user_id, kind, analysis.verdict, analysis.scam_type, analysis.confidence,
             json.dumps([s.id for s in analysis.rules.signals])),
        )
        if analysis.verdict == "scam":
            r = analysis.rules
            for kind_, values in (("url", r.urls), ("upi", r.upi_ids), ("phone", r.phones)):
                for v in values:
                    self.db.execute(
                        "INSERT INTO indicators(value, kind, scam_type, last_seen) VALUES (?,?,?,?) "
                        "ON CONFLICT(value) DO UPDATE SET reports=reports+1, last_seen=excluded.last_seen",
                        (v.lower(), kind_, analysis.scam_type, now),
                    )
        self.db.commit()

    def known_indicators(self, values: list[str]) -> list[sqlite3.Row]:
        if not values:
            return []
        q = ",".join("?" * len(values))
        return self.db.execute(f"SELECT * FROM indicators WHERE value IN ({q})", [v.lower() for v in values]).fetchall()

    def stats(self) -> dict:
        rows = self.db.execute("SELECT verdict, COUNT(*) n FROM checks GROUP BY verdict").fetchall()
        top = self.db.execute(
            "SELECT scam_type, COUNT(*) n FROM checks WHERE verdict='scam' AND ts > ? GROUP BY scam_type ORDER BY n DESC LIMIT 5",
            (int(time.time()) - 7 * 86400,),
        ).fetchall()
        return {"by_verdict": {r["verdict"]: r["n"] for r in rows}, "top_week": [(r["scam_type"], r["n"]) for r in top]}
