"""SQLite store for reputation results, the whitelist and the activity log.

Every public method opens its own short-lived connection, so the store can be
used from worker threads without sharing a connection between threads.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path

from .models import IndicatorType, Reputation, Verdict

_SCHEMA = """
CREATE TABLE IF NOT EXISTS indicators (
    value         TEXT PRIMARY KEY,
    kind          TEXT NOT NULL,
    verdict       TEXT NOT NULL DEFAULT 'pending',
    vt_malicious  INTEGER,
    vt_suspicious INTEGER,
    vt_total      INTEGER,
    vt_reputation INTEGER,
    abuse_score   INTEGER,
    abuse_reports INTEGER,
    country       TEXT,
    owner         TEXT,
    tags          TEXT NOT NULL DEFAULT '[]',
    checked_at    TEXT,
    whitelisted   INTEGER NOT NULL DEFAULT 0,
    note          TEXT
);
CREATE INDEX IF NOT EXISTS idx_indicators_verdict ON indicators(verdict);
CREATE TABLE IF NOT EXISTS activity (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    ts      TEXT NOT NULL,
    tool    TEXT NOT NULL,
    title   TEXT NOT NULL,
    summary TEXT NOT NULL
);
"""

_COLUMNS = (
    "value",
    "kind",
    "verdict",
    "vt_malicious",
    "vt_suspicious",
    "vt_total",
    "vt_reputation",
    "abuse_score",
    "abuse_reports",
    "country",
    "owner",
    "tags",
    "checked_at",
    "whitelisted",
    "note",
)


def utc_now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _row_to_reputation(row: sqlite3.Row) -> Reputation:
    return Reputation(
        value=row["value"],
        kind=IndicatorType(row["kind"]),
        verdict=Verdict(row["verdict"]),
        vt_malicious=row["vt_malicious"],
        vt_suspicious=row["vt_suspicious"],
        vt_total=row["vt_total"],
        vt_reputation=row["vt_reputation"],
        abuse_score=row["abuse_score"],
        abuse_reports=row["abuse_reports"],
        country=row["country"],
        owner=row["owner"],
        tags=json.loads(row["tags"] or "[]"),
        checked_at=row["checked_at"],
        whitelisted=bool(row["whitelisted"]),
        note=row["note"],
    )


class Cache:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(_SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path, timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            with conn:  # commits on success, rolls back on exception
                yield conn
        finally:
            conn.close()

    # ------------------------------------------------------------ indicators
    def get(self, value: str) -> Reputation | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM indicators WHERE value = ?", (value,)).fetchone()
        return _row_to_reputation(row) if row else None

    def get_many(self, values: Iterable[str]) -> dict[str, Reputation]:
        values = list(values)
        found: dict[str, Reputation] = {}
        with self._connect() as conn:
            # Stay well below SQLite's limit on bound parameters.
            for start in range(0, len(values), 500):
                chunk = values[start : start + 500]
                marks = ",".join("?" * len(chunk))
                for row in conn.execute(f"SELECT * FROM indicators WHERE value IN ({marks})", chunk):
                    found[row["value"]] = _row_to_reputation(row)
        return found

    def upsert(self, rep: Reputation) -> None:
        """Store a lookup result. The whitelist flag is owned by set_whitelisted()."""
        data = rep.to_dict()
        data["tags"] = json.dumps(rep.tags)
        data["whitelisted"] = int(rep.whitelisted)
        columns = ",".join(_COLUMNS)
        marks = ",".join(f":{c}" for c in _COLUMNS)
        updates = ",".join(f"{c}=excluded.{c}" for c in _COLUMNS if c not in ("value", "whitelisted"))
        with self._connect() as conn:
            conn.execute(
                f"INSERT INTO indicators ({columns}) VALUES ({marks}) ON CONFLICT(value) DO UPDATE SET {updates}",
                data,
            )

    def set_whitelisted(self, value: str, kind: IndicatorType, whitelisted: bool) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO indicators (value, kind, whitelisted) VALUES (?, ?, ?) "
                "ON CONFLICT(value) DO UPDATE SET whitelisted = excluded.whitelisted",
                (value, kind.value, int(whitelisted)),
            )

    def is_fresh(self, rep: Reputation, ttl_days: int) -> bool:
        if rep.checked_at is None or rep.verdict in (Verdict.PENDING, Verdict.ERROR):
            return False
        checked = datetime.fromisoformat(rep.checked_at)
        return datetime.now(UTC) - checked < timedelta(days=ttl_days)

    def search(self, text: str = "", verdict: Verdict | None = None, limit: int = 5000) -> list[Reputation]:
        query = "SELECT * FROM indicators WHERE value LIKE ?"
        params: list = [f"%{text}%"]
        if verdict is Verdict.WHITELISTED:
            query += " AND whitelisted = 1"
        elif verdict is not None:
            query += " AND verdict = ? AND whitelisted = 0"
            params.append(verdict.value)
        query += " ORDER BY COALESCE(checked_at, '') DESC LIMIT ?"
        params.append(limit)
        with self._connect() as conn:
            return [_row_to_reputation(r) for r in conn.execute(query, params)]

    def delete(self, values: Iterable[str]) -> None:
        with self._connect() as conn:
            conn.executemany("DELETE FROM indicators WHERE value = ?", [(v,) for v in values])

    def verdict_counts(self) -> dict[Verdict, int]:
        counts = {v: 0 for v in Verdict}
        with self._connect() as conn:
            for row in conn.execute(
                "SELECT CASE WHEN whitelisted = 1 THEN 'whitelisted' ELSE verdict END AS v, COUNT(*) AS n "
                "FROM indicators GROUP BY v"
            ):
                counts[Verdict(row["v"])] = row["n"]
        return counts

    # -------------------------------------------------------------- activity
    def log_activity(self, tool: str, title: str, summary: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO activity (ts, tool, title, summary) VALUES (?, ?, ?, ?)",
                (utc_now(), tool, title, summary),
            )
            # Keep the log bounded.
            conn.execute("DELETE FROM activity WHERE id NOT IN (SELECT id FROM activity ORDER BY id DESC LIMIT 200)")

    def recent_activity(self, limit: int = 20) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT ts, tool, title, summary FROM activity ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in rows]
