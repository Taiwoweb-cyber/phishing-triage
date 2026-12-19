"""SQLite storage for enrichment caching and case history."""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from datetime import UTC
from pathlib import Path
from typing import Any


class Store:
    """SQLite-backed cache and case history store."""

    def __init__(self, db_path: str | Path, ttl_seconds: int = 86400) -> None:
        self.db_path = Path(db_path)
        self.ttl_seconds = ttl_seconds
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS enrichment_cache (
                    provider TEXT NOT NULL,
                    indicator_type TEXT NOT NULL,
                    indicator TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    fetched_at REAL NOT NULL,
                    PRIMARY KEY (provider, indicator_type, indicator)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL,
                    input_file TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    report_json TEXT NOT NULL
                )
                """
            )

    def get_enrichment(
        self, provider: str, indicator_type: str, indicator: str
    ) -> dict[str, Any] | None:
        """Return a cached enrichment payload if present and not expired."""
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT payload, fetched_at FROM enrichment_cache "
                "WHERE provider = ? AND indicator_type = ? AND indicator = ?",
                (provider, indicator_type, indicator),
            ).fetchone()
        if row is None:
            return None
        if time.time() - float(row["fetched_at"]) > self.ttl_seconds:
            return None
        try:
            return json.loads(row["payload"])
        except json.JSONDecodeError:
            return None

    def set_enrichment(
        self,
        provider: str,
        indicator_type: str,
        indicator: str,
        payload: dict[str, Any],
    ) -> None:
        """Insert or refresh a cached enrichment result."""
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT OR REPLACE INTO enrichment_cache "
                "(provider, indicator_type, indicator, payload, fetched_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    provider,
                    indicator_type,
                    indicator,
                    json.dumps(payload, ensure_ascii=False),
                    time.time(),
                ),
            )

    def save_case(
        self, input_file: str, verdict: str, confidence: float, report: dict[str, Any]
    ) -> int:
        """Persist a completed triage case and return its row id."""
        from datetime import datetime

        created_at = datetime.now(UTC).isoformat()
        with closing(self._connect()) as conn, conn:
            cur = conn.execute(
                "INSERT INTO cases (created_at, input_file, verdict, confidence, report_json) "
                "VALUES (?, ?, ?, ?, ?)",
                (
                    created_at,
                    input_file,
                    verdict,
                    confidence,
                    json.dumps(report, ensure_ascii=False),
                ),
            )
            return int(cur.lastrowid)

    def update_case_report(self, case_id: int, report: dict[str, Any]) -> None:
        """Refresh the stored report JSON for an existing case."""
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "UPDATE cases SET report_json = ? WHERE id = ?",
                (json.dumps(report, ensure_ascii=False), case_id),
            )

    def list_cases(self, limit: int = 20) -> list[dict[str, Any]]:
        """Return recent cases (newest first) without the full report body."""
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT id, created_at, input_file, verdict, confidence FROM cases "
                "ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(row) for row in rows]

    def get_case(self, case_id: int) -> dict[str, Any] | None:
        """Return a stored case including its full report, or None."""
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM cases WHERE id = ?", (case_id,)).fetchone()
        if row is None:
            return None
        result = dict(row)
        try:
            result["report"] = json.loads(result.pop("report_json"))
        except json.JSONDecodeError:
            result["report"] = None
        return result
