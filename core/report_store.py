from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import time
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = Path(os.environ.get("DDOS_DB_PATH", Path.home() / ".config" / "ddos-toolkit" / "runs.sqlite3"))


class ReportStore:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else DEFAULT_DB_PATH
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=5.0)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA synchronous=NORMAL")
        connection.execute("PRAGMA busy_timeout=5000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    target_id TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    scenario TEXT NOT NULL,
                    status TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL,
                    data_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_runs_created ON runs(created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_runs_target ON runs(target_id, created_at DESC);
                CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS approvals (
                    token_hash TEXT PRIMARY KEY,
                    target_id TEXT NOT NULL,
                    profile TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    used_at REAL
                );
                """
            )
            db.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('schema_version','1')")
        self.prune()

    def prune(self, retention_days: int | None = None) -> int:
        days = retention_days or int(os.environ.get("DDOS_RETENTION_DAYS", "30"))
        if days <= 0:
            return 0
        cutoff = time.time() - days * 86400
        with self._connect() as db:
            removed = db.execute("DELETE FROM runs WHERE created_at < ?", (cutoff,)).rowcount
            db.execute("DELETE FROM approvals WHERE expires_at < ? OR used_at IS NOT NULL", (time.time(),))
        return int(removed)

    def save_run(self, data: dict[str, Any]) -> None:
        now = time.time()
        run_id = str(data["run_id"])
        payload = json.dumps(data, default=str, sort_keys=True)
        with self._connect() as db:
            db.execute(
                """
                INSERT INTO runs(run_id,target_id,profile,scenario,status,created_at,updated_at,data_json)
                VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(run_id) DO UPDATE SET
                  status=excluded.status, updated_at=excluded.updated_at, data_json=excluded.data_json
                """,
                (
                    run_id,
                    str(data.get("target_id", "")),
                    str(data.get("profile", "")),
                    str(data.get("scenario", "")),
                    str(data.get("status", "unknown")),
                    float(data.get("created_at", now)),
                    now,
                    payload,
                ),
            )

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as db:
            row = db.execute("SELECT data_json FROM runs WHERE run_id=?", (run_id,)).fetchone()
        return json.loads(row["data_json"]) if row else None

    def list_runs(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute("SELECT data_json FROM runs ORDER BY created_at DESC LIMIT ?", (limit,)).fetchall()
        return [json.loads(row["data_json"]) for row in rows]

    def issue_approval(self, target_id: str, profile: str, ttl: float = 300) -> str:
        token = secrets.token_urlsafe(24)
        token_hash = hashlib.sha256(token.encode()).hexdigest()
        with self._connect() as db:
            db.execute(
                "INSERT INTO approvals(token_hash,target_id,profile,expires_at,used_at) VALUES(?,?,?,?,NULL)",
                (token_hash, target_id, profile, time.time() + ttl),
            )
        return token

    def consume_approval(self, token: str, target_id: str, profile: str) -> bool:
        if not token:
            return False
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = time.time()
        with self._connect() as db:
            row = db.execute(
                "SELECT target_id,profile,expires_at,used_at FROM approvals WHERE token_hash=?", (digest,)
            ).fetchone()
            if (
                not row
                or row["used_at"] is not None
                or row["expires_at"] < now
                or row["target_id"] != target_id
                or row["profile"] != profile
            ):
                return False
            updated = db.execute("UPDATE approvals SET used_at=? WHERE token_hash=? AND used_at IS NULL", (now, digest))
            return updated.rowcount == 1
