# GAIA Shield — Full Audit Trail
# SQLite-backed, every single action logged with search & retention.

import json
import sqlite3
import time
import hashlib
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB = Path.home() / ".gaia-shield" / "audit.db"


class AuditTrail:
    """Thread-safe audit logger with SQLite backend."""

    def __init__(self, db_path: Path | None = None, retention_days: int = 90):
        self.db_path = db_path or DEFAULT_DB
        self.retention_days = retention_days
        self._local = threading.local()
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        if not hasattr(self._local, "conn") or self._local.conn is None:
            self.db_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.row_factory = sqlite3.Row
            self._local.conn = conn
        return self._local.conn

    def _init_db(self) -> None:
        conn = self._conn()
        conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                user_id TEXT NOT NULL,
                service TEXT NOT NULL,
                action TEXT NOT NULL,
                params_hash TEXT,
                result TEXT,
                status TEXT NOT NULL DEFAULT 'ok',
                ip TEXT,
                user_agent TEXT,
                duration_ms REAL,
                metadata TEXT
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(timestamp)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_service ON audit_log(service)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_status ON audit_log(status)")
        conn.commit()
        self._cleanup()

    def log(
        self,
        user_id: str,
        service: str,
        action: str,
        params: dict | None = None,
        result: str | None = None,
        status: str = "ok",
        ip: str = "unknown",
        user_agent: str = "",
        duration_ms: float = 0,
        metadata: dict | None = None,
    ) -> int:
        """Record an audit entry. Returns the row id."""
        conn = self._conn()
        params_hash = hashlib.sha256(json.dumps(params or {}, sort_keys=True).encode()).hexdigest()[:16]
        ts = time.time()
        cursor = conn.execute(
            """INSERT INTO audit_log (timestamp, user_id, service, action, params_hash,
               result, status, ip, user_agent, duration_ms, metadata)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                ts,
                user_id,
                service,
                action,
                params_hash,
                result[:2000] if result else None,
                status,
                ip,
                user_agent,
                duration_ms,
                json.dumps(metadata) if metadata else None,
            ),
        )
        conn.commit()
        return cursor.lastrowid

    def query(
        self,
        user_id: str | None = None,
        service: str | None = None,
        action: str | None = None,
        status: str | None = None,
        since: float | None = None,
        until: float | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict]:
        """Search the audit trail."""
        conn = self._conn()
        clauses = ["1=1"]
        params: list[Any] = []

        if user_id:
            clauses.append("user_id = ?")
            params.append(user_id)
        if service:
            clauses.append("service = ?")
            params.append(service)
        if action:
            clauses.append("action = ?")
            params.append(action)
        if status:
            clauses.append("status = ?")
            params.append(status)
        if since:
            clauses.append("timestamp >= ?")
            params.append(since)
        if until:
            clauses.append("timestamp <= ?")
            params.append(until)

        where = " AND ".join(clauses)
        rows = conn.execute(
            f"SELECT * FROM audit_log WHERE {where} ORDER BY timestamp DESC LIMIT ? OFFSET ?",
            params + [limit, offset],
        ).fetchall()

        return [dict(r) for r in rows]

    def stats(self, hours: float = 24) -> dict:
        """Get audit statistics for the last N hours."""
        conn = self._conn()
        since = time.time() - (hours * 3600)

        total = conn.execute("SELECT COUNT(*) as c FROM audit_log WHERE timestamp >= ?", (since,)).fetchone()["c"]
        by_service = conn.execute(
            "SELECT service, COUNT(*) as c FROM audit_log WHERE timestamp >= ? GROUP BY service ORDER BY c DESC",
            (since,),
        ).fetchall()
        by_user = conn.execute(
            "SELECT user_id, COUNT(*) as c FROM audit_log WHERE timestamp >= ? GROUP BY user_id ORDER BY c DESC",
            (since,),
        ).fetchall()
        errors = conn.execute(
            "SELECT COUNT(*) as c FROM audit_log WHERE timestamp >= ? AND status != 'ok'", (since,)
        ).fetchone()["c"]

        return {
            "total": total,
            "errors": errors,
            "hours": hours,
            "by_service": [dict(r) for r in by_service],
            "by_user": [dict(r) for r in by_user],
        }

    def anomalies(self, threshold: float = 0.85, window_hours: int = 1) -> list[dict]:
        """Detect anomalous activity patterns."""
        conn = self._conn()
        since = time.time() - (window_hours * 3600)

        # Find users with unusually high request counts
        rows = conn.execute(
            """SELECT user_id, service, action, COUNT(*) as c
               FROM audit_log WHERE timestamp >= ?
               GROUP BY user_id, service, action
               ORDER BY c DESC LIMIT 20""",
            (since,),
        ).fetchall()

        # Calculate mean + stddev for basic anomaly detection
        counts = [r["c"] for r in rows]
        if not counts or len(counts) < 2:
            return []

        mean = sum(counts) / len(counts)
        variance = sum((c - mean) ** 2 for c in counts) / len(counts)
        stddev = variance ** 0.5
        cutoff = mean + (stddev * 2)  # 2 sigma

        anomalies = []
        for r in rows:
            if r["c"] > cutoff and r["c"] > 5:
                anomalies.append({
                    "user_id": r["user_id"],
                    "service": r["service"],
                    "action": r["action"],
                    "count": r["c"],
                    "mean": round(mean, 1),
                    "stddev": round(stddev, 1),
                    "severity": "CRITICAL" if r["c"] > cutoff * 1.5 else "WARNING",
                })

        return anomalies

    def _cleanup(self) -> None:
        """Delete records older than retention_days."""
        cutoff = time.time() - (self.retention_days * 86400)
        self._conn().execute("DELETE FROM audit_log WHERE timestamp < ?", (cutoff,))
        self._conn().commit()
        self._conn().execute("VACUUM")


# Singleton
audit = AuditTrail()
