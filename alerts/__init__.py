# GAIA Shield — Real-time Alert System
# Anomaly detection + alert routing via WhatsApp (Hermes/OpenClaw).

import time
import threading
import json
from datetime import datetime, timezone
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable

from audit import audit as audit_trail


class AlertLevel(str, Enum):
    INFO = "INFO"
    WARNING = "WARNING"
    CRITICAL = "CRITICAL"


@dataclass
class Alert:
    level: AlertLevel
    title: str
    message: str
    service: str = "gaia-shield"
    user_id: str = "system"
    timestamp: float = field(default_factory=time.time)
    metadata: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "level": self.level.value,
            "title": self.title,
            "message": self.message,
            "service": self.service,
            "user_id": self.user_id,
            "timestamp": self.timestamp,
            "ts_iso": datetime.fromtimestamp(self.timestamp, tz=timezone.utc).isoformat(),
            "metadata": self.metadata,
        }


class AlertEngine:
    """Detect anomalies and route alerts to configured channels."""

    def __init__(self, config: dict | None = None):
        self.config = config or {}
        self._handlers: list[Callable] = []
        self._recent: list[Alert] = []  # last 100
        self._lock = threading.Lock()
        self._check_interval = 300  # 5 min
        self._running = False
        self._thread: threading.Thread | None = None

    def register_handler(self, handler: Callable[[Alert], None]) -> None:
        """Register a callback that receives every alert."""
        self._handlers.append(handler)

    def fire(self, level: AlertLevel, title: str, message: str, **kwargs) -> Alert:
        """Fire an alert immediately."""
        alert = Alert(level=level, title=title, message=message, **kwargs)
        with self._lock:
            self._recent.append(alert)
            if len(self._recent) > 100:
                self._recent = self._recent[-100:]

        # Also log to audit trail
        audit_trail.log(
            user_id=alert.user_id,
            service=alert.service,
            action=f"alert:{level.value}",
            result=message,
            status="ok" if level != AlertLevel.CRITICAL else "alert",
            metadata=alert.to_dict(),
        )

        # Notify all handlers
        for handler in self._handlers:
            try:
                handler(alert)
            except Exception as e:
                print(f"[ALERT] Handler error: {e}")

        return alert

    def info(self, title: str, message: str, **kwargs) -> Alert:
        return self.fire(AlertLevel.INFO, title, message, **kwargs)

    def warn(self, title: str, message: str, **kwargs) -> Alert:
        return self.fire(AlertLevel.WARNING, title, message, **kwargs)

    def critical(self, title: str, message: str, **kwargs) -> Alert:
        return self.fire(AlertLevel.CRITICAL, title, message, **kwargs)

    def get_recent(self, limit: int = 50, level: str | None = None) -> list[dict]:
        """Get recent alerts, optionally filtered by level."""
        alerts = list(self._recent)
        if level:
            alerts = [a for a in alerts if a.level.value == level.upper()]
        return [a.to_dict() for a in alerts[-limit:]]

    def check_anomalies(self, threshold: float = 0.85) -> list[dict]:
        """Run anomaly detection and fire any alerts found."""
        anomalies = audit_trail.anomalies(threshold=threshold)
        for a in anomalies:
            level = AlertLevel.CRITICAL if a["severity"] == "CRITICAL" else AlertLevel.WARNING
            self.fire(
                level=level,
                title=f"Anomaly: {a['user_id']} on {a['service']}/{a['action']}",
                message=f"{a['count']} requests detected (mean: {a['mean']}, stddev: {a['stddev']})",
                user_id=a["user_id"],
                service=a["service"],
                metadata={"anomaly": a},
            )
        return anomalies

    def start_background(self, interval: int = 300) -> None:
        """Start background anomaly scanning."""
        if self._running:
            return
        self._check_interval = interval
        self._running = True
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._running = False

    def _loop(self) -> None:
        while self._running:
            try:
                self.check_anomalies()
            except Exception as e:
                print(f"[ALERT] Background scan error: {e}")
            time.sleep(self._check_interval)


# Singleton
alerts = AlertEngine()
