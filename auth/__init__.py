# GAIA Shield — Access Control Engine
# Role-based access with per-user overrides, block list, and rate limiting.

import time
import hashlib
import threading
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

import yaml
from pathlib import Path

CONFIG_PATH = Path(__file__).resolve().parent.parent / "config.yaml"


@dataclass
class AccessRule:
    services: list[str]  # ["*"] = all
    actions: list[str]   # ["*"] = all


@dataclass
class UserAccess:
    role: str
    phone: str
    blocked: bool = False


@dataclass
class AuthResult:
    allowed: bool
    reason: str = ""
    rate_limited: bool = False


class RateLimiter:
    """Token-bucket-style rate limiter per user."""

    def __init__(self):
        self._buckets: dict[str, tuple[float, int]] = {}  # user -> (last_reset, count)
        self._lock = threading.Lock()

    def _get_limit(self, role: str, config: dict) -> int:
        limits = config.get("rate_limit", {})
        return limits.get(role, limits.get("default", 60))

    def check(self, user_id: str, role: str, config: dict) -> bool:
        limit = self._get_limit(role, config)
        now = time.time()
        with self._lock:
            last_reset, count = self._buckets.get(user_id, (now, 0))
            if now - last_reset > 60:
                last_reset = now
                count = 0
            count += 1
            self._buckets[user_id] = (last_reset, count)
            return count <= limit

    def remaining(self, user_id: str, role: str, config: dict) -> int:
        limit = self._get_limit(role, config)
        now = time.time()
        with self._lock:
            last_reset, count = self._buckets.get(user_id, (now, 0))
            if now - last_reset > 60:
                return limit
            return max(0, limit - count)


class AccessEngine:
    """Central access control engine for GAIA Shield."""

    def __init__(self, config_path: Path | None = None):
        self.config_path = config_path or CONFIG_PATH
        self.rate_limiter = RateLimiter()
        self._config: dict = {}
        self._reload()

    def _reload(self) -> None:
        if self.config_path.exists():
            with open(self.config_path) as f:
                self._config = yaml.safe_load(f) or {}

    @property
    def config(self) -> dict:
        return self._config

    def is_gaia(self, user_id: str) -> bool:
        """GAIA itself always has full access."""
        return user_id == "gaia" or user_id.startswith("gaia:")

    def get_user(self, user_id: str) -> UserAccess | None:
        users = self._config.get("team", {}).get("users", {})
        if user_id in users:
            u = users[user_id]
            return UserAccess(
                role=u.get("role", "viewer"),
                phone=u.get("phone", ""),
                blocked=user_id in self._config.get("team", {}).get("blocked", []),
            )
        return None

    def check(self, user_id: str, service: str, action: str, ip: str = "unknown") -> AuthResult:
        """
        Check if a user is authorized to perform an action on a service.
        Returns AuthResult with allowed + reason.
        """
        # GAIA bypass
        if self.is_gaia(user_id):
            return AuthResult(allowed=True, reason="gaia-bypass")

        # Unknown user
        user = self.get_user(user_id)
        if user is None:
            return AuthResult(allowed=False, reason=f"unknown-user:{user_id}")

        # Blocked
        if user.blocked:
            return AuthResult(allowed=False, reason=f"blocked:{user_id}")

        # Rate limit
        if not self.rate_limiter.check(user_id, user.role, self._config):
            return AuthResult(allowed=False, reason="rate-limited", rate_limited=True)

        # Role check
        roles = self._config.get("team", {}).get("roles", {})
        role_def = roles.get(user.role)
        if not role_def:
            return AuthResult(allowed=False, reason=f"unknown-role:{user.role}")

        allowed_services = role_def.get("services", [])
        allowed_actions = role_def.get("actions", [])

        svc_ok = "*" in allowed_services or service in allowed_services
        act_ok = "*" in allowed_actions or action in allowed_actions

        if svc_ok and act_ok:
            return AuthResult(allowed=True, reason=f"role:{user.role}")
        return AuthResult(allowed=False, reason=f"denied:{service}/{action}")

    def list_rules(self) -> dict:
        """Return current access rules for the dashboard."""
        return {
            "roles": self._config.get("team", {}).get("roles", {}),
            "users": {
                uid: {k: v for k, v in u.items() if k != "phone"}
                for uid, u in self._config.get("team", {}).get("users", {}).items()
            },
            "blocked": self._config.get("team", {}).get("blocked", []),
            "rate_limits": self._config.get("rate_limit", {}),
        }

    def add_rule(self, user_id: str, role: str) -> None:
        """Add or update a user's role."""
        self._config.setdefault("team", {}).setdefault("users", {})[user_id] = {"role": role}
        with open(self.config_path, "w") as f:
            yaml.safe_dump(self._config, f, default_flow_style=False)

    def block_user(self, user_id: str) -> None:
        """Block a user entirely."""
        blocked = self._config.setdefault("team", {}).setdefault("blocked", [])
        if user_id not in blocked:
            blocked.append(user_id)
        with open(self.config_path, "w") as f:
            yaml.safe_dump(self._config, f, default_flow_style=False)

    def unblock_user(self, user_id: str) -> None:
        """Remove a user from the block list."""
        blocked = self._config.get("team", {}).get("blocked", [])
        if user_id in blocked:
            blocked.remove(user_id)
        with open(self.config_path, "w") as f:
            yaml.safe_dump(self._config, f, default_flow_style=False)

    def remove_user(self, user_id: str) -> None:
        """Remove a user entirely."""
        self._config.get("team", {}).get("users", {}).pop(user_id, None)
        with open(self.config_path, "w") as f:
            yaml.safe_dump(self._config, f, default_flow_style=False)


# Singleton
engine = AccessEngine()
