# GAIA Shield — Service Proxies
# Authenticated pass-through to external APIs using credentials from the vault.

import time
from typing import Any

import httpx
from vault import get_credential


class ServiceProxy:
    """Base proxy for external service APIs."""

    def __init__(self, name: str, base_url: str, auth_header: str = "Authorization", auth_prefix: str = "Bearer"):
        self.name = name
        self.base_url = base_url.rstrip("/")
        self.auth_header = auth_header
        self.auth_prefix = auth_prefix

    def _token(self) -> str | None:
        return get_credential(self.name, "token") or get_credential(self.name, "api_key")

    def _headers(self, extra: dict | None = None) -> dict:
        h = {}
        token = self._token()
        if token:
            h[self.auth_header] = f"{self.auth_prefix} {token}" if self.auth_prefix else token
        if extra:
            h.update(extra)
        return h

    async def request(
        self,
        method: str,
        path: str,
        params: dict | None = None,
        json_body: dict | None = None,
        data: dict | None = None,
        headers: dict | None = None,
    ) -> dict[str, Any]:
        url = f"{self.base_url}{path}"
        start = time.time()
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.request(
                method=method,
                url=url,
                params=params,
                json=json_body,
                data=data,
                headers=self._headers(headers),
            )
            elapsed = (time.time() - start) * 1000
            try:
                body = resp.json()
            except Exception:
                body = {"_raw": resp.text[:5000]}
            return {
                "status": resp.status_code,
                "headers": dict(resp.headers),
                "body": body,
                "elapsed_ms": round(elapsed, 1),
            }


# --- Concrete proxies ---

github = ServiceProxy(
    name="github",
    base_url="https://api.github.com",
    auth_prefix="token",
)

vercel = ServiceProxy(
    name="vercel",
    base_url="https://api.vercel.com",
)

stripe = ServiceProxy(
    name="stripe",
    base_url="https://api.stripe.com/v1",
    auth_header="Authorization",
    auth_prefix="Bearer",
)


class SupabaseProxy:
    """Supabase needs per-project config."""
    def __init__(self):
        self.name = "supabase"

    async def request(self, method: str, path: str, **kwargs) -> dict:
        project = kwargs.pop("_project", None) or "default"
        url = get_credential(self.name, f"{project}_url")
        anon_key = get_credential(self.name, f"{project}_anon_key")
        service_key = get_credential(self.name, f"{project}_service_key")

        full_url = f"{url.rstrip('/')}{path}" if url else f"https://api.supabase.com{path}"
        headers = {
            "apikey": service_key or anon_key or "",
            "Authorization": f"Bearer {service_key or anon_key or ''}",
        }

        start = time.time()
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.request(method=method, url=full_url, headers=headers, **kwargs)
            elapsed = (time.time() - start) * 1000
            try:
                body = resp.json()
            except Exception:
                body = {"_raw": resp.text[:5000]}
            return {"status": resp.status_code, "headers": dict(resp.headers), "body": body, "elapsed_ms": round(elapsed, 1)}


supabase = SupabaseProxy()


class GmailProxy:
    def __init__(self):
        self.name = "gmail"

    async def request(self, method: str, path: str, **kwargs) -> dict:
        token = get_credential(self.name, "access_token")
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        url = f"https://gmail.googleapis.com{path}"
        start = time.time()
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.request(method=method, url=url, headers=headers, **kwargs)
            elapsed = (time.time() - start) * 1000
            try:
                body = resp.json()
            except Exception:
                body = {"_raw": resp.text[:5000]}
            return {"status": resp.status_code, "headers": dict(resp.headers), "body": body, "elapsed_ms": round(elapsed, 1)}


gmail = GmailProxy()


class CalendarProxy:
    def __init__(self):
        self.name = "calendar"

    async def request(self, method: str, path: str, **kwargs) -> dict:
        token = get_credential(self.name, "access_token")
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        url = f"https://www.googleapis.com/calendar/v3{path}"
        start = time.time()
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.request(method=method, url=url, headers=headers, **kwargs)
            elapsed = (time.time() - start) * 1000
            try:
                body = resp.json()
            except Exception:
                body = {"_raw": resp.text[:5000]}
            return {"status": resp.status_code, "headers": dict(resp.headers), "body": body, "elapsed_ms": round(elapsed, 1)}


calendar = CalendarProxy()


# Registry
PROXIES: dict[str, ServiceProxy | SupabaseProxy | GmailProxy | CalendarProxy] = {
    "github": github,
    "vercel": vercel,
    "stripe": stripe,
    "supabase": supabase,
    "gmail": gmail,
    "calendar": calendar,
}
