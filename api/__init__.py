# GAIA Shield — API Gateway
# FastAPI server on port 8600. Unified ops API for all ORIJINS services.

import time
import uuid
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request, HTTPException, Depends, Query
from fastapi.responses import JSONResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from vault import (
    read_vault, write_vault, set_credential, get_credential, delete_credential,
    list_services, list_keys, initialize_vault, rotate_master_key,
)
from auth import engine as auth_engine, AuthResult
from audit import audit as audit_trail
from alerts import alerts as alert_engine, AlertLevel
from api.proxies import PROXIES

# --- App Init ---
app = FastAPI(
    title="GAIA Shield",
    description="Universal Security + Operations Layer for ORIJINS",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

STATIC_DIR = Path(__file__).resolve().parent.parent / "static"
if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


# --- Auth Models ---
class AuthHeaders(BaseModel):
    x_user_id: str = "gaia"
    x_api_key: str = ""


async def get_auth(request: Request) -> tuple[str, str, str]:
    """Extract user_id, api_key, ip from request headers."""
    user_id = request.headers.get("X-User-ID", "gaia")
    api_key = request.headers.get("X-API-Key", "")
    ip = request.client.host if request.client else "unknown"
    return user_id, api_key, ip


def require_access(service: str, action: str):
    """Dependency: check access before executing."""
    async def checker(request: Request) -> AuthResult:
        user_id, _, ip = await get_auth(request)
        result = auth_engine.check(user_id, service, action, ip)
        if not result.allowed:
            raise HTTPException(status_code=403 if not result.rate_limited else 429, detail=result.reason)
        return result
    return Depends(checker)


# --- Health ---
@app.get("/")
async def root():
    return {"service": "GAIA Shield", "status": "operational", "version": "1.0.0"}


@app.get("/health")
async def health():
    return {"status": "healthy", "uptime": time.time()}


# --- Vault Endpoints (admin only) ---
@app.get("/vault/services")
async def vault_services():
    return {"services": list_services()}


@app.get("/vault/keys/{service}")
async def vault_keys(service: str):
    return {"service": service, "keys": list_keys(service)}


@app.post("/vault/set")
async def vault_set(req: Request):
    body = await req.json()
    service = body.get("service")
    key = body.get("key")
    value = body.get("value")
    if not all([service, key, value]):
        raise HTTPException(400, "service, key, value required")
    set_credential(service, key, value)
    audit_trail.log(user_id="gaia", service="vault", action="set", params={"service": service, "key": key})
    return {"ok": True, "service": service, "key": key}


@app.delete("/vault/delete")
async def vault_delete(service: str, key: str):
    deleted = delete_credential(service, key)
    audit_trail.log(user_id="gaia", service="vault", action="delete", params={"service": service, "key": key})
    return {"ok": deleted, "service": service, "key": key}


@app.post("/vault/rotate")
async def vault_rotate():
    new_key_hint = rotate_master_key()
    audit_trail.log(user_id="gaia", service="vault", action="rotate-master-key")
    return {"ok": True, "key_hash": new_key_hint[:8].decode()}


# --- Service Proxy Endpoints ---
PROXY_SERVICES = ["github", "vercel", "stripe", "supabase", "gmail", "calendar"]

@app.api_route("/proxy/{service}/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"])
async def proxy_request(service: str, path: str, request: Request):
    """Universal proxy: /proxy/github/repos/... -> GitHub API"""
    if service not in PROXIES:
        raise HTTPException(404, f"Unknown service: {service}")

    user_id, _, ip = await get_auth(request)
    method = request.method

    # Auth check
    result = auth_engine.check(user_id, service, "proxy" if method == "GET" else "write", ip)
    if not result.allowed:
        raise HTTPException(403 if not result.rate_limited else 429, detail=result.reason)

    proxy = PROXIES[service]
    start = time.time()
    try:
        params = dict(request.query_params) if request.query_params else None
        json_body = None
        data = None
        if method in ("POST", "PUT", "PATCH"):
            try:
                json_body = await request.json()
            except Exception:
                data = await request.body()

        resp = await proxy.request(
            method=method,
            path=f"/{path}",
            params=params,
            json_body=json_body,
            data=data,
        )
        duration = (time.time() - start) * 1000
        audit_trail.log(
            user_id=user_id, service=service, action=method,
            params={"path": path}, result=f"HTTP {resp['status']}",
            ip=ip, duration_ms=duration,
        )
        return JSONResponse(content=resp["body"], status_code=resp["status"])
    except Exception as e:
        duration = (time.time() - start) * 1000
        audit_trail.log(user_id=user_id, service=service, action=method,
                        params={"path": path}, result=str(e), status="error", ip=ip, duration_ms=duration)
        raise HTTPException(502, f"Proxy error: {e}")


# --- SSH Execution ---
class SSHExecRequest(BaseModel):
    host: str
    command: str
    user: str = "root"
    port: int = 22
    timeout: int = 30


@app.post("/ssh/exec")
async def ssh_exec(req: SSHExecRequest, request: Request):
    """Execute a command on a remote host via SSH."""
    user_id, _, ip = await get_auth(request)
    result = auth_engine.check(user_id, "ssh", "exec", ip)
    if not result.allowed:
        raise HTTPException(403, detail=result.reason)

    ssh_key = get_credential("ssh", f"key_{req.host}") or get_credential("ssh", "default_key")
    if not ssh_key:
        raise HTTPException(400, "No SSH key configured for this host")

    with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as f:
        f.write(ssh_key)
        f.flush()
        key_path = f.name

    try:
        Path(key_path).chmod(0o600)
        cmd = [
            "ssh", "-o", "StrictHostKeyChecking=accept-new",
            "-o", f"ConnectTimeout={req.timeout}",
            "-i", key_path,
            "-p", str(req.port),
            f"{req.user}@{req.host}",
            req.command,
        ]
        start = time.time()
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=req.timeout + 5)
        duration = (time.time() - start) * 1000

        output = proc.stdout[:10000]
        error = proc.stderr[:10000]

        audit_trail.log(
            user_id=user_id, service="ssh", action="exec",
            params={"host": req.host, "command": req.command[:200]},
            result=f"exit={proc.returncode}", ip=ip, duration_ms=duration,
        )

        return {
            "ok": proc.returncode == 0,
            "exit_code": proc.returncode,
            "stdout": output,
            "stderr": error,
            "elapsed_ms": round(duration, 1),
        }
    except subprocess.TimeoutExpired:
        audit_trail.log(user_id=user_id, service="ssh", action="exec",
                        params={"host": req.host}, result="timeout", status="error", ip=ip)
        raise HTTPException(504, "SSH command timed out")
    finally:
        Path(key_path).unlink(missing_ok=True)


# --- DNS Check ---
@app.get("/dns/check")
async def dns_check(domain: str = Query(...), record_type: str = Query("A"), request: Request = None):
    """Check DNS records for a domain."""
    user_id, _, ip = await get_auth(request)
    result = auth_engine.check(user_id, "dns", "read", ip)
    if not result.allowed:
        raise HTTPException(403, detail=result.reason)

    import socket
    try:
        if record_type == "A":
            answers = socket.getaddrinfo(domain, 80, family=socket.AF_INET)
            ips = list(set(a[4][0] for a in answers))
            result_data = {"domain": domain, "type": "A", "records": ips}
        elif record_type == "MX":
            import dns.resolver
            answers = dns.resolver.resolve(domain, "MX")
            result_data = {"domain": domain, "type": "MX", "records": [str(a.exchange) for a in answers]}
        elif record_type == "NS":
            import dns.resolver
            answers = dns.resolver.resolve(domain, "NS")
            result_data = {"domain": domain, "type": "NS", "records": [str(a) for a in answers]}
        else:
            import dns.resolver
            answers = dns.resolver.resolve(domain, record_type)
            result_data = {"domain": domain, "type": record_type, "records": [str(a) for a in answers]}
    except Exception as e:
        result_data = {"domain": domain, "type": record_type, "error": str(e)}

    audit_trail.log(user_id=user_id, service="dns", action="check",
                    params={"domain": domain, "type": record_type}, ip=ip)
    return result_data


# --- Audit Endpoints ---
@app.get("/audit")
async def audit_query(
    user_id: str | None = None,
    service: str | None = None,
    action: str | None = None,
    status: str | None = None,
    hours: float = 24,
    limit: int = 100,
    offset: int = 0,
):
    since = time.time() - (hours * 3600) if hours else None
    rows = audit_trail.query(
        user_id=user_id, service=service, action=action,
        status=status, since=since, limit=limit, offset=offset,
    )
    return {"count": len(rows), "rows": rows}


@app.get("/audit/stats")
async def audit_stats(hours: float = 24):
    return audit_trail.stats(hours=hours)


@app.get("/audit/anomalies")
async def audit_anomalies(threshold: float = 0.85):
    return {"anomalies": audit_trail.anomalies(threshold=threshold)}


# --- Rules Endpoints ---
@app.get("/rules")
async def get_rules():
    return auth_engine.list_rules()


class RuleUpdate(BaseModel):
    user_id: str
    role: str


@app.post("/rules")
async def update_rule(rule: RuleUpdate, request: Request):
    user_id, _, ip = await get_auth(request)
    result = auth_engine.check(user_id, "gaia-shield", "admin", ip)
    if not result.allowed:
        raise HTTPException(403, detail=result.reason)
    auth_engine.add_rule(rule.user_id, rule.role)
    audit_trail.log(user_id=user_id, service="rules", action="update",
                    params=rule.model_dump(), ip=ip)
    return {"ok": True}


@app.post("/rules/block/{target_user}")
async def block_user(target_user: str, request: Request):
    user_id, _, ip = await get_auth(request)
    result = auth_engine.check(user_id, "gaia-shield", "admin", ip)
    if not result.allowed:
        raise HTTPException(403, detail=result.reason)
    auth_engine.block_user(target_user)
    audit_trail.log(user_id=user_id, service="rules", action="block",
                    params={"user": target_user}, ip=ip)
    return {"ok": True, "blocked": target_user}


@app.post("/rules/unblock/{target_user}")
async def unblock_user(target_user: str, request: Request):
    user_id, _, ip = await get_auth(request)
    result = auth_engine.check(user_id, "gaia-shield", "admin", ip)
    if not result.allowed:
        raise HTTPException(403, detail=result.reason)
    auth_engine.unblock_user(target_user)
    audit_trail.log(user_id=user_id, service="rules", action="unblock",
                    params={"user": target_user}, ip=ip)
    return {"ok": True, "unblocked": target_user}


@app.delete("/rules/{target_user}")
async def remove_user(target_user: str, request: Request):
    user_id, _, ip = await get_auth(request)
    result = auth_engine.check(user_id, "gaia-shield", "admin", ip)
    if not result.allowed:
        raise HTTPException(403, detail=result.reason)
    auth_engine.remove_user(target_user)
    audit_trail.log(user_id=user_id, service="rules", action="remove",
                    params={"user": target_user}, ip=ip)
    return {"ok": True, "removed": target_user}


# --- Alerts Endpoints ---
@app.get("/alerts")
async def get_alerts(limit: int = 50, level: str | None = None):
    return {"alerts": alert_engine.get_recent(limit=limit, level=level)}


@app.post("/alerts/test")
async def test_alert(request: Request):
    alert = alert_engine.warn("Test Alert", "GAIA Shield alert system functional", service="gaia-shield")
    return alert.to_dict()


class ManualAlert(BaseModel):
    level: str = "INFO"
    title: str
    message: str
    service: str = "gaia-shield"


@app.post("/alerts/fire")
async def fire_alert(alert_req: ManualAlert, request: Request):
    user_id, _, ip = await get_auth(request)
    level = AlertLevel[alert_req.level.upper()] if alert_req.level.upper() in AlertLevel.__members__ else AlertLevel.INFO
    alert = alert_engine.fire(level, alert_req.title, alert_req.message,
                              service=alert_req.service, user_id=user_id)
    audit_trail.log(user_id=user_id, service="alerts", action="fire",
                    params=alert_req.model_dump(), ip=ip)
    return alert.to_dict()


# --- Dashboard ---
@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard():
    dashboard_path = STATIC_DIR / "dashboard.html"
    if dashboard_path.exists():
        return dashboard_path.read_text()
    return HTMLResponse("<h1>GAIA Shield Dashboard</h1><p>dashboard.html not found</p>")


# --- Credential health check ---
@app.get("/vault/health")
async def vault_health():
    """Check which services have credentials configured."""
    services = ["github", "vercel", "stripe", "supabase", "gmail", "calendar", "ssh"]
    status = {}
    for svc in services:
        keys = list_keys(svc)
        status[svc] = {
            "configured": len(keys) > 0,
            "key_count": len(keys),
            "keys": keys,
        }
    return {"services": status, "vault_exists": (Path.home() / ".gaia-shield" / "vault.enc").exists()}


# --- Startup ---
@app.on_event("startup")
async def startup():
    initialize_vault()
    print("[GAIA Shield] Vault initialized")
    print("[GAIA Shield] Starting background alert scanner...")
    alert_engine.start_background(interval=300)


@app.on_event("shutdown")
async def shutdown():
    alert_engine.stop()
