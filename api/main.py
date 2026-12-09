"""
ZclockID Enterprise Management Appliance - Modular FastAPI Core Application
Consolidates all Active Directory, RADIUS, DNS, NTP, and System Lifecycle modules.
"""

import hashlib
import logging
import os
import sys
import time
import threading
from pathlib import Path

logger = logging.getLogger("zclockid.main")

# Bootstrap search paths so both 'api.*' and local imports resolve cleanly
_BASE_DIR = Path(__file__).resolve().parent
_ROOT_DIR = _BASE_DIR.parent
for _p in [str(_ROOT_DIR), str(_BASE_DIR)]:
    if _p not in sys.path:
        sys.path.insert(0, _p)

import sqlite3
from api.db.connection import get_db
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse, FileResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from api.core.config import (
    APP_NAME,
    APP_VERSION,
    WEB_DIR,
    DATA_DIR,
    DB_PATH
)
from api.db.init_db import init_db
from api.services.radius_service import sync_freeradius_policies
from api.services.security_service import get_client_ip, is_ip_allowed, get_security_settings
from api.services.log_retention_service import prune_logs_by_policy
from api.core.licensing import (
    audit_gate_error,
    audit_readonly_blocked,
    build_readonly_error_payload,
    get_license_status,
    is_addon_write_request,
    start_license_counter_worker,
)

# Subsystem API Routers
from api.routers import (
    auth,
    system,
    domain,
    users,
    radius,
    registration,
    dns,
    sysvol,
    azure,
    ntp,
    rbac,
    api_keys,
    certificates,
    syslog,
    security,
    federation,
    license,
    self_service
)

app = FastAPI(
    title=APP_NAME,
    version=APP_VERSION,
    description="Enterprise Active Directory & Network Identity Management Appliance REST API",
    docs_url=None,
    redoc_url=None,
    openapi_url=None
)

# CORS: UI is same-origin behind nginx. By default, CORSMiddleware is omitted (empty allowlist).
# Explicit allowlist can be set via ZCLOCKID_CORS_ORIGINS environment variable.
_cors_origins_env = os.environ.get("ZCLOCKID_CORS_ORIGINS", "").strip()
_allowed_origins = [o.strip() for o in _cors_origins_env.split(",") if o.strip()]
if _allowed_origins:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=_allowed_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

# Network Subnet CIDR Access Control Middleware
@app.middleware("http")
async def enforce_allowed_subnets(request: Request, call_next):
    # Only enforce on API paths, exempt setup/status, docs, openapi
    path = request.url.path
    if path.startswith("/api/v1/") and not path.startswith("/api/v1/setup/status"):
        client_ip = get_client_ip(request)
        try:
            settings = get_security_settings()
            allowed = settings.get("allowed_subnets_gui", "0.0.0.0/0, ::/0")
            if not is_ip_allowed(client_ip, allowed):
                return JSONResponse(
                    status_code=403,
                    content={
                        "detail": f"Access Denied: Your IP ({client_ip}) is not permitted by the appliance network security policy."
                    }
                )
        except Exception:
            pass
    return await call_next(request)

# Strict HTTP No-Cache Middleware for API responses
@app.middleware("http")
async def add_no_cache_headers(request: Request, call_next):
    response = await call_next(request)
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate, max-age=0"
        response.headers["Pragma"] = "no-cache"
        response.headers["Expires"] = "0"
    return response

def _authenticate_request_for_gate(request: Request) -> tuple[bool, str]:
    """Validates Bearer session token or X-API-Key against SQLite before license gating."""
    import api.core.config as _cfg
    target_db = getattr(_cfg, "DB_PATH", DB_PATH)
    now = time.time()
    auth_hdr = request.headers.get("authorization", "")
    if auth_hdr.startswith("Bearer "):
        tok = auth_hdr[7:].strip()
        if tok:
            with get_db(target_db) as conn:
                row = conn.execute(
                    "SELECT username, expires_at FROM sessions WHERE token = ?",
                    (tok,),
                ).fetchone()
                if row and (row["expires_at"] is None or row["expires_at"] >= now):
                    return True, row["username"]

    api_key = (request.headers.get("x-api-key") or "").strip()
    if api_key:
        hashed = hashlib.sha256(api_key.encode("utf-8")).hexdigest()
        with get_db(target_db) as conn:
            row = conn.execute(
                "SELECT id, name, expires_at, is_active FROM api_keys WHERE key_hash = ?",
                (hashed,),
            ).fetchone()
            if row and row["is_active"] and (not row["expires_at"] or row["expires_at"] >= now):
                return True, f"apikey:{row['name']}"

    return False, "anonymous"


# License Read-Only Mode Enforcement Middleware for Add-On Write Endpoints
@app.middleware("http")
async def enforce_license_readonly(request: Request, call_next):
    path = request.url.path
    if is_addon_write_request(path, request.method):
        try:
            is_public = auth.is_public_path(path)
            is_authed, actor = _authenticate_request_for_gate(request)
            if is_public or is_authed:
                lic_status = get_license_status()
                if lic_status.get("readonly"):
                    audit_readonly_blocked(path, actor)
                    return JSONResponse(
                        status_code=402,
                        content=build_readonly_error_payload(lic_status),
                    )
        except Exception as exc:
            logger.warning("License gate check failed for %s: %s", path, exc)
            audit_gate_error(path, str(exc))
    return await call_next(request)

# Register Subsystem Routers
app.include_router(auth.router)
app.include_router(system.router)
app.include_router(domain.router)
app.include_router(users.router)
app.include_router(radius.router)
app.include_router(registration.router)
app.include_router(dns.router)
app.include_router(sysvol.router)
app.include_router(azure.router)
app.include_router(ntp.router)
app.include_router(rbac.router)
app.include_router(api_keys.router)
app.include_router(certificates.router)
app.include_router(syslog.router)
app.include_router(security.router)
app.include_router(federation.router)
app.include_router(license.router)
app.include_router(self_service.router)

def _serve_portal_html(table_name: str, filename: str):
    """Serves custom uploaded portal HTML from DATA_DIR/portals if enabled, else built-in WEB_DIR page."""
    use_custom = False
    custom_file = DATA_DIR / "portals" / filename
    try:
        if custom_file.exists() and custom_file.is_file():
            conn = get_db(DB_PATH)
            cur = conn.cursor()
            cur.execute(f"SELECT use_custom_html FROM {table_name} WHERE id = 1")
            row = cur.fetchone()
            conn.close()
            if row and row[0]:
                use_custom = True
    except Exception:
        use_custom = False

    target = custom_file if use_custom else (WEB_DIR / filename)
    if not target.exists():
        raise HTTPException(status_code=404, detail=f"Portal template '{filename}' not found.")

    headers = {
        "Cache-Control": "no-cache, no-store, must-revalidate",
        "Pragma": "no-cache",
        "Expires": "0",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "same-origin",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": (
            "sandbox allow-forms allow-scripts" if use_custom else
            "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
        )
    }

    return FileResponse(
        path=str(target),
        media_type="text/html",
        headers=headers
    )

@app.get("/register.html")
def serve_registration_portal():
    return _serve_portal_html("self_registration_settings", "register.html")

@app.get("/password-reset.html")
def serve_password_reset_portal():
    return _serve_portal_html("self_service_password_settings", "password-reset.html")

@app.get("/portal-assets/{filename}")
def serve_portal_asset(filename: str):
    assets_dir = (DATA_DIR / "portals" / "assets").resolve()
    safe_name = Path(filename).name
    target = (assets_dir / safe_name).resolve()
    if target.parent != assets_dir or not target.exists() or not target.is_file():
        raise HTTPException(status_code=404, detail="Portal asset not found.")
    return FileResponse(path=str(target))

# Mount Web GUI static files if available
if WEB_DIR.exists() and (WEB_DIR / "index.html").exists():
    app.mount("/", StaticFiles(directory=str(WEB_DIR), html=True), name="static_web")

# Background thread for periodic RADIUS / AD synchronization and log retention pruning
def background_radius_drs_poller():
    last_prune = 0.0
    while True:
        try:
            time.sleep(60)
            sync_freeradius_policies()
            now = time.time()
            if now - last_prune >= 3600:
                prune_logs_by_policy(force=False)
                last_prune = now
        except Exception:
            pass

@app.on_event("startup")
def on_startup():
    init_db()
    # Ensure overrides directory and files exist for FreeRADIUS, Samba, and BIND9
    overrides_dir = Path("/zclockid/config/overrides.d")
    try:
        overrides_dir.mkdir(parents=True, exist_ok=True)
        for custom_file in ("smb-custom.conf", "radius-custom.conf", "bind-custom.conf"):
            target_f = overrides_dir / custom_file
            if not target_f.exists():
                target_f.touch(mode=0o644, exist_ok=True)
    except Exception as e:
        logger.warning("Could not initialize /zclockid/config/overrides.d: %s", e)

    from api.services.samdb_service import cleanup_stale_auth_files
    stale_cleaned = cleanup_stale_auth_files()
    if stale_cleaned > 0:
        logger.info("Cleaned up %d stale auth files at startup.", stale_cleaned)
    poller = threading.Thread(target=background_radius_drs_poller, daemon=True)
    poller.start()
    from api.services.registration_purge import start_registration_purge_worker
    start_registration_purge_worker()
    from api.services.password_expiry_service import start_password_expiry_reminder_worker
    start_password_expiry_reminder_worker()
    start_license_counter_worker()
