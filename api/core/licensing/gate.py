"""Read-only add-on gating, grace-period calculation, and HTTP 402 enforcement helpers."""

import math
import threading
import time
from typing import Any, Dict, Optional

from api.core.licensing.constants import GRACE_DAYS

ADDON_WRITE_PREFIXES = (
    "/api/v1/radius",
    "/api/v1/azure",
    "/api/v1/federation",
    "/api/v1/sysvol",
    "/api/v1/registrations",
    "/api/v1/registration",
    "/api/v1/self-registration",
    "/api/v1/public/register",
    "/api/v1/self-service",
)

EXEMPT_PREFIXES = (
    "/api/v1/self-service/password/request-otp",
    "/api/v1/self-service/password/verify-and-reset",
    "/api/v1/self-service/password/change-with-old",
    "/api/v1/auth",
    "/api/v1/license",
    "/api/v1/backups",
    "/api/v1/system/updates",
    "/api/v1/sysvol/file",
    "/api/v1/sysvol/manifest",
)

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

_AUDIT_RATE_LIMIT_SECONDS = 60.0
_audit_cache: Dict[str, float] = {}
_audit_lock = threading.Lock()


def grace_days_remaining(
    current_users: Optional[int],
    effective_limit: int,
    first_over_limit_at: Optional[float],
    now: Optional[float] = None,
) -> Optional[int]:
    """Returns remaining grace days (int) when over limit, or None when within limit."""
    if current_users is None or effective_limit == 0 or current_users <= effective_limit:
        return None
    if first_over_limit_at is None:
        return GRACE_DAYS
    cur_ts = time.time() if now is None else now
    deadline = first_over_limit_at + (GRACE_DAYS * 86400)
    remaining_sec = deadline - cur_ts
    if remaining_sec <= 0:
        return 0
    return int(math.ceil(remaining_sec / 86400))


def is_addon_readonly_from_values(
    current_users: Optional[int],
    effective_limit: int,
    first_over_limit_at: Optional[float],
    now: Optional[float] = None,
) -> bool:
    """True when count exceeds effective_limit and the 30-day grace window has elapsed."""
    if current_users is None or effective_limit == 0 or current_users <= effective_limit:
        return False
    if first_over_limit_at is None:
        return False
    cur_ts = time.time() if now is None else now
    return cur_ts > (first_over_limit_at + (GRACE_DAYS * 86400))


def is_addon_readonly() -> bool:
    """Evaluates whether add-on write features are currently locked in read-only mode."""
    from api.core.licensing import get_license_status

    status = get_license_status()
    return bool(status.get("readonly", False))


def is_exempt_path(path: str) -> bool:
    for prefix in EXEMPT_PREFIXES:
        if prefix == "/api/v1/system/updates":
            if path.startswith(prefix):
                return True
        elif path == prefix or path.startswith(prefix + "/"):
            return True
    return False


def is_addon_write_request(path: str, method: str) -> bool:
    """Returns True if the request is a mutating call to a licensed add-on prefix and not exempt."""
    if method.upper() not in WRITE_METHODS:
        return False
    if is_exempt_path(path):
        return False
    for prefix in ADDON_WRITE_PREFIXES:
        if path == prefix or path.startswith(prefix + "/"):
            return True
    return False


def build_readonly_error_payload(status: Dict[str, Any]) -> Dict[str, Any]:
    n = status.get("current_users", 0)
    m = status.get("effective_limit", status.get("max_users", 200))
    sales = status.get("sales_contact", "")
    return {
        "code": "LICENSE_READONLY",
        "detail": (
            f"Add-on features are read-only: {n} users exceed the {m}-user limit. "
            f"Upload a license or request one from {sales}."
        ),
        "current_users": n,
        "max_users": m,
        "sales_contact": sales,
    }


def audit_readonly_blocked(path: str, actor: str) -> None:
    """Audits LICENSE_READONLY_BLOCKED, rate-limited to once per minute per (path, actor)."""
    now = time.time()
    key = f"{actor}:{path}"
    with _audit_lock:
        last = _audit_cache.get(key, 0.0)
        if (now - last) < _AUDIT_RATE_LIMIT_SECONDS:
            return
        _audit_cache[key] = now
    try:
        from api.services.audit_service import log_audit

        log_audit(
            event_type="LICENSE_READONLY_BLOCKED",
            actor=actor or "anonymous",
            target=path,
            status="BLOCKED",
            details={"reason": "Add-on write blocked in license read-only mode"},
        )
    except Exception:
        pass


_gate_err_last_ts = 0.0


def audit_gate_error(path: str, error_msg: str) -> None:
    """Audits LICENSE_GATE_ERROR, rate-limited to once per minute."""
    global _gate_err_last_ts
    now = time.time()
    with _audit_lock:
        if (now - _gate_err_last_ts) < _AUDIT_RATE_LIMIT_SECONDS:
            return
        _gate_err_last_ts = now
    try:
        from api.services.audit_service import log_audit

        log_audit(
            event_type="LICENSE_GATE_ERROR",
            actor="system",
            target=path,
            status="FAILURE",
            details={"error": error_msg},
        )
    except Exception:
        pass
