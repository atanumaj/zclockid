"""
ZclockID Licensing Package
==========================
Unified Ed25519 license verification, single-source AD user counting,
read-only add-on gating, and license request metadata.
"""

import logging
import socket
from datetime import datetime, timezone
from typing import Any, Dict, Optional

logger = logging.getLogger("zclockid.licensing")

from api.core.config import APP_VERSION
from api.core.licensing.constants import (
    COUNT_REFRESH_SECONDS,
    FREE_TIER_MAX_USERS,
    GRACE_DAYS,
    PRIMARY_LICENSE_PATH,
    SALES_CONTACT_EMAIL,
    get_sales_contact_email,
)
from api.core.licensing.counter import (
    ensure_license_state_table,
    get_cached_user_count,
    get_license_state,
    reconcile_over_limit_state,
    refresh_user_count,
    set_license_source,
    start_license_counter_worker,
    trigger_background_refresh,
)
from api.core.licensing.gate import (
    ADDON_WRITE_PREFIXES,
    EXEMPT_PREFIXES,
    audit_gate_error,
    audit_readonly_blocked,
    build_readonly_error_payload,
    grace_days_remaining,
    is_addon_readonly,
    is_addon_readonly_from_values,
    is_addon_write_request,
)
from api.core.licensing.replication import (
    push_license_to_partners,
    reconcile_license_with_partners,
    verify_partner_tls,
)
from api.core.licensing.verify import (
    EMBEDDED_PUBLIC_KEY_PEM,
    check_domain_binding,
    get_license_file_path,
    get_local_domain_sid,
    install_license_file,
    load_public_key,
    remove_installed_license,
    verify_license_text,
)


def _get_ad_realm() -> str:
    try:
        from api.services.system_service import get_primary_realm
        realm = get_primary_realm()
        if realm:
            return realm
    except Exception as exc:
        logger.warning("Failed to resolve AD realm: %s", exc)
    return "UNCONFIGURED"


def _evaluate_license_core(current_user_count: int) -> Dict[str, Any]:
    """Evaluates installed license file against a user count (no DB side-effects)."""
    lic_path = get_license_file_path()
    raw_license = ""
    if lic_path.exists():
        try:
            raw_license = lic_path.read_text(encoding="utf-8").strip()
        except Exception:
            raw_license = ""

    now_utc = datetime.now(timezone.utc)

    if not raw_license:
        max_users = FREE_TIER_MAX_USERS
        utilization = round((current_user_count / max_users) * 100, 1) if max_users > 0 else 0.0
        return {
            "tier": "Community Edition",
            "is_licensed": False,
            "status": "FREE_TIER",
            "status_label": "Community Free Tier (Up to 200 Users)",
            "is_valid": True,
            "organization": "Community / General Use",
            "license_id": "COMMUNITY-TIER-200",
            "max_users": max_users,
            "effective_limit": max_users,
            "is_unlimited": False,
            "current_users": current_user_count,
            "remaining_capacity": max(0, max_users - current_user_count),
            "utilization_pct": min(100.0, utilization),
            "issued_date": "N/A",
            "expiry_date": "PERPETUAL",
            "is_perpetual": True,
            "days_remaining": None,
            "can_create_user": current_user_count < max_users,
            "over_limit": current_user_count > max_users,
            "notice": (
                "Appliance is operating under the free Community tier (up to 200 users). "
                "A signed license is required for deployments exceeding 200 users."
            ),
        }

    is_valid, payload, err = verify_license_text(raw_license)
    if not is_valid or not payload:
        max_users = FREE_TIER_MAX_USERS
        utilization = round((current_user_count / max_users) * 100, 1) if max_users > 0 else 0.0
        return {
            "tier": "Invalid License",
            "is_licensed": False,
            "status": "INVALID_SIGNATURE",
            "status_label": "Invalid or Tampered License",
            "is_valid": False,
            "error_detail": err,
            "organization": "Unknown",
            "license_id": "INVALID",
            "max_users": max_users,
            "effective_limit": max_users,
            "is_unlimited": False,
            "current_users": current_user_count,
            "remaining_capacity": max(0, max_users - current_user_count),
            "utilization_pct": min(100.0, utilization),
            "issued_date": "N/A",
            "expiry_date": "INVALID",
            "is_perpetual": False,
            "days_remaining": 0,
            "can_create_user": current_user_count < max_users,
            "over_limit": current_user_count > max_users,
            "notice": f"Installed license verification failed: {err}. Reverted to Free Community limit (200 users).",
        }

    bound_ok, bound_err = check_domain_binding(payload)
    if not bound_ok:
        max_users = FREE_TIER_MAX_USERS
        utilization = round((current_user_count / max_users) * 100, 1) if max_users > 0 else 0.0
        return {
            "tier": "Invalid Domain Binding",
            "is_licensed": False,
            "status": "INVALID_BINDING",
            "status_label": "License Bound to Another Domain",
            "is_valid": False,
            "error_detail": bound_err,
            "organization": payload.get("organization", "Unknown"),
            "license_id": payload.get("license_id", "INVALID"),
            "max_users": max_users,
            "effective_limit": max_users,
            "is_unlimited": False,
            "current_users": current_user_count,
            "remaining_capacity": max(0, max_users - current_user_count),
            "utilization_pct": min(100.0, utilization),
            "issued_date": payload.get("issued_date", "N/A"),
            "expiry_date": payload.get("expiry_date", "INVALID"),
            "is_perpetual": False,
            "days_remaining": 0,
            "can_create_user": current_user_count < max_users,
            "over_limit": current_user_count > max_users,
            "notice": f"License domain binding check failed: {bound_err} Reverted to Free Community limit (200 users).",
        }

    is_perpetual = payload.get("is_perpetual", False) or payload.get("expiry_date") == "PERPETUAL"
    expiry_date_str = payload.get("expiry_date", "")
    days_remaining: Optional[int] = None
    is_expired = False

    if not is_perpetual:
        try:
            exp_dt = datetime.strptime(expiry_date_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            delta = exp_dt - now_utc
            days_remaining = max(0, delta.days)
            if delta.total_seconds() < 0:
                is_expired = True
        except Exception:
            is_expired = True
            days_remaining = 0

    max_users = int(payload.get("max_users", 500))
    is_unlimited = max_users == 0

    if is_expired:
        effective_max = FREE_TIER_MAX_USERS
        utilization = round((current_user_count / effective_max) * 100, 1) if effective_max > 0 else 0.0
        return {
            "tier": "Enterprise (Expired)",
            "is_licensed": True,
            "status": "EXPIRED",
            "status_label": f"License Expired on {expiry_date_str}",
            "is_valid": False,
            "organization": payload.get("organization", "Enterprise"),
            "license_id": payload.get("license_id", "N/A"),
            "max_users": max_users,
            "effective_limit": effective_max,
            "is_unlimited": is_unlimited,
            "current_users": current_user_count,
            "remaining_capacity": max(0, effective_max - current_user_count),
            "utilization_pct": min(100.0, utilization),
            "issued_date": payload.get("issued_date", "N/A"),
            "expiry_date": expiry_date_str,
            "is_perpetual": False,
            "days_remaining": 0,
            "can_create_user": current_user_count < effective_max,
            "over_limit": current_user_count > effective_max,
            "notice": (
                f"Your ZclockID Enterprise subscription expired on {expiry_date_str}. "
                "Please renew your license to manage more than 200 users."
            ),
        }

    if is_unlimited:
        remaining = 999999
        utilization = 0.0
        can_create = True
    else:
        remaining = max(0, max_users - current_user_count)
        utilization = round((current_user_count / max_users) * 100, 1) if max_users > 0 else 0.0
        can_create = current_user_count < max_users

    return {
        "tier": payload.get("tier", "Enterprise Edition"),
        "is_licensed": True,
        "status": "ACTIVE",
        "status_label": "Active Enterprise License",
        "is_valid": True,
        "organization": payload.get("organization", "Enterprise Customer"),
        "license_id": payload.get("license_id", "N/A"),
        "max_users": max_users,
        "effective_limit": max_users,
        "is_unlimited": is_unlimited,
        "current_users": current_user_count,
        "remaining_capacity": remaining,
        "utilization_pct": min(100.0, utilization),
        "issued_date": payload.get("issued_date", "N/A"),
        "expiry_date": "PERPETUAL" if is_perpetual else expiry_date_str,
        "is_perpetual": is_perpetual,
        "days_remaining": None if is_perpetual else days_remaining,
        "can_create_user": can_create,
        "over_limit": not is_unlimited and current_user_count > max_users,
        "features": payload.get("features", ["all"]),
        "notice": "License active and in good standing.",
    }


def get_request_info(status_dict: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Returns non-secret appliance & directory metadata for license requests."""
    if status_dict is None:
        state = get_license_state()
        cnt = state.get("count")
        status_dict = _evaluate_license_core(cnt if cnt is not None else 0)

    return {
        "hostname": socket.gethostname(),
        "product_version": APP_VERSION,
        "realm": _get_ad_realm(),
        "domain_sid": get_local_domain_sid() or "UNAVAILABLE",
        "current_users": status_dict.get("current_users", 0),
        "license_id": status_dict.get("license_id", "COMMUNITY-TIER-200"),
        "tier": status_dict.get("tier", "Community Edition"),
        "max_users": status_dict.get("max_users", FREE_TIER_MAX_USERS),
        "expiry_date": status_dict.get("expiry_date", "PERPETUAL"),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def get_license_status(current_user_count: Optional[int] = None) -> Dict[str, Any]:
    """
    Evaluates the active appliance license state, grace period, read-only status,
    sales contact, and request metadata.
    """
    state = get_license_state()
    cached_count = state.get("count")
    effective_count = current_user_count if current_user_count is not None else (cached_count if cached_count is not None else 0)

    status_dict = _evaluate_license_core(effective_count)
    eff_limit = status_dict.get("effective_limit", FREE_TIER_MAX_USERS)

    first_over = reconcile_over_limit_state(
        effective_count if (current_user_count is not None or cached_count is not None) else None,
        eff_limit,
    )
    readonly = is_addon_readonly_from_values(
        effective_count if (current_user_count is not None or cached_count is not None) else None,
        eff_limit,
        first_over,
    )
    grace_rem = grace_days_remaining(
        effective_count if (current_user_count is not None or cached_count is not None) else None,
        eff_limit,
        first_over,
    )

    sales_email = get_sales_contact_email()
    status_dict["readonly"] = readonly
    status_dict["grace_days_remaining"] = grace_rem
    status_dict["first_over_limit_at"] = first_over
    status_dict["counted_at"] = state.get("counted_at")
    status_dict["count_error"] = state.get("last_error")
    status_dict["sales_contact"] = sales_email
    status_dict["source"] = state.get("license_source") or "local"
    status_dict["request_info"] = get_request_info(status_dict)
    return status_dict


__all__ = [
    "ADDON_WRITE_PREFIXES",
    "COUNT_REFRESH_SECONDS",
    "EMBEDDED_PUBLIC_KEY_PEM",
    "EXEMPT_PREFIXES",
    "FREE_TIER_MAX_USERS",
    "GRACE_DAYS",
    "PRIMARY_LICENSE_PATH",
    "SALES_CONTACT_EMAIL",
    "audit_gate_error",
    "audit_readonly_blocked",
    "build_readonly_error_payload",
    "check_domain_binding",
    "ensure_license_state_table",
    "get_cached_user_count",
    "get_license_file_path",
    "get_license_state",
    "get_license_status",
    "get_local_domain_sid",
    "get_request_info",
    "get_sales_contact_email",
    "grace_days_remaining",
    "install_license_file",
    "is_addon_readonly",
    "is_addon_write_request",
    "load_public_key",
    "push_license_to_partners",
    "reconcile_license_with_partners",
    "refresh_user_count",
    "remove_installed_license",
    "set_license_source",
    "start_license_counter_worker",
    "trigger_background_refresh",
    "verify_license_text",
    "verify_partner_tls",
]
