"""Per-domain license replication across paired SYSVOL partner DCs with pinned TLS verification."""

import hashlib
import json
import logging
import re
import ssl
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

from api.core.licensing.verify import (
    check_domain_binding,
    get_license_file_path,
    verify_license_text,
)

logger = logging.getLogger("zclockid.licensing.replication")

_PARTNER_FILES = (
    Path("/zclockid/config/sysvol_partners.json"),
    Path("/etc/zclockid/sysvol_partners.json"),
)
_SYSVOL_CERTS_DIR = Path("/etc/zclockid/certs")


def _normalize_fp(fp: str) -> str:
    return re.sub(r"[^0-9a-f]", "", (fp or "").lower())


def load_partners_list() -> List[Dict[str, Any]]:
    for pfile in _PARTNER_FILES:
        if pfile.exists():
            try:
                return json.loads(pfile.read_text(encoding="utf-8")).get("partners", [])
            except Exception:
                pass
    return []


def verify_partner_tls(ip: str, port: int, expected_fp: str) -> Tuple[bool, Optional[str], Optional[str]]:
    """
    Fetches the peer TLS certificate and verifies its SHA-256 fingerprint against expected_fp.
    Refuses on missing or mismatched fingerprint before any secret is sent.
    """
    norm_expected = _normalize_fp(expected_fp)
    if not norm_expected:
        return False, None, f"Missing pinned cert_fingerprint for partner {ip}: replication refused."
    try:
        cert_pem = ssl.get_server_certificate((ip, int(port)), timeout=5)
        der = ssl.PEM_cert_to_DER_cert(cert_pem)
        actual_fp = hashlib.sha256(der).hexdigest().lower()
        if actual_fp != norm_expected:
            return False, None, f"TLS certificate fingerprint mismatch for {ip} (expected {norm_expected}, got {actual_fp})."
        return True, cert_pem, None
    except Exception as exc:
        return False, None, f"TLS probe failed for {ip}: {exc}"


def _verify_arg_for_partner(ip: str) -> Any:
    cert_file = _SYSVOL_CERTS_DIR / f"partner_{ip}.crt"
    if cert_file.exists():
        return str(cert_file)
    return False


def push_license_to_partners(
    action: str,
    license_text: Optional[str] = None,
    partners: Optional[List[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Replicates license install or removal to all paired SYSVOL partner DCs with pinned TLS."""
    results: List[Dict[str, Any]] = []
    partner_list = partners if partners is not None else load_partners_list()

    for partner in partner_list:
        ip = (partner.get("ip_address") or "").strip()
        secret = (partner.get("shared_secret") or "").strip()
        port = int(partner.get("port") or 443)
        expected_fp = (partner.get("cert_fingerprint") or "").strip()
        if not ip or not secret:
            continue

        ok_tls, _cert_pem, tls_err = verify_partner_tls(ip, port, expected_fp)
        if not ok_tls:
            logger.warning("License %s skipped for %s: %s", action, ip, tls_err)
            results.append({"partner": ip, "ok": False, "error": tls_err})
            continue

        url = f"https://{ip}:{port}/api/v1/license/sync"
        headers = {"X-Zclock-Sync-Secret": secret}
        verify_arg = _verify_arg_for_partner(ip)
        try:
            if action == "install":
                resp = requests.post(url, json={"license_text": license_text}, headers=headers, verify=verify_arg, timeout=5)
            else:
                resp = requests.delete(url, headers=headers, verify=verify_arg, timeout=5)
            ok = 200 <= resp.status_code < 300
            results.append({"partner": ip, "ok": ok, "status_code": resp.status_code})
            if not ok:
                logger.warning("License %s replication to partner %s returned %s", action, ip, resp.status_code)
        except Exception as exc:
            logger.warning("License %s replication to partner %s failed: %s", action, ip, exc)
            results.append({"partner": ip, "ok": False, "error": str(exc)})
    return results


def _should_push_to_partner(local_payload: Dict[str, Any], partner_status: Dict[str, Any]) -> bool:
    """
    Returns True if local valid license should be pushed to partner.
    Pushes when partner is on FREE_TIER/unlicensed/invalid, and never overwrites
    a newer or higher-capacity active license on the partner.
    """
    if not partner_status or partner_status.get("status") in ("FREE_TIER", "INVALID_SIGNATURE", "INVALID_BINDING", "EXPIRED") or not partner_status.get("is_licensed"):
        return True

    local_issued = str(local_payload.get("issued_date") or "")
    partner_issued = str(partner_status.get("issued_date") or "")
    if partner_issued > local_issued:
        return False

    local_max = int(local_payload.get("max_users") or 0)
    partner_max = int(partner_status.get("max_users") or 0)
    local_unlim = local_max == 0
    partner_unlim = bool(partner_status.get("is_unlimited")) or partner_max == 0

    if partner_unlim and not local_unlim:
        return False
    if not local_unlim and partner_max >= local_max and partner_issued >= local_issued:
        return False
    return True


def reconcile_license_with_partners(partners: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """
    Reconciles local valid license with all paired partners (on pairing and every 24h).
    Pushes local license if partner is on FREE_TIER or holds an older/lower license.
    """
    lic_path = get_license_file_path()
    if not lic_path.exists():
        return []
    try:
        raw_lic = lic_path.read_text(encoding="utf-8").strip()
    except Exception:
        return []
    if not raw_lic:
        return []

    is_valid, local_payload, _ = verify_license_text(raw_lic)
    if not is_valid or not local_payload:
        return []
    bound_ok, _ = check_domain_binding(local_payload)
    if not bound_ok:
        return []

    results: List[Dict[str, Any]] = []
    partner_list = partners if partners is not None else load_partners_list()
    for partner in partner_list:
        ip = (partner.get("ip_address") or "").strip()
        secret = (partner.get("shared_secret") or "").strip()
        port = int(partner.get("port") or 443)
        expected_fp = (partner.get("cert_fingerprint") or "").strip()
        if not ip or not secret:
            continue

        ok_tls, _cert_pem, tls_err = verify_partner_tls(ip, port, expected_fp)
        if not ok_tls:
            results.append({"partner": ip, "ok": False, "error": tls_err})
            continue

        url = f"https://{ip}:{port}/api/v1/license/sync"
        headers = {"X-Zclock-Sync-Secret": secret}
        verify_arg = _verify_arg_for_partner(ip)
        try:
            st_resp = requests.get(url, headers=headers, verify=verify_arg, timeout=5)
            if st_resp.status_code != 200:
                results.append({"partner": ip, "ok": False, "status_code": st_resp.status_code})
                continue
            partner_st = st_resp.json()
            if _should_push_to_partner(local_payload, partner_st):
                push_res = push_license_to_partners("install", raw_lic, partners=[partner])
                results.extend(push_res)
            else:
                results.append({"partner": ip, "ok": True, "skipped": "partner_has_newer_or_equal"})
        except Exception as exc:
            logger.warning("License reconcile with partner %s failed: %s", ip, exc)
            results.append({"partner": ip, "ok": False, "error": str(exc)})
    return results
