"""
ZclockID License REST API Router
================================
Provides status, cryptographic validation, upload, and lifecycle management
for ZclockID Enterprise Licenses.
"""

import logging
from pathlib import Path
from typing import Optional, Dict, Any, List
from fastapi import APIRouter, HTTPException, UploadFile, File, Form, Depends, Response
from pydantic import BaseModel

from api.core.licensing import (
    get_license_status,
    install_license_file,
    remove_installed_license,
    get_license_file_path,
    verify_license_text,
    set_license_source,
    trigger_background_refresh,
    push_license_to_partners,
    verify_partner_tls,
    FREE_TIER_MAX_USERS,
)
from api.routers.auth import get_session_user, require_role
from api.routers.sysvol import _load_partners_list, verify_sysvol_sync_access
from api.services.system_service import log_audit

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/license", tags=["License & Subscription"])


def _push_license_to_partners(action: str, license_text: Optional[str] = None) -> List[Dict[str, Any]]:
    """Replicates license install or removal to all paired SYSVOL partner DCs with pinned TLS."""
    return push_license_to_partners(action, license_text=license_text, partners=_load_partners_list())

def require_admin(user: dict = Depends(get_session_user)) -> dict:
    role = user.get("role", "")
    if role not in ["fulladmin", "admin"]:
        raise HTTPException(status_code=403, detail="Administrative privileges required.")
    return user

class LicenseUploadRequest(BaseModel):
    license_text: str

@router.get("/status")
def get_status(user: dict = Depends(require_role("readonly"))):
    """
    Returns current appliance license status, user capacity, validity, and active tier.
    """
    return get_license_status()

@router.post("/upload")
async def upload_license(
    file: Optional[UploadFile] = File(None),
    body: Optional[LicenseUploadRequest] = None,
    user: dict = Depends(require_admin)
):
    """
    Uploads and cryptographically validates an official 'zclockid.lic' license certificate.
    """
    raw_content = ""
    if file:
        content_bytes = await file.read()
        try:
            raw_content = content_bytes.decode("utf-8")
        except UnicodeDecodeError:
            raise HTTPException(status_code=400, detail="Invalid file encoding. License file must be UTF-8 text.")
    elif body and body.license_text:
        raw_content = body.license_text
    else:
        raise HTTPException(status_code=400, detail="No license file or text provided.")

    success, payload, err = install_license_file(raw_content)
    if not success or not payload:
        raise HTTPException(status_code=400, detail=err or "Invalid license certificate.")

    # Audit logging
    log_audit(
        event_type="LICENSE_INSTALLED",
        actor=user.get("username", "admin"),
        target=payload.get("license_id", "N/A"),
        status="SUCCESS",
        details={
            "organization": payload.get("organization"),
            "max_users": payload.get("max_users"),
            "expiry_date": payload.get("expiry_date"),
            "tier": payload.get("tier")
        }
    )

    set_license_source("local")
    trigger_background_refresh("license_upload")
    replication = _push_license_to_partners("install", raw_content)
    return {
        "status": "success",
        "message": f"Enterprise license for '{payload.get('organization')}' installed successfully.",
        "license": get_license_status(),
        "replication": replication,
    }

@router.get("/download")
def download_license(user: dict = Depends(require_admin)):
    """Downloads the currently installed zclockid.lic file."""
    lic_path = get_license_file_path()
    if not lic_path.exists():
        raise HTTPException(status_code=404, detail="No custom enterprise license is installed.")

    content = lic_path.read_text(encoding="utf-8")
    return Response(
        content=content,
        media_type="application/octet-stream",
        headers={"Content-Disposition": 'attachment; filename="zclockid.lic"'}
    )

@router.delete("/remove")
def remove_license(user: dict = Depends(require_admin)):
    """
    Removes installed license file and reverts appliance to Free Community Tier (up to 200 users).
    """
    removed = remove_installed_license()
    if not removed:
        raise HTTPException(status_code=404, detail="No custom enterprise license to remove.")

    log_audit(
        event_type="LICENSE_REMOVED",
        actor=user.get("username", "admin"),
        target="zclockid.lic",
        status="SUCCESS",
        details={"notice": "Reverted to Free Community Tier (up to 200 users)."}
    )

    set_license_source("local")
    trigger_background_refresh("license_remove")
    replication = _push_license_to_partners("remove")
    return {
        "status": "success",
        "message": "Enterprise license removed. Appliance reverted to Free Community Tier.",
        "license": get_license_status(),
        "replication": replication,
    }


@router.get("/sync")
def get_replicated_license_status(
    partner: dict = Depends(verify_sysvol_sync_access),
):
    """Returns local license status to an authenticated SYSVOL partner DC for reconciliation."""
    return get_license_status()


@router.post("/sync")
def receive_replicated_license(
    body: LicenseUploadRequest,
    partner: dict = Depends(verify_sysvol_sync_access),
):
    """Receives a replicated license from a paired SYSVOL partner DC."""
    partner_label = partner.get("hostname") or partner.get("ip_address") or "partner"
    success, payload, err = install_license_file(body.license_text)
    if not success or not payload:
        log_audit(
            event_type="LICENSE_REPLICATION_REJECTED",
            actor=f"peer:{partner_label}",
            target="zclockid.lic",
            status="FAILURE",
            details={"reason": err or "Verification failed"},
        )
        raise HTTPException(status_code=400, detail=err or "Invalid license certificate.")

    set_license_source(f"replicated:{partner_label}")
    trigger_background_refresh("license_replicated")
    log_audit(
        event_type="LICENSE_REPLICATED",
        actor=f"peer:{partner_label}",
        target=payload.get("license_id", "N/A"),
        status="SUCCESS",
        details={"organization": payload.get("organization"), "max_users": payload.get("max_users")},
    )
    return {"status": "success", "license": get_license_status()}


@router.delete("/sync")
def receive_replicated_license_removal(
    partner: dict = Depends(verify_sysvol_sync_access),
):
    """Receives a replicated license removal from a paired SYSVOL partner DC."""
    partner_label = partner.get("hostname") or partner.get("ip_address") or "partner"
    remove_installed_license()
    set_license_source("local")
    trigger_background_refresh("license_removed_replicated")
    log_audit(
        event_type="LICENSE_REMOVAL_REPLICATED",
        actor=f"peer:{partner_label}",
        target="zclockid.lic",
        status="SUCCESS",
        details={"notice": "Reverted to Free Community Tier via partner sync."},
    )
    return {"status": "success", "license": get_license_status()}
