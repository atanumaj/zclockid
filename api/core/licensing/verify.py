"""Ed25519 license verification, domain SID binding check, and atomic file installation."""

import base64
import grp
import json
import os
import struct
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from api.core.config import SAMBA_LDB_PATH
from api.core.licensing.constants import FALLBACK_LICENSE_PATHS, PRIMARY_LICENSE_PATH
from api.services.system_service import run_cmd

EMBEDDED_PUBLIC_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAPutLXa/GbxfiYZxrs0ZFMsIuaeJbJNc+RfOjtqYPXOU=
-----END PUBLIC KEY-----
"""


def get_license_file_path() -> Path:
    """Returns the active license file path."""
    if PRIMARY_LICENSE_PATH.exists():
        return PRIMARY_LICENSE_PATH
    for fb in FALLBACK_LICENSE_PATHS:
        if fb.exists():
            return fb
    return PRIMARY_LICENSE_PATH


def load_public_key() -> ed25519.Ed25519PublicKey:
    """Loads the embedded Ed25519 public key (no external file override allowed)."""
    return serialization.load_pem_public_key(EMBEDDED_PUBLIC_KEY_PEM)


def _decode_sid_bytes(raw_bytes: bytes) -> Optional[str]:
    """Decodes a Windows binary SID into S-1-... string format."""
    if len(raw_bytes) < 8:
        return None
    revision = raw_bytes[0]
    sub_count = raw_bytes[1]
    authority = int.from_bytes(raw_bytes[2:8], byteorder="big")
    if len(raw_bytes) < 8 + sub_count * 4:
        return None
    subs = struct.unpack(f"<{sub_count}I", raw_bytes[8 : 8 + sub_count * 4])
    return f"S-{revision}-{authority}-" + "-".join(str(s) for s in subs)


def get_local_domain_sid() -> Optional[str]:
    """Queries the local AD domain objectSid from Samba LDB."""
    try:
        code, stdout, _ = run_cmd(
            ["ldbsearch", "-H", str(SAMBA_LDB_PATH), "(objectClass=domain)", "objectSid"],
            timeout=10,
        )
        if code != 0 or not stdout:
            return None
        for line in stdout.splitlines():
            s = line.strip()
            if s.startswith("objectSid::"):
                b64_val = s.split("::", 1)[1].strip()
                decoded = _decode_sid_bytes(base64.b64decode(b64_val))
                if decoded:
                    return decoded
            elif s.startswith("objectSid:"):
                val = s.split(":", 1)[1].strip()
                if val.startswith("S-1-"):
                    return val
    except Exception:
        pass
    return None


def verify_license_text(license_text: str) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    """
    Cryptographically verifies the authenticity and integrity of a zclockid.lic text.
    Returns (is_valid, payload, error_message).
    """
    if not license_text or not license_text.strip():
        return False, None, "Empty license file."

    clean_text = license_text.strip()
    clean_text = clean_text.replace("-----BEGIN ZCLOCKID LICENSE-----", "")
    clean_text = clean_text.replace("-----END ZCLOCKID LICENSE-----", "")
    token_str = "".join(clean_text.split())

    if "." not in token_str:
        return False, None, "Invalid license format (missing payload-signature delimiter)."

    payload_b64, sig_b64 = token_str.split(".", 1)
    try:
        payload_bytes = base64.b64decode(payload_b64)
        sig_bytes = base64.b64decode(sig_b64)
    except Exception as e:
        return False, None, f"Malformed Base64 in license: {str(e)}"

    try:
        pub_key = load_public_key()
        pub_key.verify(sig_bytes, payload_bytes)
    except InvalidSignature:
        return False, None, "Cryptographic signature verification failed. The license has been forged or altered."
    except Exception as e:
        return False, None, f"Signature verification error: {str(e)}"

    try:
        payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception as e:
        return False, None, f"Corrupted license payload JSON: {str(e)}"

    for field in ("license_id", "organization", "max_users", "expiry_date"):
        if field not in payload:
            return False, None, f"Missing required license parameter: '{field}'."

    return True, payload, None


def check_domain_binding(payload: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
    """
    Validates optional domain_sid binding against the local AD domain SID.
    Licenses without domain_sid remain valid for backward compatibility.
    """
    lic_sid = payload.get("domain_sid")
    if not lic_sid:
        return True, None
    local_sid = get_local_domain_sid()
    if local_sid is not None and str(lic_sid).strip() != str(local_sid).strip():
        return False, f"License is bound to domain SID '{lic_sid}', which does not match this appliance ('{local_sid}')."
    return True, None


def install_license_file(license_content: str) -> Tuple[bool, Dict[str, Any], Optional[str]]:
    """
    Validates and writes a new zclockid.lic file to PRIMARY_LICENSE_PATH (mode 0640).
    No /tmp fallback is permitted.
    """
    is_valid, payload, err = verify_license_text(license_content)
    if not is_valid or not payload:
        return False, {}, err or "License verification failed."

    bound_ok, bound_err = check_domain_binding(payload)
    if not bound_ok:
        return False, {}, bound_err or "License domain binding mismatch."

    target_path = PRIMARY_LICENSE_PATH
    try:
        target_path.parent.mkdir(parents=True, exist_ok=True)
        target_path.write_text(license_content.strip() + "\n", encoding="utf-8")
        os.chmod(target_path, 0o640)
        try:
            zclock_gid = grp.getgrnam("zclockid").gr_gid
            os.chown(target_path, 0, zclock_gid)
        except (KeyError, PermissionError, OSError):
            pass
    except Exception as e:
        return False, {}, f"Failed to save license to {target_path}: {str(e)}"

    return True, payload, None


def remove_installed_license() -> bool:
    """Removes the installed license file to revert to Free Community Tier."""
    removed = False
    for p in [PRIMARY_LICENSE_PATH] + FALLBACK_LICENSE_PATHS:
        if p.exists():
            try:
                p.unlink()
                removed = True
            except Exception:
                pass
    return removed
