"""Licensing subsystem constants and configurable sales contact lookup."""

import json
import re
from pathlib import Path

FREE_TIER_MAX_USERS = 200
GRACE_DAYS = 30
COUNT_REFRESH_SECONDS = 900
SALES_CONTACT_EMAIL = "sales@zclockid.com"

PRIMARY_LICENSE_PATH = Path("/etc/zclockid/license/zclockid.lic")
FALLBACK_LICENSE_PATHS = [
    Path("/opt/zclockid/license/zclockid.lic"),
]
ZCLOCKID_CONF_PATH = Path("/etc/zclockid/zclockid.conf")

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$")


def is_valid_email(value: str) -> bool:
    if not value or not isinstance(value, str):
        return False
    return bool(_EMAIL_RE.match(value.strip()))


def get_sales_contact_email(conf_path: Path = None) -> str:
    """Reads sales_contact_email from zclockid.conf if valid, else returns SALES_CONTACT_EMAIL."""
    target = conf_path or ZCLOCKID_CONF_PATH
    try:
        if target.exists() and target.is_file():
            raw = target.read_text(encoding="utf-8").strip()
            if raw.startswith("{"):
                data = json.loads(raw)
                candidate = str(data.get("sales_contact_email", "")).strip()
                if is_valid_email(candidate):
                    return candidate
            else:
                for line in raw.splitlines():
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#") or stripped.startswith(";"):
                        continue
                    if "=" in stripped:
                        k, v = stripped.split("=", 1)
                    elif ":" in stripped:
                        k, v = stripped.split(":", 1)
                    else:
                        continue
                    if k.strip().lower() == "sales_contact_email":
                        candidate = v.strip().strip('"').strip("'")
                        if is_valid_email(candidate):
                            return candidate
                        return SALES_CONTACT_EMAIL
    except Exception:
        pass
    return SALES_CONTACT_EMAIL
