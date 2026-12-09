"""
DEPRECATED SHIM: Use api.core.licensing instead.
Kept for backward compatibility with existing imports.
"""

import warnings

warnings.warn(
    "api.core.license is deprecated; import from api.core.licensing instead.",
    DeprecationWarning,
    stacklevel=2,
)

from api.core.licensing import (  # noqa: F401,E402
    EMBEDDED_PUBLIC_KEY_PEM,
    FREE_TIER_MAX_USERS,
    PRIMARY_LICENSE_PATH,
    get_cached_user_count,
    get_license_file_path,
    get_license_status,
    get_request_info,
    install_license_file,
    is_addon_readonly,
    load_public_key,
    remove_installed_license,
    verify_license_text,
)
