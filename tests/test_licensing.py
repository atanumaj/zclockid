"""
ZclockID Licensing & Read-Only Add-On Test Suite (v1.6.0)
"""

import base64
import json
import secrets
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from fastapi.testclient import TestClient

import api.core.config as config_mod
import api.core.licensing as lic_pkg
import api.core.licensing.constants as lic_const
import api.core.licensing.counter as lic_counter
import api.core.licensing.verify as lic_verify
import api.db.init_db as init_db_mod
import api.routers.auth as auth_mod
import api.services.security_service as sec_svc
from api.db.connection import get_db
from api.main import app


def _make_signed_license(priv_key: ed25519.Ed25519PrivateKey, payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig = priv_key.sign(canonical)
    body = f"{base64.b64encode(canonical).decode('ascii')}.{base64.b64encode(sig).decode('ascii')}"
    return f"-----BEGIN ZCLOCKID LICENSE-----\n{body}\n-----END ZCLOCKID LICENSE-----\n"


@pytest.fixture
def lic_env(tmp_path, monkeypatch):
    db_file = tmp_path / "zclockid.db"
    lic_file = tmp_path / "etc" / "license" / "zclockid.lic"
    conf_file = tmp_path / "etc" / "zclockid.conf"

    monkeypatch.setattr(config_mod, "DB_PATH", db_file)
    monkeypatch.setattr(init_db_mod, "DB_PATH", db_file)
    monkeypatch.setattr(lic_counter, "DB_PATH", db_file)
    monkeypatch.setattr(auth_mod, "DB_PATH", db_file)
    monkeypatch.setattr(lic_verify, "PRIMARY_LICENSE_PATH", lic_file)
    monkeypatch.setattr(lic_verify, "FALLBACK_LICENSE_PATHS", [])
    monkeypatch.setattr(lic_const, "ZCLOCKID_CONF_PATH", conf_file)
    monkeypatch.setattr(sec_svc, "is_ip_allowed", lambda ip, allowed: True)

    init_db_mod.init_db(db_file)

    priv = ed25519.Ed25519PrivateKey.generate()
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    monkeypatch.setattr(lic_verify, "EMBEDDED_PUBLIC_KEY_PEM", pub_pem)

    # Create real admin + readonly sessions in SQLite using real get_db (no DB patching)
    admin_tok = secrets.token_urlsafe(24)
    ro_tok = secrets.token_urlsafe(24)
    now = time.time()
    with get_db(db_file) as conn:
        conn.execute(
            "INSERT INTO sessions (token, username, role, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, ?)",
            (admin_tok, "admin", "fulladmin", now, now + 3600, now),
        )
        conn.execute(
            "INSERT INTO sessions (token, username, role, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, ?)",
            (ro_tok, "auditor", "readonly", now, now + 3600, now),
        )
        conn.commit()

    return {
        "db": db_file,
        "lic_file": lic_file,
        "conf_file": conf_file,
        "priv": priv,
        "pub_pem": pub_pem,
        "admin_headers": {"Authorization": f"Bearer {admin_tok}"},
        "ro_headers": {"Authorization": f"Bearer {ro_tok}"},
        "client": TestClient(app, raise_server_exceptions=False, client=("127.0.0.1", 50000)),
    }


def _set_cached_count(db_path: Path, count, counted_at=None, first_over=None, last_error=None):
    with get_db(db_path) as conn:
        conn.execute(
            """
            INSERT INTO license_state (id, count, counted_at, last_error, first_over_limit_at)
            VALUES (1, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                count = excluded.count,
                counted_at = excluded.counted_at,
                last_error = excluded.last_error,
                first_over_limit_at = excluded.first_over_limit_at
            """,
            (count, counted_at or time.time(), last_error, first_over),
        )
        conn.commit()


def test_1_no_license_150_users_not_readonly(lic_env):
    _set_cached_count(lic_env["db"], 150)
    res = lic_env["client"].get("/api/v1/license/status", headers=lic_env["ro_headers"])
    assert res.status_code == 200
    data = res.json()
    assert data["readonly"] is False
    assert data["over_limit"] is False
    assert data["grace_days_remaining"] is None


def test_2_250_users_within_grace_allows_writes(lic_env):
    five_days_ago = time.time() - (5 * 86400)
    _set_cached_count(lic_env["db"], 250, first_over=five_days_ago)
    st = lic_pkg.get_license_status()
    assert st["over_limit"] is True
    assert st["readonly"] is False
    assert 24 <= st["grace_days_remaining"] <= 26

    # Add-on write should not be blocked with 402 during grace
    res = lic_env["client"].post("/api/v1/radius/settings", json={}, headers=lic_env["admin_headers"])
    assert res.status_code != 402


def test_3_250_users_grace_expired_blocks_all_addon_writes_with_402(lic_env):
    expired_grace = time.time() - (31 * 86400)
    _set_cached_count(lic_env["db"], 250, first_over=expired_grace)
    assert lic_pkg.is_addon_readonly() is True

    for prefix in lic_pkg.ADDON_WRITE_PREFIXES:
        res = lic_env["client"].post(f"{prefix}/test-probe", json={}, headers=lic_env["admin_headers"])
        assert res.status_code == 402, f"Expected 402 for {prefix}, got {res.status_code}"
        body = res.json()
        assert body["code"] == "LICENSE_READONLY"
        assert body["current_users"] == 250
        assert body["max_users"] == 200
        assert body["sales_contact"]

    # GETs remain allowed (not 402)
    res_get = lic_env["client"].get("/api/v1/license/status", headers=lic_env["ro_headers"])
    assert res_get.status_code == 200


def test_4_readonly_exempt_endpoints_still_allowed(lic_env):
    expired_grace = time.time() - (31 * 86400)
    _set_cached_count(lic_env["db"], 250, first_over=expired_grace)

    exempt_posts = [
        "/api/v1/self-service/password/request-otp",
        "/api/v1/self-service/password/verify-and-reset",
        "/api/v1/self-service/password/change-with-old",
        "/api/v1/auth/login",
        "/api/v1/license/upload",
        "/api/v1/backups/create",
        "/api/v1/system/updates/install",
    ]
    for path in exempt_posts:
        res = lic_env["client"].post(path, json={}, headers=lic_env["admin_headers"])
        assert res.status_code != 402, f"Exempt path {path} should not return 402"


def test_5_valid_license_500_and_unlimited_never_readonly(lic_env):
    expired_grace = time.time() - (31 * 86400)
    _set_cached_count(lic_env["db"], 250, first_over=expired_grace)

    future = (datetime.now(timezone.utc) + timedelta(days=90)).strftime("%Y-%m-%d")
    lic_500 = _make_signed_license(
        lic_env["priv"],
        {
            "license_id": "LIC-500",
            "organization": "Test Org",
            "max_users": 500,
            "expiry_date": future,
        },
    )
    ok, _, err = lic_pkg.install_license_file(lic_500)
    assert ok, err
    st = lic_pkg.get_license_status()
    assert st["status"] == "ACTIVE"
    assert st["readonly"] is False
    assert st["grace_days_remaining"] is None

    lic_unlim = _make_signed_license(
        lic_env["priv"],
        {
            "license_id": "LIC-UNLIM",
            "organization": "Test Org",
            "max_users": 0,
            "expiry_date": "PERPETUAL",
            "is_perpetual": True,
        },
    )
    ok, _, err = lic_pkg.install_license_file(lic_unlim)
    assert ok, err
    _set_cached_count(lic_env["db"], 10000)
    st_unlim = lic_pkg.get_license_status()
    assert st_unlim["is_unlimited"] is True
    assert st_unlim["readonly"] is False


def test_6_expired_license_reverts_to_free_tier(lic_env):
    _set_cached_count(lic_env["db"], 250)
    past = (datetime.now(timezone.utc) - timedelta(days=5)).strftime("%Y-%m-%d")
    lic_exp = _make_signed_license(
        lic_env["priv"],
        {
            "license_id": "LIC-EXP",
            "organization": "Test Org",
            "max_users": 1000,
            "expiry_date": past,
        },
    )
    ok, _, err = lic_pkg.install_license_file(lic_exp)
    assert ok, err
    st = lic_pkg.get_license_status()
    assert st["status"] == "EXPIRED"
    assert st["effective_limit"] == 200
    assert st["can_create_user"] is False


def test_7_domain_sid_binding(lic_env, monkeypatch):
    _set_cached_count(lic_env["db"], 100)
    monkeypatch.setattr(lic_verify, "get_local_domain_sid", lambda: "S-1-5-21-111111111-222222222-333333333")

    lic_other = _make_signed_license(
        lic_env["priv"],
        {
            "license_id": "LIC-SID-BAD",
            "organization": "Test Org",
            "max_users": 1000,
            "expiry_date": "PERPETUAL",
            "is_perpetual": True,
            "domain_sid": "S-1-5-21-999999999-888888888-777777777",
        },
    )
    lic_env["lic_file"].parent.mkdir(parents=True, exist_ok=True)
    lic_env["lic_file"].write_text(lic_other, encoding="utf-8")
    st_bad = lic_pkg.get_license_status()
    assert st_bad["status"] == "INVALID_BINDING"
    assert st_bad["effective_limit"] == 200

    # No domain_sid -> backward-compatible valid
    lic_nosid = _make_signed_license(
        lic_env["priv"],
        {
            "license_id": "LIC-NOSID",
            "organization": "Test Org",
            "max_users": 1000,
            "expiry_date": "PERPETUAL",
            "is_perpetual": True,
        },
    )
    lic_env["lic_file"].write_text(lic_nosid, encoding="utf-8")
    st_ok = lic_pkg.get_license_status()
    assert st_ok["status"] == "ACTIVE"


def test_8_external_license_public_key_pem_is_ignored(lic_env):
    rogue_priv = ed25519.Ed25519PrivateKey.generate()
    rogue_pub_pem = rogue_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    rogue_key_path = Path(lic_verify.__file__).resolve().parent / "license_public_key.pem"
    try:
        rogue_key_path.write_bytes(rogue_pub_pem)
        forged_lic = _make_signed_license(
            rogue_priv,
            {
                "license_id": "LIC-FORGED",
                "organization": "Attacker",
                "max_users": 0,
                "expiry_date": "PERPETUAL",
                "is_perpetual": True,
            },
        )
        ok, _, _ = lic_pkg.install_license_file(forged_lic)
        assert ok is False
    finally:
        rogue_key_path.unlink(missing_ok=True)


def test_9_count_never_succeeded_returns_503_and_later_failure_keeps_last_count(lic_env, monkeypatch):
    # No count row yet -> user creation must fail closed with 503
    res = lic_env["client"].post(
        "/api/v1/users",
        json={"username": "jdoe", "password": "<choose-a-strong-password>"},
        headers=lic_env["admin_headers"],
    )
    assert res.status_code == 503

    # Succeed once with 120 users
    monkeypatch.setattr(lic_counter, "_query_enabled_ad_users", lambda: 120)
    st1 = lic_counter.refresh_user_count("test", db_path=lic_env["db"])
    assert st1["count"] == 120
    assert st1["last_error"] is None

    # Subsequent failure keeps last good count (120) and records last_error
    def _boom():
        raise RuntimeError("ldbsearch timed out")

    monkeypatch.setattr(lic_counter, "_query_enabled_ad_users", _boom)
    st2 = lic_counter.refresh_user_count("test", db_path=lic_env["db"])
    assert st2["count"] == 120
    assert "ldbsearch timed out" in (st2["last_error"] or "")


def test_10_status_contains_sales_and_request_info_without_author_copyright(lic_env):
    _set_cached_count(lic_env["db"], 42)
    res = lic_env["client"].get("/api/v1/license/status", headers=lic_env["ro_headers"])
    assert res.status_code == 200
    data = res.json()
    assert "sales_contact" in data
    assert "request_info" in data
    assert data["request_info"]["current_users"] == 42
    assert "author" not in data
    assert "author_url" not in data
    assert "copyright" not in data


def test_11_sales_email_override_from_conf_and_invalid_fallback(lic_env):
    lic_env["conf_file"].parent.mkdir(parents=True, exist_ok=True)
    lic_env["conf_file"].write_text("sales_contact_email=licensing@corp.example.com\n", encoding="utf-8")
    assert lic_const.get_sales_contact_email() == "licensing@corp.example.com"

    lic_env["conf_file"].write_text("sales_contact_email=not-an-email\n", encoding="utf-8")
    assert lic_const.get_sales_contact_email() == lic_const.SALES_CONTACT_EMAIL
