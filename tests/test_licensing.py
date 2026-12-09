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
    monkeypatch.setattr(lic_verify, "get_local_domain_sid", lambda force_refresh=False: "S-1-5-21-111111111-222222222-333333333")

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


def test_f1_sysvol_peer_replication_exempt_in_readonly(lic_env):
    expired_grace = time.time() - (31 * 86400)
    _set_cached_count(lic_env["db"], 250, first_over=expired_grace)
    headers = {**lic_env["admin_headers"], "X-Zclock-Sync-Secret": "dummy-secret"}
    res_file = lic_env["client"].post("/api/v1/sysvol/file", json={}, headers=headers)
    assert res_file.status_code != 402
    res_manifest = lic_env["client"].get("/api/v1/sysvol/manifest", headers=headers)
    assert res_manifest.status_code != 402


def test_f2_domain_sid_fallback_to_cached_and_fail_closed(lic_env, monkeypatch):
    monkeypatch.setattr(lic_verify, "_domain_sid_cache", None)
    monkeypatch.setattr(lic_verify, "_domain_sid_cached_at", 0.0)
    monkeypatch.setattr(lic_verify, "DB_PATH", lic_env["db"])
    monkeypatch.setattr(lic_verify, "_query_local_domain_sid_ldb", lambda: None)

    lic_bound = _make_signed_license(
        lic_env["priv"],
        {
            "license_id": "LIC-BOUND",
            "organization": "Test Org",
            "max_users": 1000,
            "expiry_date": "PERPETUAL",
            "is_perpetual": True,
            "domain_sid": "S-1-5-21-111-222-333",
        },
    )
    lic_env["lic_file"].parent.mkdir(parents=True, exist_ok=True)
    lic_env["lic_file"].write_text(lic_bound, encoding="utf-8")
    _set_cached_count(lic_env["db"], 100)

    # No cached SID ever recorded -> fail closed (INVALID_BINDING)
    st_none = lic_pkg.get_license_status()
    assert st_none["status"] == "INVALID_BINDING"

    # Persist cached SID in license_state -> matches & becomes ACTIVE
    with get_db(lic_env["db"]) as conn:
        conn.execute("UPDATE license_state SET domain_sid = ? WHERE id = 1", ("S-1-5-21-111-222-333",))
        conn.commit()
    monkeypatch.setattr(lic_verify, "_domain_sid_cache", None)
    st_cached = lic_pkg.get_license_status()
    assert st_cached["status"] == "ACTIVE"


def test_f3_under_limit_requires_30_consecutive_days_to_clear_grace(lic_env):
    t0 = 1_700_000_000.0
    _set_cached_count(lic_env["db"], 250)
    first_over = lic_counter.reconcile_over_limit_state(250, 200, db_path=lic_env["db"], now=t0)
    assert first_over == t0

    # Drops under limit -> first_over_limit_at NOT cleared immediately
    t1 = t0 + 86400
    res1 = lic_counter.reconcile_over_limit_state(150, 200, db_path=lic_env["db"], now=t1)
    assert res1 == t0
    assert lic_counter.get_license_state(lic_env["db"])["under_limit_since"] == t1

    # Day 29 under limit -> still not cleared
    t29 = t1 + (29 * 86400)
    res29 = lic_counter.reconcile_over_limit_state(150, 200, db_path=lic_env["db"], now=t29)
    assert res29 == t0

    # Day 30 consecutive under limit -> cleared
    t30 = t1 + (30 * 86400)
    res30 = lic_counter.reconcile_over_limit_state(150, 200, db_path=lic_env["db"], now=t30)
    assert res30 is None
    st = lic_counter.get_license_state(lic_env["db"])
    assert st["first_over_limit_at"] is None
    assert st["under_limit_since"] is None


def test_f4_invalid_bearer_returns_401_not_402_in_readonly(lic_env):
    expired_grace = time.time() - (31 * 86400)
    _set_cached_count(lic_env["db"], 250, first_over=expired_grace)

    res_bad = lic_env["client"].post(
        "/api/v1/radius/settings",
        json={},
        headers={"Authorization": "Bearer totally-invalid-token"},
    )
    assert res_bad.status_code == 401

    res_pub = lic_env["client"].post("/api/v1/public/register", json={})
    assert res_pub.status_code == 402


def test_f5_gate_error_logs_warning_and_audits(lic_env, monkeypatch, caplog):
    import api.main as main_mod
    audited = []
    monkeypatch.setattr(main_mod, "get_license_status", lambda: (_ for _ in ()).throw(RuntimeError("db locked")))
    monkeypatch.setattr(main_mod, "audit_gate_error", lambda path, msg: audited.append((path, msg)))

    res = lic_env["client"].post("/api/v1/radius/test-probe", json={}, headers=lic_env["admin_headers"])
    assert res.status_code == 404
    assert len(audited) == 1
    assert "db locked" in audited[0][1]
    assert any("License gate check failed" in r.message for r in caplog.records)


def test_f6_domain_sid_cached_in_memory_and_refreshed_on_upload(lic_env, monkeypatch):
    calls = []
    monkeypatch.setattr(lic_verify, "_domain_sid_cache", None)
    monkeypatch.setattr(lic_verify, "_domain_sid_cached_at", 0.0)
    monkeypatch.setattr(lic_verify, "DB_PATH", lic_env["db"])

    def _fake_ldb_sid():
        calls.append(1)
        return "S-1-5-21-555-666-777"

    monkeypatch.setattr(lic_verify, "_query_local_domain_sid_ldb", _fake_ldb_sid)

    assert lic_verify.get_local_domain_sid() == "S-1-5-21-555-666-777"
    assert lic_verify.get_local_domain_sid() == "S-1-5-21-555-666-777"
    assert len(calls) == 1  # cached in memory

    lic_bound = _make_signed_license(
        lic_env["priv"],
        {
            "license_id": "LIC-REFRESH",
            "organization": "Test Org",
            "max_users": 500,
            "expiry_date": "PERPETUAL",
            "is_perpetual": True,
            "domain_sid": "S-1-5-21-555-666-777",
        },
    )
    ok, _, err = lic_pkg.install_license_file(lic_bound)
    assert ok, err
    assert len(calls) == 2  # refreshed on license upload


def test_f8_get_ad_realm_and_request_info_without_mocking_import(lic_env, tmp_path, monkeypatch):
    import api.services.system_service as sys_svc
    smb_conf = tmp_path / "smb.conf"
    smb_conf.write_text("[global]\n\trealm = CORP.EXAMPLE.COM\n", encoding="utf-8")
    monkeypatch.setattr(sys_svc, "SMB_CONF_FILE", smb_conf)

    assert lic_pkg._get_ad_realm() == "CORP.EXAMPLE.COM"
    info = lic_pkg.get_request_info()
    assert info["realm"] == "CORP.EXAMPLE.COM"
    assert info["realm"] != "UNCONFIGURED"


def test_f9_license_replication_pdc_to_bdc_and_wrong_domain_rejected(lic_env, tmp_path, monkeypatch):
    import api.core.licensing.replication as lic_rep
    import api.routers.license as lic_router
    import api.routers.sysvol as sysvol_router

    monkeypatch.setattr(lic_verify, "_domain_sid_cache", None)
    monkeypatch.setattr(lic_verify, "_domain_sid_cached_at", 0.0)
    monkeypatch.setattr(lic_verify, "DB_PATH", lic_env["db"])
    monkeypatch.setattr(lic_verify, "_query_local_domain_sid_ldb", lambda: "S-1-5-21-111-222-333")
    monkeypatch.setattr(lic_rep, "_SYSVOL_CERTS_DIR", tmp_path)
    (tmp_path / "partner_127.0.0.1.crt").write_text("DUMMY-CERT", encoding="utf-8")
    _set_cached_count(lic_env["db"], 50)

    partner_list = [{
        "ip_address": "127.0.0.1",
        "hostname": "pdc01",
        "shared_secret": "sync-secret-123",
        "port": 443,
        "cert_fingerprint": "aa" * 32,
    }]
    monkeypatch.setattr(lic_router, "_load_partners_list", lambda: partner_list)
    monkeypatch.setattr(sysvol_router, "_load_partners_list", lambda: partner_list)

    forwarded_calls = []

    class _FakeResp:
        def __init__(self, status_code):
            self.status_code = status_code

    def _fake_post(self, url, json=None, headers=None, verify=None, timeout=5):
        assert verify == str(tmp_path / "partner_127.0.0.1.crt")
        forwarded_calls.append((url, json, headers))
        r = lic_env["client"].post("/api/v1/license/sync", json=json, headers=headers)
        return _FakeResp(r.status_code)

    monkeypatch.setattr(lic_rep.requests.Session, "post", _fake_post)

    lic_good = _make_signed_license(
        lic_env["priv"],
        {
            "license_id": "LIC-DOMAIN-1",
            "organization": "Domain Corp",
            "max_users": 500,
            "expiry_date": "PERPETUAL",
            "is_perpetual": True,
            "domain_sid": "S-1-5-21-111-222-333",
        },
    )
    res_up = lic_env["client"].post(
        "/api/v1/license/upload",
        files={"file": ("zclockid.lic", lic_good.encode("utf-8"))},
        headers=lic_env["admin_headers"],
    )
    assert res_up.status_code == 200
    assert len(forwarded_calls) == 1
    assert res_up.json()["replication"][0]["ok"] is True

    # After partner sync ran /sync, status is ACTIVE and source is replicated:pdc01
    st = lic_env["client"].get("/api/v1/license/status", headers=lic_env["ro_headers"]).json()
    assert st["status"] == "ACTIVE"
    assert st["source"] == "replicated:pdc01"

    # Wrong-domain license from partner is rejected (400) and does not overwrite valid license
    lic_wrong = _make_signed_license(
        lic_env["priv"],
        {
            "license_id": "LIC-OTHER-DOMAIN",
            "organization": "Other Corp",
            "max_users": 500,
            "expiry_date": "PERPETUAL",
            "is_perpetual": True,
            "domain_sid": "S-1-5-21-999-888-777",
        },
    )
    res_bad = lic_env["client"].post(
        "/api/v1/license/sync",
        json={"license_text": lic_wrong},
        headers={"X-Zclock-Sync-Secret": "sync-secret-123"},
    )
    assert res_bad.status_code == 400
    st_after = lic_env["client"].get("/api/v1/license/status", headers=lic_env["ro_headers"]).json()
    assert st_after["license_id"] == "LIC-DOMAIN-1"


def test_n1_mismatched_or_missing_fingerprint_refuses_without_sending_request(tmp_path, monkeypatch):
    import urllib3.exceptions
    import api.core.licensing.replication as lic_rep

    monkeypatch.setattr(lic_rep, "_SYSVOL_CERTS_DIR", tmp_path)
    (tmp_path / "partner_10.0.0.2.crt").write_text("DUMMY-CERT", encoding="utf-8")

    # Missing fingerprint -> no request sent, ok=False
    sent = []
    monkeypatch.setattr(lic_rep.requests.Session, "post", lambda *a, **kw: sent.append(a))
    res_missing = lic_rep.push_license_to_partners(
        "install",
        license_text="dummy",
        partners=[{"ip_address": "10.0.0.2", "shared_secret": "sec"}],
    )
    assert len(sent) == 0
    assert res_missing[0]["ok"] is False

    # Mismatched fingerprint on single-connection assert_fingerprint -> SSLError / ok=False
    def _raise_fp_mismatch(self, url, **kw):
        assert self.adapters["https://"].fingerprint_hex == "00" * 32
        raise urllib3.exceptions.SSLError("Fingerprint did not match")

    monkeypatch.setattr(lic_rep.requests.Session, "post", _raise_fp_mismatch)
    res_mismatch = lic_rep.push_license_to_partners(
        "install",
        license_text="dummy",
        partners=[{
            "ip_address": "10.0.0.2",
            "shared_secret": "sec",
            "cert_fingerprint": "00" * 32,
        }],
    )
    assert res_mismatch[0]["ok"] is False


def test_n1b_missing_partner_crt_refuses_without_request(tmp_path, monkeypatch):
    import api.core.licensing.replication as lic_rep

    monkeypatch.setattr(lic_rep, "_SYSVOL_CERTS_DIR", tmp_path)
    sent = []
    monkeypatch.setattr(lic_rep.requests.Session, "post", lambda *a, **kw: sent.append(a))

    res = lic_rep.push_license_to_partners(
        "install",
        license_text="dummy",
        partners=[{
            "ip_address": "10.0.0.99",
            "shared_secret": "sec",
            "cert_fingerprint": "aa" * 32,
        }],
    )
    assert len(sent) == 0
    assert res[0]["ok"] is False
    assert "Missing partner certificate" in res[0]["error"]


def test_n2_audit_csv_export_returns_200_and_header(lic_env, monkeypatch):
    import api.routers.system as sys_mod
    monkeypatch.setattr(sys_mod, "DB_PATH", lic_env["db"])

    res = lic_env["client"].get("/api/v1/reports/export/csv", headers=lic_env["admin_headers"])
    assert res.status_code == 200
    assert "ID,Timestamp,Event Type,Actor,Target,Status,Details" in res.text


def test_n3_license_removal_replicates_to_all_partners(lic_env, tmp_path, monkeypatch):
    import api.core.licensing.replication as lic_rep
    import api.routers.license as lic_router
    import api.routers.sysvol as sysvol_router

    lic_env["lic_file"].parent.mkdir(parents=True, exist_ok=True)
    lic_env["lic_file"].write_text("dummy", encoding="utf-8")
    monkeypatch.setattr(lic_rep, "_SYSVOL_CERTS_DIR", tmp_path)
    (tmp_path / "partner_127.0.0.1.crt").write_text("DUMMY-CERT", encoding="utf-8")

    partner_list = [{
        "ip_address": "127.0.0.1",
        "hostname": "bdc01",
        "shared_secret": "sync-secret-123",
        "cert_fingerprint": "aa" * 32,
    }]
    monkeypatch.setattr(lic_router, "_load_partners_list", lambda: partner_list)
    monkeypatch.setattr(sysvol_router, "_load_partners_list", lambda: partner_list)

    deleted_urls = []

    class _FakeResp:
        def __init__(self, status_code):
            self.status_code = status_code

    def _fake_delete(self, url, headers=None, verify=None, timeout=5):
        deleted_urls.append(url)
        r = lic_env["client"].delete("/api/v1/license/sync", headers=headers)
        return _FakeResp(r.status_code)

    monkeypatch.setattr(lic_rep.requests.Session, "delete", _fake_delete)

    res = lic_env["client"].delete("/api/v1/license/remove", headers=lic_env["admin_headers"])
    assert res.status_code == 200
    assert len(deleted_urls) == 1
    assert res.json()["replication"][0]["ok"] is True


def test_n4_reconcile_pushes_to_free_tier_and_never_overwrites_newer_or_higher(lic_env, tmp_path, monkeypatch):
    import api.core.licensing.replication as lic_rep

    monkeypatch.setattr(lic_rep, "_SYSVOL_CERTS_DIR", tmp_path)
    for ip in ("10.0.0.10", "10.0.0.11", "10.0.0.12"):
        (tmp_path / f"partner_{ip}.crt").write_text("DUMMY-CERT", encoding="utf-8")

    lic_local = _make_signed_license(
        lic_env["priv"],
        {
            "license_id": "LIC-LOCAL",
            "organization": "Org",
            "max_users": 500,
            "issued_date": "2026-12-01",
            "expiry_date": "PERPETUAL",
            "is_perpetual": True,
        },
    )
    ok, _, err = lic_pkg.install_license_file(lic_local)
    assert ok, err

    pushed_to = []

    class _FakeResp:
        def __init__(self, status_code, data=None):
            self.status_code = status_code
            self._data = data or {}

        def json(self):
            return self._data

    partner_states = {
        "10.0.0.10": {"status": "FREE_TIER", "is_licensed": False},
        "10.0.0.11": {"status": "ACTIVE", "is_licensed": True, "issued_date": "2026-12-05", "max_users": 500},
        "10.0.0.12": {"status": "ACTIVE", "is_licensed": True, "issued_date": "2026-12-01", "max_users": 1000},
    }

    def _fake_get(self, url, headers=None, verify=None, timeout=5):
        ip = url.split("//")[1].split(":")[0]
        return _FakeResp(200, partner_states[ip])

    def _fake_post(self, url, json=None, headers=None, verify=None, timeout=5):
        ip = url.split("//")[1].split(":")[0]
        pushed_to.append(ip)
        return _FakeResp(200)

    monkeypatch.setattr(lic_rep.requests.Session, "get", _fake_get)
    monkeypatch.setattr(lic_rep.requests.Session, "post", _fake_post)

    partners = [
        {"ip_address": "10.0.0.10", "shared_secret": "s1", "cert_fingerprint": "aa" * 32},
        {"ip_address": "10.0.0.11", "shared_secret": "s2", "cert_fingerprint": "bb" * 32},
        {"ip_address": "10.0.0.12", "shared_secret": "s3", "cert_fingerprint": "cc" * 32},
    ]
    res = lic_rep.reconcile_license_with_partners(partners=partners)
    assert pushed_to == ["10.0.0.10"]
    assert len(res) == 3
