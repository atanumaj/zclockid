"""
Playwright UI Regression Tests for ZclockID v1.6.5 (U1 & U2)
"""

import json
import secrets
import socket
import threading
import time

import pytest
import uvicorn

import api.core.config as config_mod
import api.db.init_db as init_db_mod
import api.main as main_mod
import api.routers.auth as auth_mod
import api.services.security_service as sec_svc
from api.db.connection import get_db

playwright = pytest.importorskip("playwright.sync_api")


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def live_ui_server(tmp_path, monkeypatch):
    db_file = tmp_path / "ui_test.db"
    lock_file = tmp_path / "setup.lock"
    lock_file.write_text("PROVISIONED=1\n", encoding="utf-8")

    import api.core.licensing.counter as lic_counter
    import api.routers.rbac as rbac_mod
    import api.routers.system as sys_mod

    monkeypatch.setattr(config_mod, "DB_PATH", db_file)
    monkeypatch.setattr(init_db_mod, "DB_PATH", db_file)
    monkeypatch.setattr(main_mod, "DB_PATH", db_file)
    monkeypatch.setattr(auth_mod, "DB_PATH", db_file)
    monkeypatch.setattr(sec_svc, "DB_PATH", db_file)
    monkeypatch.setattr(rbac_mod, "DB_PATH", db_file)
    monkeypatch.setattr(sys_mod, "DB_PATH", db_file)
    monkeypatch.setattr(lic_counter, "DB_PATH", db_file)
    monkeypatch.setattr(auth_mod, "SETUP_LOCK_FILE", lock_file)
    monkeypatch.setattr(sec_svc, "is_ip_allowed", lambda ip, allowed: True)
    monkeypatch.setattr(
        auth_mod,
        "get_setup_status",
        lambda: {"is_configured": True, "setup_lock": True, "has_admin": True, "hostname": "dc01", "version": "1.6.5"},
    )

    init_db_mod.init_db(db_file)
    token = secrets.token_urlsafe(24)
    now = time.time()
    with get_db(db_file) as conn:
        conn.execute(
            "INSERT INTO sessions (token, username, role, created_at, expires_at, last_active) VALUES (?, ?, ?, ?, ?, ?)",
            (token, "admin", "fulladmin", now, now + 3600, now),
        )
        conn.commit()

    from pathlib import Path
    from fastapi.staticfiles import StaticFiles
    web_dir = Path(__file__).resolve().parent.parent / "web"
    if not any(getattr(r, "name", None) == "static_web" for r in main_mod.app.routes):
        main_mod.app.mount("/", StaticFiles(directory=str(web_dir), html=True), name="static_web")

    port = _free_port()
    config = uvicorn.Config(main_mod.app, host="127.0.0.1", port=port, log_level="warning")
    server = uvicorn.Server(config)
    t = threading.Thread(target=server.run, daemon=True)
    t.start()

    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.05)

    yield f"http://127.0.0.1:{port}", token

    server.should_exit = True
    t.join(timeout=5)


def _mock_dashboard_polls(page):
    page.route("**/api/v1/system/**", lambda route: route.fulfill(status=200, content_type="application/json", body='{"status":"healthy","services":[],"uptime":"1h"}'))
    page.route("**/api/v1/domain/**", lambda route: route.fulfill(status=200, content_type="application/json", body='{"realm":"CORP.EXAMPLE.COM","hostname":"dc01"}'))
    page.route("**/api/v1/radius/bandwidth**", lambda route: route.fulfill(status=200, content_type="application/json", body='{"profiles":[]}'))


def test_u1_sidebar_security_nav_group_toggles_and_persists(live_ui_server):
    base_url, token = live_ui_server
    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        ctx = browser.new_context(viewport={"width": 1280, "height": 800})
        ctx.add_init_script(f"localStorage.setItem('zclockid_token', {json.dumps(token)});")
        page = ctx.new_page()
        _mock_dashboard_polls(page)
        page.route("**/api/v1/license/status", lambda route: route.fulfill(status=200, content_type="application/json", body='{"readonly":false,"over_limit":false,"current_users":10,"max_users":200}'))
        page.goto(f"{base_url}/index.html", wait_until="networkidle")

        btn = page.locator("#nav-group-security-btn")
        items = page.locator("#nav-group-security-items")
        btn.wait_for(state="visible")
        assert items.is_visible() is True

        # Click 1 -> collapses
        btn.click()
        assert items.is_visible() is False
        assert page.evaluate("localStorage.getItem('zclockid_security_nav_collapsed')") == "true"

        # Reload -> state survives
        page.reload(wait_until="networkidle")
        assert page.locator("#nav-group-security-items").is_visible() is False

        # Click 2 -> expands
        page.locator("#nav-group-security-btn").click()
        assert page.locator("#nav-group-security-items").is_visible() is True
        assert page.evaluate("localStorage.getItem('zclockid_security_nav_collapsed')") == "false"

        ctx.close()
        browser.close()


def test_u2_request_license_from_dashboard_banner_and_readonly_toast(live_ui_server):
    base_url, token = live_ui_server
    mock_status = {
        "tier": "Community Edition",
        "is_licensed": False,
        "status": "FREE_TIER",
        "is_valid": True,
        "max_users": 200,
        "effective_limit": 200,
        "is_unlimited": False,
        "current_users": 250,
        "over_limit": True,
        "readonly": True,
        "grace_days_remaining": 0,
        "sales_contact": "sales@zclockid.com",
        "request_info": {
            "hostname": "dc01",
            "product_version": "1.6.5",
            "realm": "CORP.EXAMPLE.COM",
            "domain_sid": "S-1-5-21-111-222-333",
            "current_users": 250,
            "license_id": "COMMUNITY-TIER-200",
            "tier": "Community Edition",
            "max_users": 200,
            "expiry_date": "PERPETUAL",
            "generated_at": "2026-12-09T18:00:00Z",
        },
    }

    with playwright.sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        ctx = browser.new_context(viewport={"width": 1280, "height": 800})
        ctx.add_init_script(f"localStorage.setItem('zclockid_token', {json.dumps(token)});")
        page = ctx.new_page()
        _mock_dashboard_polls(page)

        page.route(
            "**/api/v1/license/status",
            lambda route: route.fulfill(status=200, content_type="application/json", body=json.dumps(mock_status)),
        )
        page.route(
            "**/api/v1/radius/settings",
            lambda route: route.fulfill(
                status=402,
                content_type="application/json",
                body=json.dumps({
                    "code": "LICENSE_READONLY",
                    "detail": "Add-on features are read-only: 250 users exceed the 200-user limit.",
                    "current_users": 250,
                    "max_users": 200,
                    "sales_contact": "sales@zclockid.com",
                }),
            ),
        )

        page.goto(f"{base_url}/index.html", wait_until="networkidle")

        # Confirm we are on Dashboard (License tab is hidden)
        assert page.locator("#tab-license").is_visible() is False
        banner_btn = page.locator("#license-readonly-banner [data-action='requestLicense']")
        banner_btn.wait_for(state="visible")
        banner_btn.click()

        modal = page.locator("#lic-request-modal")
        modal.wait_for(state="visible")
        assert "sales@zclockid.com" in page.locator("#lic-request-sales-email").inner_text()
        assert "CORP.EXAMPLE.COM" in page.locator("#lic-request-pre").inner_text()

        page.locator("#lic-request-modal [data-action='closeLicenseRequestModal']").first.click()
        assert modal.is_visible() is False

        # Trigger HTTP 402 read-only toast and click its Request License button
        page.evaluate("fetch('/api/v1/radius/settings', { method: 'POST' })")
        toast_btn = page.locator("#zclock-toast-container [data-action='requestLicense']")
        toast_btn.wait_for(state="visible")
        toast_btn.click()

        modal.wait_for(state="visible")
        assert "sales@zclockid.com" in page.locator("#lic-request-sales-email").inner_text()
        page.locator("#lic-request-modal [data-action='closeLicenseRequestModal']").first.click()
        assert modal.is_visible() is False

        ctx.close()
        browser.close()
