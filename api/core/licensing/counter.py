"""Single-source AD enabled-user counter with SQLite persistence and background refresh."""

import logging
import threading
import time
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from api.core.config import DB_PATH, SAMBA_LDB_PATH
from api.core.licensing.constants import COUNT_REFRESH_SECONDS, FREE_TIER_MAX_USERS, GRACE_DAYS
from api.core.licensing.verify import (
    check_domain_binding,
    get_license_file_path,
    verify_license_text,
)
from api.db.connection import get_db
from api.services.system_service import run_cmd

logger = logging.getLogger("zclockid.licensing.counter")

_EXCLUDED_SYSTEM_ACCOUNTS = {"administrator", "guest", "krbtgt"}
_COUNT_FAIL_AUDIT_INTERVAL = 3600
_last_count_fail_audit_ts = 0.0
_worker_started = False
_worker_lock = threading.Lock()


def ensure_license_state_table(db_path=None) -> None:
    """Creates license_state table if it does not exist and ensures v1.6.1 columns."""
    target_db = db_path or DB_PATH
    with get_db(target_db) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS license_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                count INTEGER,
                counted_at REAL,
                last_error TEXT,
                first_over_limit_at REAL,
                under_limit_since REAL,
                domain_sid TEXT,
                license_source TEXT DEFAULT 'local'
            )
            """
        )
        cols = {row[1] for row in conn.execute("PRAGMA table_info(license_state)").fetchall()}
        if "under_limit_since" not in cols:
            try:
                conn.execute("ALTER TABLE license_state ADD COLUMN under_limit_since REAL")
            except Exception:
                pass
        if "domain_sid" not in cols:
            try:
                conn.execute("ALTER TABLE license_state ADD COLUMN domain_sid TEXT")
            except Exception:
                pass
        if "license_source" not in cols:
            try:
                conn.execute("ALTER TABLE license_state ADD COLUMN license_source TEXT DEFAULT 'local'")
            except Exception:
                pass
        conn.commit()


def _safe_audit(event_type: str, target: str, status: str, details: Dict[str, Any]) -> None:
    try:
        from api.services.audit_service import log_audit
        log_audit(
            event_type=event_type,
            actor="system",
            target=target,
            status=status,
            details=details,
        )
    except Exception:
        pass


def _get_effective_limit_from_disk() -> int:
    """Determines the active user limit from the installed license without hitting LDB count."""
    lic_path = get_license_file_path()
    if not lic_path.exists():
        return FREE_TIER_MAX_USERS
    try:
        raw = lic_path.read_text(encoding="utf-8").strip()
    except Exception:
        return FREE_TIER_MAX_USERS
    if not raw:
        return FREE_TIER_MAX_USERS

    is_valid, payload, _ = verify_license_text(raw)
    if not is_valid or not payload:
        return FREE_TIER_MAX_USERS

    bound_ok, _ = check_domain_binding(payload)
    if not bound_ok:
        return FREE_TIER_MAX_USERS

    is_perpetual = payload.get("is_perpetual", False) or payload.get("expiry_date") == "PERPETUAL"
    if not is_perpetual:
        try:
            exp_dt = datetime.strptime(payload.get("expiry_date", ""), "%Y-%m-%d").replace(tzinfo=timezone.utc)
            if (exp_dt - datetime.now(timezone.utc)).total_seconds() < 0:
                return FREE_TIER_MAX_USERS
        except Exception:
            return FREE_TIER_MAX_USERS

    return int(payload.get("max_users", FREE_TIER_MAX_USERS))


def _query_enabled_ad_users() -> int:
    """Counts enabled human AD user accounts via ldbsearch (timeout 120s)."""
    code, stdout, stderr = run_cmd(
        [
            "ldbsearch",
            "-H",
            str(SAMBA_LDB_PATH),
            "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
            "sAMAccountName",
        ],
        timeout=120,
    )
    if code != 0:
        raise RuntimeError(stderr.strip() or f"ldbsearch exited with code {code}")

    count = 0
    for line in stdout.splitlines():
        s = line.strip()
        if s.startswith("sAMAccountName:"):
            acct = s.split(":", 1)[1].strip()
            if not acct or acct.endswith("$"):
                continue
            if acct.lower() in _EXCLUDED_SYSTEM_ACCOUNTS:
                continue
            count += 1
    return count


def get_license_state(db_path=None) -> Dict[str, Any]:
    """Returns the persisted license_state row from SQLite."""
    target_db = db_path or DB_PATH
    try:
        ensure_license_state_table(target_db)
        with get_db(target_db) as conn:
            row = conn.execute(
                "SELECT count, counted_at, last_error, first_over_limit_at, under_limit_since, domain_sid, license_source FROM license_state WHERE id = 1"
            ).fetchone()
            if row:
                return {
                    "count": row["count"],
                    "counted_at": row["counted_at"],
                    "last_error": row["last_error"],
                    "first_over_limit_at": row["first_over_limit_at"],
                    "under_limit_since": row["under_limit_since"],
                    "domain_sid": row["domain_sid"],
                    "license_source": row["license_source"] or "local",
                }
    except Exception as e:
        logger.warning("Failed to read license_state: %s", e)
    return {
        "count": None,
        "counted_at": None,
        "last_error": None,
        "first_over_limit_at": None,
        "under_limit_since": None,
        "domain_sid": None,
        "license_source": "local",
    }


def set_license_source(source: str, db_path=None) -> None:
    """Persists whether the active license was installed locally or replicated from a partner."""
    target_db = db_path or DB_PATH
    ensure_license_state_table(target_db)
    with get_db(target_db) as conn:
        conn.execute(
            """
            INSERT INTO license_state (id, license_source)
            VALUES (1, ?)
            ON CONFLICT(id) DO UPDATE SET license_source = excluded.license_source
            """,
            (source or "local",),
        )
        conn.commit()


def get_cached_user_count(db_path=None) -> Optional[int]:
    """Returns the last successfully counted enabled AD user count, or None if never counted."""
    state = get_license_state(db_path=db_path)
    return state.get("count")


def reconcile_over_limit_state(
    count: Optional[int],
    effective_limit: int,
    db_path=None,
    now: Optional[float] = None,
) -> Optional[float]:
    """
    Updates first_over_limit_at when count crosses effective_limit.
    When count returns under limit, tracks under_limit_since and clears first_over_limit_at
    only after staying under the limit for GRACE_DAYS (30) consecutive days.
    """
    if count is None:
        return None
    target_db = db_path or DB_PATH
    ensure_license_state_table(target_db)
    cur_ts = time.time() if now is None else now
    state = get_license_state(target_db)
    prev_first = state.get("first_over_limit_at")
    prev_under = state.get("under_limit_since")
    is_over = effective_limit > 0 and count > effective_limit

    if is_over:
        if prev_first is None:
            with get_db(target_db) as conn:
                conn.execute(
                    """
                    INSERT INTO license_state (id, count, counted_at, last_error, first_over_limit_at, under_limit_since)
                    VALUES (1, ?, ?, ?, ?, NULL)
                    ON CONFLICT(id) DO UPDATE SET
                        first_over_limit_at = excluded.first_over_limit_at,
                        under_limit_since = NULL
                    """,
                    (count, state.get("counted_at") or cur_ts, state.get("last_error"), cur_ts),
                )
                conn.commit()
            _safe_audit(
                "LICENSE_OVER_LIMIT",
                "license",
                "WARNING",
                {"current_users": count, "effective_limit": effective_limit},
            )
            return cur_ts
        if prev_under is not None:
            with get_db(target_db) as conn:
                conn.execute("UPDATE license_state SET under_limit_since = NULL WHERE id = 1")
                conn.commit()
        return prev_first

    # Count is within limit (or unlimited)
    if prev_first is not None:
        if prev_under is None:
            with get_db(target_db) as conn:
                conn.execute("UPDATE license_state SET under_limit_since = ? WHERE id = 1", (cur_ts,))
                conn.commit()
            return prev_first
        if (cur_ts - prev_under) >= (GRACE_DAYS * 86400):
            with get_db(target_db) as conn:
                conn.execute(
                    "UPDATE license_state SET first_over_limit_at = NULL, under_limit_since = NULL WHERE id = 1"
                )
                conn.commit()
            _safe_audit(
                "LICENSE_BACK_UNDER_LIMIT",
                "license",
                "SUCCESS",
                {"current_users": count, "effective_limit": effective_limit},
            )
            return None
        return prev_first

    return None


def refresh_user_count(trigger: str = "background", db_path=None) -> Dict[str, Any]:
    """Runs ldbsearch user count and persists results in SQLite license_state."""
    global _last_count_fail_audit_ts
    target_db = db_path or DB_PATH
    ensure_license_state_table(target_db)
    now = time.time()
    prev_state = get_license_state(target_db)

    try:
        count = _query_enabled_ad_users()
        with get_db(target_db) as conn:
            conn.execute(
                """
                INSERT INTO license_state (id, count, counted_at, last_error, first_over_limit_at)
                VALUES (1, ?, ?, NULL, ?)
                ON CONFLICT(id) DO UPDATE SET
                    count = excluded.count,
                    counted_at = excluded.counted_at,
                    last_error = NULL
                """,
                (count, now, prev_state.get("first_over_limit_at")),
            )
            conn.commit()
        effective_limit = _get_effective_limit_from_disk()
        reconcile_over_limit_state(count, effective_limit, db_path=target_db)
        return get_license_state(target_db)
    except Exception as exc:
        err_msg = str(exc)
        logger.warning("License user count failed (%s): %s", trigger, err_msg)
        with get_db(target_db) as conn:
            conn.execute(
                """
                INSERT INTO license_state (id, count, counted_at, last_error, first_over_limit_at)
                VALUES (1, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET last_error = excluded.last_error
                """,
                (
                    prev_state.get("count"),
                    prev_state.get("counted_at"),
                    err_msg,
                    prev_state.get("first_over_limit_at"),
                ),
            )
            conn.commit()
        if (now - _last_count_fail_audit_ts) >= _COUNT_FAIL_AUDIT_INTERVAL:
            _last_count_fail_audit_ts = now
            _safe_audit(
                "LICENSE_COUNT_FAILED",
                "license",
                "FAILURE",
                {"trigger": trigger, "error": err_msg},
            )
        return get_license_state(target_db)


def trigger_background_refresh(reason: str = "mutation") -> None:
    """Fires a non-blocking daemon thread to refresh the cached user count."""
    t = threading.Thread(target=refresh_user_count, kwargs={"trigger": reason}, daemon=True)
    t.start()


def _counter_loop() -> None:
    refresh_user_count("startup")
    last_reconcile = 0.0
    while True:
        now = time.time()
        if (now - last_reconcile) >= 86400:
            try:
                from api.core.licensing.replication import reconcile_license_with_partners
                reconcile_license_with_partners()
                last_reconcile = now
            except Exception as exc:
                logger.warning("24h license reconciliation failed: %s", exc)
        time.sleep(COUNT_REFRESH_SECONDS)
        refresh_user_count("periodic")


def start_license_counter_worker() -> None:
    """Starts the periodic license user counter background thread once."""
    global _worker_started
    with _worker_lock:
        if _worker_started:
            return
        _worker_started = True
        t = threading.Thread(target=_counter_loop, daemon=True)
        t.start()
