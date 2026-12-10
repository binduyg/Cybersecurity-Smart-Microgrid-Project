"""SQLite persistence layer for microgrid readings, users, and security logs."""

from contextlib import contextmanager
from datetime import datetime, timezone
import sqlite3
from typing import Any
from werkzeug.security import check_password_hash, generate_password_hash

import config

VALID_ROLES = ("admin", "operator", "viewer")


def _safe_check_password(password_hash: str, password: str) -> bool:
    try:
        return bool(password_hash) and check_password_hash(password_hash, password)
    except ValueError:
        return False


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def get_connection():
    """Yield a thread-safe SQLite connection configured with row access and timeout."""
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(config.DB_PATH), timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    """Create database tables, indexes, and default RBAC demo accounts."""
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin', 'operator', 'viewer')),
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS readings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                solar REAL,
                battery REAL,
                load REAL,
                net_power REAL,
                payload_hash TEXT,
                integrity_valid INTEGER NOT NULL,
                validation_valid INTEGER NOT NULL,
                ml_prediction INTEGER,
                ml_score REAL,
                status TEXT NOT NULL,
                source TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_readings_created_at ON readings(id DESC);
            CREATE INDEX IF NOT EXISTS idx_readings_hash_ts ON readings(payload_hash, timestamp);

            CREATE TABLE IF NOT EXISTS security_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                severity TEXT NOT NULL CHECK(severity IN ('INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                source TEXT NOT NULL,
                message TEXT NOT NULL,
                details TEXT,
                acknowledged INTEGER NOT NULL DEFAULT 0,
                acknowledged_by TEXT,
                acknowledged_at TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_security_logs_id ON security_logs(id DESC);

            CREATE TABLE IF NOT EXISTS controller_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                reading_id INTEGER,
                reading_status TEXT NOT NULL,
                controller_mode TEXT NOT NULL,
                battery_action TEXT NOT NULL,
                battery_power_kw REAL NOT NULL,
                grid_action TEXT NOT NULL,
                grid_exchange_kw REAL NOT NULL,
                quarantined INTEGER NOT NULL DEFAULT 0,
                reason TEXT NOT NULL,
                triggered_by TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_controller_actions_id ON controller_actions(id DESC);
            """
        )

        now = _utc_now_iso()
        for username, password, role in config.get_configured_users():
            clean_user = username.strip()
            if not clean_user or not password or role not in VALID_ROLES:
                continue
            existing = conn.execute(
                "SELECT id, password_hash, role FROM users WHERE username = ?",
                (clean_user,),
            ).fetchone()
            if existing is None:
                conn.execute(
                    "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
                    (clean_user, generate_password_hash(password), role, now),
                )
            else:
                needs_role = existing["role"] != role
                needs_pass = not _safe_check_password(existing["password_hash"], password)
                if needs_role or needs_pass:
                    new_hash = generate_password_hash(password) if needs_pass else existing["password_hash"]
                    conn.execute(
                        "UPDATE users SET password_hash = ?, role = ? WHERE id = ?",
                        (new_hash, role, existing["id"]),
                    )


def get_user_by_username(username: str) -> dict[str, Any] | None:
    """Fetch a user record by username."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        return dict(row) if row else None


def get_user_by_id(user_id: int) -> dict[str, Any] | None:
    """Fetch a sanitized user record (without password_hash) by ID."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT id, username, role, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        return dict(row) if row else None


def list_users() -> list[dict[str, Any]]:
    """Return all user accounts without exposing password hashes."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT id, username, role, created_at FROM users ORDER BY id ASC"
        ).fetchall()
    return [dict(r) for r in rows]


def create_user(username: str, password: str, role: str) -> dict[str, Any]:
    """Create a new RBAC user account with a securely hashed password."""
    clean_user = username.strip()
    clean_role = role.strip().lower()
    if len(clean_user) < 2 or not all(ch.isalnum() or ch in "._-" for ch in clean_user):
        raise ValueError("Username must be at least 2 characters (letters, digits, ., _, -).")
    if len(password) < 6:
        raise ValueError("Password must be at least 6 characters.")
    if clean_role not in VALID_ROLES:
        raise ValueError(f"Role must be one of: {', '.join(VALID_ROLES)}.")

    now = _utc_now_iso()
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT id FROM users WHERE username = ?",
            (clean_user,),
        ).fetchone()
        if existing is not None:
            raise ValueError(f"Username '{clean_user}' already exists.")
        cursor = conn.execute(
            "INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (clean_user, generate_password_hash(password), clean_role, now),
        )
        row = conn.execute(
            "SELECT id, username, role, created_at FROM users WHERE id = ?",
            (cursor.lastrowid,),
        ).fetchone()
        return dict(row)


def update_user(
    user_id: int,
    *,
    role: str | None = None,
    password: str | None = None,
) -> dict[str, Any] | None:
    """Update a user's role and/or password hash while protecting the last admin."""
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT id, username, role FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if existing is None:
            return None

        updates: list[str] = []
        params: list[Any] = []

        if role is not None:
            clean_role = role.strip().lower()
            if clean_role not in VALID_ROLES:
                raise ValueError(f"Role must be one of: {', '.join(VALID_ROLES)}.")
            if existing["role"] == "admin" and clean_role != "admin":
                admin_count = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]
                if admin_count <= 1:
                    raise ValueError("Cannot demote the last admin account.")
            updates.append("role = ?")
            params.append(clean_role)

        if password is not None and password != "":
            if len(password) < 6:
                raise ValueError("Password must be at least 6 characters.")
            updates.append("password_hash = ?")
            params.append(generate_password_hash(password))

        if not updates:
            raise ValueError("No valid fields provided to update.")

        params.append(user_id)
        conn.execute(f"UPDATE users SET {', '.join(updates)} WHERE id = ?", tuple(params))
        row = conn.execute(
            "SELECT id, username, role, created_at FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        return dict(row) if row else None


def delete_user(user_id: int, current_username: str) -> bool:
    """Delete a user account while preventing self-deletion or deleting the last admin."""
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT id, username, role FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if existing is None:
            return False
        if existing["username"] == current_username:
            raise ValueError("You cannot delete your own active account.")
        if existing["role"] == "admin":
            admin_count = conn.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'").fetchone()[0]
            if admin_count <= 1:
                raise ValueError("Cannot delete the last admin account.")
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        return True


def is_duplicate_signed_reading(payload_hash: str, timestamp: str) -> bool:
    """Return True if a valid signed packet with the same digest and timestamp was already stored."""
    if not payload_hash or not timestamp:
        return False
    with get_connection() as conn:
        row = conn.execute(
            """
            SELECT 1 FROM readings
            WHERE payload_hash = ? AND timestamp = ? AND integrity_valid = 1
            LIMIT 1
            """,
            (payload_hash, timestamp),
        ).fetchone()
        return row is not None


def insert_reading(
    *,
    timestamp: str,
    solar: float | None,
    battery: float | None,
    load: float | None,
    net_power: float | None,
    payload_hash: str | None,
    integrity_valid: bool,
    validation_valid: bool,
    ml_prediction: int | None,
    ml_score: float | None,
    status: str,
    source: str,
) -> dict[str, Any]:
    """Insert a processed microgrid reading into SQLite and return the saved row."""
    created_at = _utc_now_iso()
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO readings (
                timestamp, solar, battery, load, net_power, payload_hash,
                integrity_valid, validation_valid, ml_prediction, ml_score,
                status, source, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                solar,
                battery,
                load,
                net_power,
                payload_hash,
                1 if integrity_valid else 0,
                1 if validation_valid else 0,
                ml_prediction,
                ml_score,
                status,
                source,
                created_at,
            ),
        )
        row = conn.execute("SELECT * FROM readings WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return dict(row)


def insert_security_log(
    *,
    event_type: str,
    severity: str,
    source: str,
    message: str,
    details: str = "",
    timestamp: str | None = None,
) -> dict[str, Any]:
    """Insert a security alert/audit log entry and return the saved row."""
    now = _utc_now_iso()
    event_ts = timestamp or now
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO security_logs (
                timestamp, event_type, severity, source, message, details, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (event_ts, event_type, severity, source, message, details, now),
        )
        row = conn.execute("SELECT * FROM security_logs WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return dict(row)


def insert_controller_action(
    *,
    timestamp: str,
    reading_id: int | None,
    reading_status: str,
    controller_mode: str,
    battery_action: str,
    battery_power_kw: float,
    grid_action: str,
    grid_exchange_kw: float,
    quarantined: bool,
    reason: str,
    triggered_by: str,
) -> dict[str, Any]:
    """Insert a Smart Controller dispatch or SAFE_HOLD action into SQLite."""
    created_at = _utc_now_iso()
    with get_connection() as conn:
        cursor = conn.execute(
            """
            INSERT INTO controller_actions (
                timestamp, reading_id, reading_status, controller_mode,
                battery_action, battery_power_kw, grid_action, grid_exchange_kw,
                quarantined, reason, triggered_by, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                reading_id,
                reading_status,
                controller_mode,
                battery_action,
                battery_power_kw,
                grid_action,
                grid_exchange_kw,
                1 if quarantined else 0,
                reason,
                triggered_by,
                created_at,
            ),
        )
        row = conn.execute("SELECT * FROM controller_actions WHERE id = ?", (cursor.lastrowid,)).fetchone()
        return dict(row)


def get_controller_actions(limit: int = 30) -> list[dict[str, Any]]:
    """Return recent Smart Controller decisions ordered newest-first."""
    safe_limit = max(1, min(int(limit), 200))
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM controller_actions ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_recent_readings(limit: int = 60, valid_only: bool = False) -> list[dict[str, Any]]:
    """Return recent readings ordered oldest-to-newest for charting."""
    safe_limit = max(1, min(int(limit), 500))
    where_clause = "WHERE validation_valid = 1 AND integrity_valid = 1" if valid_only else ""
    with get_connection() as conn:
        rows = conn.execute(
            f"SELECT * FROM readings {where_clause} ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    return [dict(r) for r in reversed(rows)]


def get_attack_readings(limit: int = 30) -> list[dict[str, Any]]:
    """Return recent flagged/anomalous readings ordered newest-first."""
    safe_limit = max(1, min(int(limit), 200))
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM readings WHERE status != 'NORMAL' ORDER BY id DESC LIMIT ?",
            (safe_limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_security_logs(
    limit: int = 100,
    severity: str | None = None,
    event_type: str | None = None,
    unacknowledged_only: bool = False,
) -> list[dict[str, Any]]:
    """Return security log entries ordered newest-first with optional filters."""
    safe_limit = max(1, min(int(limit), 500))
    clauses = []
    params: list[Any] = []

    if severity:
        clauses.append("severity = ?")
        params.append(severity.upper())
    if event_type:
        clauses.append("event_type = ?")
        params.append(event_type.upper())
    if unacknowledged_only:
        clauses.append("acknowledged = 0")

    where_sql = ("WHERE " + " AND ".join(clauses)) if clauses else ""
    params.append(safe_limit)

    with get_connection() as conn:
        rows = conn.execute(
            f"SELECT * FROM security_logs {where_sql} ORDER BY id DESC LIMIT ?",
            tuple(params),
        ).fetchall()
    return [dict(r) for r in rows]


def acknowledge_security_log(log_id: int, username: str) -> dict[str, Any] | None:
    """Mark a security alert as acknowledged by an operator or admin."""
    now = _utc_now_iso()
    with get_connection() as conn:
        cursor = conn.execute(
            """
            UPDATE security_logs
            SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ?
            WHERE id = ?
            """,
            (username, now, log_id),
        )
        if cursor.rowcount == 0:
            return None
        row = conn.execute("SELECT * FROM security_logs WHERE id = ?", (log_id,)).fetchone()
        return dict(row) if row else None


def get_dashboard_summary() -> dict[str, Any]:
    """Return latest reading and aggregate security/reading counters."""
    with get_connection() as conn:
        latest_row = conn.execute(
            "SELECT * FROM readings ORDER BY id DESC LIMIT 1"
        ).fetchone()
        latest_valid_row = conn.execute(
            "SELECT * FROM readings WHERE integrity_valid = 1 AND validation_valid = 1 ORDER BY id DESC LIMIT 1"
        ).fetchone()

        counts_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_readings,
                SUM(CASE WHEN status = 'NORMAL' THEN 1 ELSE 0 END) AS normal_count,
                SUM(CASE WHEN status = 'ML_ANOMALY' THEN 1 ELSE 0 END) AS anomaly_count,
                SUM(CASE WHEN status = 'HASH_TAMPERED' THEN 1 ELSE 0 END) AS tampered_count,
                SUM(CASE WHEN status = 'INVALID_DATA' THEN 1 ELSE 0 END) AS invalid_count,
                SUM(CASE WHEN status = 'REPLAY_ATTACK' THEN 1 ELSE 0 END) AS replay_count
            FROM readings
            """
        ).fetchone()

        alerts_row = conn.execute(
            """
            SELECT
                COUNT(*) AS total_alerts,
                SUM(CASE WHEN acknowledged = 0 THEN 1 ELSE 0 END) AS unacknowledged_alerts,
                SUM(CASE WHEN acknowledged = 0 AND severity IN ('HIGH', 'CRITICAL') THEN 1 ELSE 0 END) AS critical_open_alerts,
                SUM(CASE WHEN event_type = 'FDI_VALIDATION_FAILED' THEN 1 ELSE 0 END) AS fdi_events,
                SUM(CASE WHEN event_type = 'REPLAY_ATTACK' THEN 1 ELSE 0 END) AS replay_events,
                SUM(CASE WHEN event_type = 'HASH_TAMPERING' THEN 1 ELSE 0 END) AS hash_events,
                SUM(CASE WHEN event_type = 'ML_ANOMALY' THEN 1 ELSE 0 END) AS ml_events,
                SUM(CASE WHEN event_type IN ('AUTH_FAILURE', 'RBAC_DENIED') THEN 1 ELSE 0 END) AS auth_rbac_events
            FROM security_logs
            """
        ).fetchone()

    return {
        "latest_reading": dict(latest_row) if latest_row else None,
        "latest_valid_reading": dict(latest_valid_row) if latest_valid_row else None,
        "reading_stats": {
            "total": counts_row["total_readings"] or 0,
            "normal": counts_row["normal_count"] or 0,
            "anomalies": counts_row["anomaly_count"] or 0,
            "tampered": counts_row["tampered_count"] or 0,
            "invalid": counts_row["invalid_count"] or 0,
            "replay": counts_row["replay_count"] or 0,
        },
        "alert_stats": {
            "total": alerts_row["total_alerts"] or 0,
            "unacknowledged": alerts_row["unacknowledged_alerts"] or 0,
            "critical_open": alerts_row["critical_open_alerts"] or 0,
            "fdi_events": alerts_row["fdi_events"] or 0,
            "replay_events": alerts_row["replay_events"] or 0,
            "hash_events": alerts_row["hash_events"] or 0,
            "ml_events": alerts_row["ml_events"] or 0,
            "auth_rbac_events": alerts_row["auth_rbac_events"] or 0,
        },
    }
