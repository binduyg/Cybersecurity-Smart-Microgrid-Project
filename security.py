"""Cybersecurity layer: SHA-256 integrity verification, data validation, JWT auth, and RBAC."""

from datetime import datetime, timedelta, timezone
from functools import wraps
import hashlib
import hmac
import json
import math
from typing import Any, Callable

from flask import g, jsonify, request
import jwt
from werkzeug.security import check_password_hash

import config
import database

# Optional callback set by app.py to push auth/RBAC alerts in real time
_security_event_hook: Callable[[dict[str, Any]], None] | None = None


def set_security_event_hook(callback: Callable[[dict[str, Any]], None] | None) -> None:
    """Register a callback invoked whenever a security log entry is created here."""
    global _security_event_hook
    _security_event_hook = callback


def _record_security_event(
    *,
    event_type: str,
    severity: str,
    source: str,
    message: str,
    details: str = "",
) -> dict[str, Any]:
    log_row = database.insert_security_log(
        event_type=event_type,
        severity=severity,
        source=source,
        message=message,
        details=details,
    )
    if _security_event_hook is not None:
        try:
            _security_event_hook(log_row)
        except Exception:
            pass
    return log_row


def canonical_payload_string(solar: float, battery: float, load: float, timestamp: str) -> str:
    """Build a deterministic canonical JSON representation for SHA-256 hashing."""
    canonical_obj = {
        "battery": round(float(battery), 2),
        "load": round(float(load), 2),
        "solar": round(float(solar), 2),
        "timestamp": str(timestamp),
    }
    return json.dumps(canonical_obj, sort_keys=True, separators=(",", ":"))


def compute_reading_hash(solar: float, battery: float, load: float, timestamp: str) -> str:
    """Compute a SHA-256 integrity digest for a microgrid sensor reading."""
    canonical = canonical_payload_string(solar, battery, load, timestamp)
    salted = f"{canonical}|{config.INTEGRITY_SECRET}".encode("utf-8")
    return hashlib.sha256(salted).hexdigest()


def verify_reading_hash(payload: dict[str, Any]) -> tuple[bool, str, str | None, str | None]:
    """Verify the SHA-256 digest attached to an incoming MQTT payload.

    Returns:
        (is_valid, reason, received_hash, expected_hash)
    """
    if not isinstance(payload, dict):
        return False, "Payload is not a JSON object", None, None

    received_hash = payload.get("sha256")
    if not received_hash or not isinstance(received_hash, str):
        return False, "Missing SHA-256 integrity digest", None, None

    for field in ("solar", "battery", "load", "timestamp"):
        if field not in payload:
            return False, f"Missing '{field}' field for SHA-256 verification", received_hash, None

    try:
        solar = float(payload["solar"])
        battery = float(payload["battery"])
        load = float(payload["load"])
        if isinstance(payload["solar"], bool) or isinstance(payload["battery"], bool) or isinstance(payload["load"], bool):
            raise ValueError("Boolean is not a valid sensor number")
        if not (math.isfinite(solar) and math.isfinite(battery) and math.isfinite(load)):
            raise ValueError("Non-finite sensor value")
        expected_hash = compute_reading_hash(solar, battery, load, str(payload["timestamp"]))
    except (TypeError, ValueError) as exc:
        return False, f"Cannot compute SHA-256 due to malformed numeric fields: {exc}", received_hash, None

    if hmac.compare_digest(received_hash.strip().lower(), expected_hash.lower()):
        return True, "SHA-256 integrity verified", received_hash, expected_hash

    return False, "SHA-256 digest mismatch (payload tampered or forged)", received_hash, expected_hash


def parse_reading_timestamp(ts_raw: Any) -> tuple[bool, str | None, datetime | None, str | None]:
    """Parse an ISO-8601 timestamp string into a timezone-aware datetime and normalized ISO string."""
    if not isinstance(ts_raw, str) or not ts_raw.strip():
        return False, None, None, "Field 'timestamp' must be a non-empty ISO-8601 string"
    try:
        parsed_dt = datetime.fromisoformat(ts_raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return False, None, None, f"Invalid ISO-8601 timestamp: '{ts_raw}'"
    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
    return True, parsed_dt.isoformat(), parsed_dt, None


def check_replay_attack(payload: Any) -> tuple[bool, str, str | None]:
    """Detect stale timestamps, future-dated timestamps, and duplicate signed packets.

    Returns:
        (is_replay, reason, normalized_timestamp)
    """
    if not isinstance(payload, dict):
        return False, "", None

    ok, ts_clean, parsed_dt, _ = parse_reading_timestamp(payload.get("timestamp"))
    if not ok or parsed_dt is None or ts_clean is None:
        return False, "", None

    age_seconds = (datetime.now(timezone.utc) - parsed_dt.astimezone(timezone.utc)).total_seconds()
    if age_seconds > config.MAX_READING_AGE_SECONDS:
        return (
            True,
            f"Stale timestamp detected ({int(age_seconds)}s old; max allowed {config.MAX_READING_AGE_SECONDS}s)",
            ts_clean,
        )
    if age_seconds < -60:
        return (
            True,
            f"Future-dated timestamp detected ({int(-age_seconds)}s ahead of server UTC clock)",
            ts_clean,
        )

    received_hash = payload.get("sha256")
    if isinstance(received_hash, str) and received_hash.strip():
        clean_hash = received_hash.strip()
        if database.is_duplicate_signed_reading(clean_hash, ts_clean) or database.is_duplicate_signed_reading(
            clean_hash, str(payload.get("timestamp"))
        ):
            return (
                True,
                f"Duplicate signed packet detected (timestamp={ts_clean}, sha256={clean_hash[:12]}...)",
                ts_clean,
            )

    return False, "Timestamp freshness and uniqueness verified", ts_clean


def validate_reading_payload(payload: Any) -> tuple[bool, list[str], dict[str, Any] | None]:
    """Validate structure, data types, timestamp syntax, and physical bounds of a reading."""
    errors: list[str] = []
    if not isinstance(payload, dict):
        return False, ["Payload must be a JSON object"], None

    required_fields = ("solar", "battery", "load", "timestamp")
    for field in required_fields:
        if field not in payload or payload[field] is None:
            errors.append(f"Missing required field '{field}'")

    if errors:
        return False, errors, None

    ts_ok, ts_clean, _, ts_err = parse_reading_timestamp(payload["timestamp"])
    if not ts_ok or ts_clean is None:
        errors.append(ts_err or "Invalid timestamp")

    # Validate numeric fields and physical bounds
    cleaned_numbers: dict[str, float] = {}
    for sensor_name, bounds in config.SENSOR_LIMITS.items():
        raw_val = payload.get(sensor_name)
        if isinstance(raw_val, bool):
            errors.append(f"Field '{sensor_name}' cannot be a boolean")
            continue
        try:
            val = float(raw_val)
        except (TypeError, ValueError):
            errors.append(f"Field '{sensor_name}' must be numeric (got {raw_val!r})")
            continue

        if not math.isfinite(val):
            errors.append(f"Field '{sensor_name}' must be a finite number")
            continue

        if val < bounds["min"] or val > bounds["max"]:
            errors.append(
                f"Field '{sensor_name}' ({val} {bounds['unit']}) out of physical range "
                f"[{bounds['min']}, {bounds['max']}]"
            )
            continue

        cleaned_numbers[sensor_name] = round(val, 2)

    if errors or ts_clean is None:
        return False, errors, None

    cleaned = {
        "timestamp": ts_clean,
        "solar": cleaned_numbers["solar"],
        "battery": cleaned_numbers["battery"],
        "load": cleaned_numbers["load"],
        "net_power": round(cleaned_numbers["solar"] - cleaned_numbers["load"], 2),
    }
    return True, [], cleaned


def authenticate_user(username: str, password: str) -> dict[str, Any] | None:
    """Verify username and password against SQLite users table."""
    user = database.get_user_by_username(username.strip())
    if not user:
        return None
    try:
        valid = check_password_hash(user["password_hash"], password)
    except ValueError:
        valid = False
    if not valid:
        return None
    return {
        "id": user["id"],
        "username": user["username"],
        "role": user["role"],
    }


def create_access_token(user: dict[str, Any]) -> str:
    """Issue a signed JWT access token containing username and RBAC role."""
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user["username"],
        "role": user["role"],
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=config.JWT_EXPIRY_HOURS)).timestamp()),
    }
    return jwt.encode(payload, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and verify a JWT access token."""
    return jwt.decode(token, config.JWT_SECRET, algorithms=[config.JWT_ALGORITHM])


def _extract_bearer_token() -> str | None:
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header[7:].strip()
    token_param = request.args.get("token")
    if token_param:
        return token_param.strip()
    return None


def require_roles(*allowed_roles: str):
    """Flask route decorator enforcing JWT authentication and RBAC role authorization."""

    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            token = _extract_bearer_token()
            if not token:
                _record_security_event(
                    event_type="AUTH_FAILURE",
                    severity="MEDIUM",
                    source=f"http:{request.path}",
                    message="Unauthenticated API request blocked (missing JWT token)",
                    details=f"Method={request.method}, Remote={request.remote_addr}",
                )
                return jsonify({"error": "Authentication required. Provide a Bearer JWT token."}), 401

            try:
                claims = decode_access_token(token)
            except jwt.ExpiredSignatureError:
                _record_security_event(
                    event_type="AUTH_FAILURE",
                    severity="LOW",
                    source=f"http:{request.path}",
                    message="Expired JWT token rejected",
                    details=f"Method={request.method}, Remote={request.remote_addr}",
                )
                return jsonify({"error": "Session expired. Please log in again."}), 401
            except jwt.InvalidTokenError as exc:
                _record_security_event(
                    event_type="AUTH_FAILURE",
                    severity="HIGH",
                    source=f"http:{request.path}",
                    message="Invalid JWT token rejected",
                    details=f"Error={exc}, Path={request.path}",
                )
                return jsonify({"error": "Invalid authentication token."}), 401

            username = claims.get("sub", "unknown")
            role = claims.get("role", "unknown")

            if allowed_roles and role not in allowed_roles:
                _record_security_event(
                    event_type="RBAC_DENIED",
                    severity="HIGH",
                    source=f"user:{username}",
                    message=f"RBAC blocked '{username}' (role={role}) from {request.method} {request.path}",
                    details=f"Required roles: {', '.join(allowed_roles)}",
                )
                return (
                    jsonify(
                        {
                            "error": f"Access denied for role '{role}'. Required role: {', '.join(allowed_roles)}."
                        }
                    ),
                    403,
                )

            g.current_user = {"username": username, "role": role}
            return fn(*args, **kwargs)

        return wrapper

    return decorator
