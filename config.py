"""Central configuration for the Microgrid Security & Monitoring application."""

from pathlib import Path
import os
from zoneinfo import ZoneInfo

BASE_DIR = Path(__file__).resolve().parent


def _load_dotenv_if_present() -> None:
    """Load simple KEY=VALUE pairs from .env into os.environ if not already set."""
    env_path = BASE_DIR / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, val)


_load_dotenv_if_present()

DATA_DIR = BASE_DIR / "data"
MODELS_DIR = BASE_DIR / "models"
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

DATASET_PATH = DATA_DIR / "microgrid_dataset.csv"
TEST_ANOMALIES_PATH = DATA_DIR / "microgrid_test_anomalies.csv"
DB_PATH = DATA_DIR / "microgrid.db"
MODEL_PATH = MODELS_DIR / "isolation_forest.joblib"

# MQTT / Mosquitto settings
MQTT_BROKER_HOST = os.environ.get("MQTT_BROKER_HOST", "localhost")
MQTT_BROKER_PORT = int(os.environ.get("MQTT_BROKER_PORT", "1883"))
MQTT_TOPIC = os.environ.get("MQTT_TOPIC", "microgrid/data")
MQTT_KEEPALIVE = 60

# Optional IANA timezone (e.g. "Asia/Kolkata" or "UTC"); empty uses container/host local timezone
MICROGRID_TIMEZONE = os.environ.get("MICROGRID_TIMEZONE", "").strip()


def get_timezone():
    """Return configured tzinfo or None for host local timezone."""
    if MICROGRID_TIMEZONE:
        return ZoneInfo(MICROGRID_TIMEZONE)
    return None


# Security settings (override via environment variables in production)
JWT_SECRET = os.environ.get("MICROGRID_JWT_SECRET", "microgrid-dev-jwt-secret-change-me")
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_HOURS = 8

INTEGRITY_SECRET = os.environ.get("MICROGRID_INTEGRITY_SECRET", "microgrid-sha256-integrity-key")

# Physical sensor validation limits
SENSOR_LIMITS = {
    "solar": {"min": 0.0, "max": 15.0, "unit": "kW"},
    "battery": {"min": 0.0, "max": 100.0, "unit": "%"},
    "load": {"min": 0.0, "max": 15.0, "unit": "kW"},
}

# Maximum allowed age (seconds) for live MQTT reading timestamps (replay protection)
MAX_READING_AGE_SECONDS = int(os.environ.get("MAX_READING_AGE_SECONDS", "300"))

# Flask server settings
FLASK_HOST = "0.0.0.0"
FLASK_PORT = int(os.environ.get("PORT", os.environ.get("FLASK_PORT", "5000")))


def get_configured_users() -> list[tuple[str, str, str]]:
    """Return RBAC accounts configured via environment variables (never hardcoded)."""
    role_env_map = (
        ("MICROGRID_ADMIN_USERNAME", "MICROGRID_ADMIN_PASSWORD", "admin"),
        ("MICROGRID_OPERATOR_USERNAME", "MICROGRID_OPERATOR_PASSWORD", "operator"),
        ("MICROGRID_VIEWER_USERNAME", "MICROGRID_VIEWER_PASSWORD", "viewer"),
    )
    users: list[tuple[str, str, str]] = []
    for user_key, pass_key, role in role_env_map:
        username = os.environ.get(user_key, "").strip()
        password = os.environ.get(pass_key, "")
        if username and password:
            users.append((username, password, role))
    return users


DEFAULT_USERS = get_configured_users()