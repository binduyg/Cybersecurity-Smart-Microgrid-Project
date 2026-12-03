"""Central configuration for the Microgrid Security & Monitoring application."""

from pathlib import Path
import os

BASE_DIR = Path(__file__).resolve().parent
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
# Admin account is created only when credentials are configured
# through environment variables.
if os.environ.get("MICROGRID_ADMIN_USERNAME") and os.environ.get("MICROGRID_ADMIN_PASSWORD"):
    DEFAULT_USERS = [
        (
            os.environ["MICROGRID_ADMIN_USERNAME"],
            os.environ["MICROGRID_ADMIN_PASSWORD"],
            "admin",
        ),
    ]
else:
    DEFAULT_USERS = []