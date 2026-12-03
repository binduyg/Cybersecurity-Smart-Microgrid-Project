"""Simulated secure microgrid MQTT sensor publisher.

Publishes realistic solar, battery, and load readings with timestamps and
SHA-256 integrity digests to the local Mosquitto broker, and provides helper
functions to simulate FDI, hash tampering, and ML anomaly payloads.
"""

import argparse
from datetime import datetime, timedelta, timezone
import json
import time
import numpy as np
import paho.mqtt.client as mqtt

import config
from generate_dataset import simulate_normal_step
import security

_rng = np.random.default_rng()


def build_simulated_payload(mode: str = "normal", battery_soc: float = 62.0) -> tuple[dict, float]:
    """Build an MQTT payload for normal telemetry or a simulated cyberattack."""
    # Use local timezone-aware timestamp so the ML hour matches the local solar/load curve
    now = datetime.now().astimezone()
    ts = now.isoformat()
    sim_hour = now.hour + now.minute / 60.0 + now.second / 3600.0

    solar, next_battery, load = simulate_normal_step(sim_hour, battery_soc, _rng)

    if mode == "normal":
        payload = {
            "timestamp": ts,
            "solar": solar,
            "battery": next_battery,
            "load": load,
            "device_id": "MicrogridSimulator-01",
        }
        payload["sha256"] = security.compute_reading_hash(solar, next_battery, load, ts)
        return payload, next_battery

    if mode == "hash_tamper":
        original_hash = security.compute_reading_hash(solar, next_battery, load, ts)
        # Simulate an attacker altering solar in transit without having the integrity secret
        tampered_solar = round(min(14.9, solar + 4.75), 2)
        payload = {
            "timestamp": ts,
            "solar": tampered_solar,
            "battery": next_battery,
            "load": load,
            "device_id": "MicrogridSimulator-01",
            "sha256": original_hash,
        }
        return payload, next_battery

    if mode == "fdi":
        # Out-of-range False Data Injection with a valid hash to test validation layer
        fdi_solar = 42.5
        fdi_battery = 138.0
        fdi_load = -3.5
        payload = {
            "timestamp": ts,
            "solar": fdi_solar,
            "battery": fdi_battery,
            "load": fdi_load,
            "device_id": "MicrogridSimulator-01",
            "sha256": security.compute_reading_hash(fdi_solar, fdi_battery, fdi_load, ts),
        }
        return payload, battery_soc

    if mode == "ml_anomaly":
        # Within physical limits (0..15 kW, 0..100%) and valid hash,
        # but highly abnormal combination caught by Isolation Forest
        anom_solar = 14.8
        anom_battery = 4.5
        anom_load = 14.9
        payload = {
            "timestamp": ts,
            "solar": anom_solar,
            "battery": anom_battery,
            "load": anom_load,
            "device_id": "MicrogridSimulator-01",
            "sha256": security.compute_reading_hash(anom_solar, anom_battery, anom_load, ts),
        }
        return payload, battery_soc

    if mode == "replay":
        # Valid ranges and valid SHA-256, but timestamp is 1 hour old (replay attack)
        stale_ts = (now - timedelta(hours=1)).isoformat()
        payload = {
            "timestamp": stale_ts,
            "solar": solar,
            "battery": next_battery,
            "load": load,
            "device_id": "MicrogridSimulator-01",
            "sha256": security.compute_reading_hash(solar, next_battery, load, stale_ts),
        }
        return payload, battery_soc

    raise ValueError(f"Unsupported simulation mode: {mode}")


def publish_payload_once(payload: dict, client_id: str = "MicrogridSecurePublisherOnce") -> None:
    """Connect to Mosquitto, publish a single JSON payload, and disconnect cleanly."""
    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=client_id)
    client.connect(config.MQTT_BROKER_HOST, config.MQTT_BROKER_PORT, config.MQTT_KEEPALIVE)
    client.loop_start()
    try:
        info = client.publish(config.MQTT_TOPIC, json.dumps(payload), qos=1)
        info.wait_for_publish(timeout=5.0)
    finally:
        client.loop_stop()
        client.disconnect()


def run_publisher_loop(interval: float = 3.0, mode: str = "normal", once: bool = False) -> None:
    """Continuously publish simulated microgrid readings to Mosquitto."""
    battery_soc = 62.0
    if once:
        payload, _ = build_simulated_payload(mode=mode, battery_soc=battery_soc)
        publish_payload_once(payload)
        print(f"Published ({mode}): {payload}")
        return

    client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="MicrogridSecurePublisher")
    client.connect(config.MQTT_BROKER_HOST, config.MQTT_BROKER_PORT, config.MQTT_KEEPALIVE)
    client.loop_start()
    print(f"Publishing {mode} microgrid telemetry to {config.MQTT_BROKER_HOST}:{config.MQTT_BROKER_PORT} [{config.MQTT_TOPIC}] every {interval}s...")

    try:
        while True:
            payload, battery_soc = build_simulated_payload(mode=mode, battery_soc=battery_soc)
            client.publish(config.MQTT_TOPIC, json.dumps(payload), qos=1)
            print("Published:", payload)
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\nPublisher stopped by user.")
    finally:
        client.loop_stop()
        client.disconnect()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Simulated Secure Microgrid MQTT Publisher")
    parser.add_argument("--interval", type=float, default=3.0, help="Seconds between readings")
    parser.add_argument(
        "--mode",
        choices=["normal", "fdi", "hash_tamper", "ml_anomaly", "replay"],
        default="normal",
        help="Payload mode to publish",
    )
    parser.add_argument("--once", action="store_true", help="Publish one message and exit")
    args = parser.parse_args()
    run_publisher_loop(interval=args.interval, mode=args.mode, once=args.once)
