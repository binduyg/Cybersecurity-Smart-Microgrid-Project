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


def _current_local_time() -> datetime:
    """Return timezone-aware current timestamp in configured or host local timezone."""
    tz = config.get_timezone()
    if tz is not None:
        return datetime.now(tz)
    return datetime.now().astimezone()


def build_simulated_payload(
    mode: str = "normal",
    battery_soc: float = 62.0,
    dt_hours: float = 1.0 / 120.0,
) -> tuple[dict, float]:
    """Build an MQTT payload for normal telemetry or a simulated cyberattack."""
    now = _current_local_time()
    ts = now.isoformat()
    sim_hour = now.hour + now.minute / 60.0 + now.second / 3600.0

    solar, next_battery, load = simulate_normal_step(
        sim_hour,
        battery_soc,
        _rng,
        dt_hours=dt_hours,
    )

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
        # Out-of-range False Data Injection with varied invalid values & a valid hash
        fdi_solar = round(float(_rng.choice([_rng.uniform(22.0, 58.0), _rng.uniform(-12.0, -1.5)])), 2)
        fdi_battery = round(float(_rng.choice([_rng.uniform(112.0, 165.0), _rng.uniform(-25.0, -3.0)])), 2)
        fdi_load = round(float(_rng.choice([_rng.uniform(-10.0, -1.2), _rng.uniform(20.0, 48.0)])), 2)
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
        # using varied abnormal operating combinations caught by Isolation Forest
        anomaly_profiles = [
            # Simultaneous extreme solar + extreme load + depleted battery
            lambda: (
                round(float(_rng.uniform(12.8, 14.9)), 2),
                round(float(_rng.uniform(1.5, 9.5)), 2),
                round(float(_rng.uniform(12.8, 14.9)), 2),
            ),
            # Sudden extreme load surge with minimal solar & low battery
            lambda: (
                round(float(_rng.uniform(0.0, 0.8)), 2),
                round(float(_rng.uniform(1.0, 8.0)), 2),
                round(float(_rng.uniform(12.5, 14.9)), 2),
            ),
            # Maximum solar surplus with near-full battery & near-zero load
            lambda: (
                round(float(_rng.uniform(13.2, 14.9)), 2),
                round(float(_rng.uniform(97.5, 99.9)), 2),
                round(float(_rng.uniform(0.05, 0.35)), 2),
            ),
            # Heavy grid overload with erratic solar spike and critical battery
            lambda: (
                round(float(_rng.uniform(12.0, 14.5)), 2),
                round(float(_rng.uniform(2.0, 11.0)), 2),
                round(float(_rng.uniform(11.8, 14.5)), 2),
            ),
        ]
        anom_solar, anom_battery, anom_load = anomaly_profiles[int(_rng.integers(0, len(anomaly_profiles)))]()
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
