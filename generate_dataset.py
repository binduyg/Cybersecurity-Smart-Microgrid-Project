"""Synthetic microgrid dataset generator.

Creates realistic time-series readings for solar generation (kW),
battery state of charge (%), and load demand (kW), plus a labeled
test dataset containing normal and anomalous samples for ML evaluation.
"""

from datetime import datetime, timedelta, timezone
import math
import numpy as np
import pandas as pd

import config


def simulate_normal_step(hour: float, battery_soc: float, rng: np.random.Generator) -> tuple[float, float, float]:
    """Simulate one 15-minute microgrid reading for a given hour of day."""
    # Solar generation: smooth bell curve between 06:00 and 18:00, peaking near 12:00
    if 6.0 <= hour <= 18.0:
        day_angle = ((hour - 6.0) / 12.0) * math.pi
        clear_sky_solar = 9.5 * (math.sin(day_angle) ** 1.3)
        cloud_factor = rng.normal(1.0, 0.08)
        solar = float(np.clip(clear_sky_solar * cloud_factor, 0.0, 11.2))
    else:
        solar = 0.0

    # Load demand: morning bump (~8:00), evening peak (~19:00), quiet overnight
    night_base = 1.8
    morning_peak = 3.2 * math.exp(-((hour - 8.5) ** 2) / 5.0)
    evening_peak = 5.0 * math.exp(-((hour - 19.2) ** 2) / 6.5)
    midday_activity = 1.4 * math.exp(-((hour - 13.5) ** 2) / 10.0)
    load = float(np.clip(night_base + morning_peak + evening_peak + midday_activity + rng.normal(0.0, 0.35), 0.8, 9.2))

    # Battery dynamics: charges when solar > load, discharges when load > solar (dt = 0.25 hr)
    net_power = solar - load
    soc_delta = net_power * 0.25 * 2.4
    next_battery = float(np.clip(battery_soc + soc_delta + rng.normal(0.0, 0.3), 18.0, 96.0))

    return round(solar, 2), round(next_battery, 2), round(load, 2)


def generate_normal_dataset(num_samples: int = 2880, seed: int = 42) -> pd.DataFrame:
    """Generate a synthetic normal microgrid dataset (default: 30 days at 15-min steps)."""
    rng = np.random.default_rng(seed)
    start_time = datetime(2026, 1, 1, 0, 0, 0, tzinfo=timezone.utc)

    rows = []
    battery_soc = 60.0
    for i in range(num_samples):
        ts = start_time + timedelta(minutes=15 * i)
        hour = ts.hour + ts.minute / 60.0
        solar, battery_soc, load = simulate_normal_step(hour, battery_soc, rng)
        rows.append(
            {
                "timestamp": ts.isoformat(),
                "hour": round(hour, 2),
                "solar": solar,
                "battery": battery_soc,
                "load": load,
                "net_power": round(solar - load, 2),
                "label": 1,  # 1 = normal
            }
        )

    return pd.DataFrame(rows)


def generate_evaluation_dataset(num_normal: int = 300, num_anomalies: int = 60, seed: int = 99) -> pd.DataFrame:
    """Generate a labeled test dataset mixing normal readings and simulated FDI/cyber anomalies."""
    rng = np.random.default_rng(seed)
    start_time = datetime(2026, 2, 1, 0, 0, 0, tzinfo=timezone.utc)

    rows = []
    battery_soc = 58.0
    for i in range(num_normal):
        ts = start_time + timedelta(minutes=15 * i)
        hour = ts.hour + ts.minute / 60.0
        solar, battery_soc, load = simulate_normal_step(hour, battery_soc, rng)
        rows.append(
            {
                "timestamp": ts.isoformat(),
                "hour": round(hour, 2),
                "solar": solar,
                "battery": battery_soc,
                "load": load,
                "net_power": round(solar - load, 2),
                "label": 1,
                "anomaly_type": "normal",
            }
        )

    # Anomalous patterns that stay within basic numeric limits (0..15 kW, 0..100%)
    # so they demonstrate what Isolation Forest catches beyond basic range checks.
    anomaly_scenarios = [
        # Nighttime high solar spoofing (e.g., 01:00 - 04:00)
        lambda: (round(float(rng.uniform(0.0, 4.5)), 2), round(float(rng.uniform(7.5, 14.5)), 2), round(float(rng.uniform(35.0, 80.0)), 2), round(float(rng.uniform(1.0, 3.0)), 2), "night_solar_spoof"),
        # Sudden extreme load surge + battery depletion
        lambda: (round(float(rng.uniform(0.0, 23.75)), 2), round(float(rng.uniform(0.0, 2.0)), 2), round(float(rng.uniform(2.0, 12.0)), 2), round(float(rng.uniform(12.5, 14.9)), 2), "extreme_load_spike"),
        # Simultaneous max solar + max load + near-empty battery
        lambda: (round(float(rng.uniform(0.0, 23.75)), 2), round(float(rng.uniform(13.0, 14.9)), 2), round(float(rng.uniform(1.0, 10.0)), 2), round(float(rng.uniform(13.0, 14.9)), 2), "fdi_sensor_override"),
        # Zero solar at midday peak with suspicious flat load & 100% battery lock
        lambda: (round(float(rng.uniform(10.5, 14.0)), 2), 0.0, 99.8, round(float(rng.uniform(12.0, 14.8)), 2), "midday_dropout_overload"),
    ]

    for i in range(num_anomalies):
        scenario = anomaly_scenarios[i % len(anomaly_scenarios)]
        hour, solar, battery, load, anomaly_type = scenario()
        ts = datetime(2026, 2, 10, int(hour), int((hour % 1) * 60), 0, tzinfo=timezone.utc)
        rows.append(
            {
                "timestamp": ts.isoformat(),
                "hour": round(hour, 2),
                "solar": solar,
                "battery": battery,
                "load": load,
                "net_power": round(solar - load, 2),
                "label": -1,  # -1 = anomaly
                "anomaly_type": anomaly_type,
            }
        )

    return pd.DataFrame(rows)


def ensure_datasets_exist(force: bool = False) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Create dataset CSV files if they do not exist (or if force=True)."""
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)

    if force or not config.DATASET_PATH.exists():
        train_df = generate_normal_dataset()
        train_df.to_csv(config.DATASET_PATH, index=False)
    else:
        train_df = pd.read_csv(config.DATASET_PATH)

    if force or not config.TEST_ANOMALIES_PATH.exists():
        test_df = generate_evaluation_dataset()
        test_df.to_csv(config.TEST_ANOMALIES_PATH, index=False)
    else:
        test_df = pd.read_csv(config.TEST_ANOMALIES_PATH)

    return train_df, test_df


if __name__ == "__main__":
    train_df, test_df = ensure_datasets_exist(force=True)
    print(f"Generated training dataset: {config.DATASET_PATH} ({len(train_df)} rows)")
    print(f"Generated evaluation dataset: {config.TEST_ANOMALIES_PATH} ({len(test_df)} rows)")
    print(train_df[["solar", "battery", "load", "net_power"]].describe().round(2))
