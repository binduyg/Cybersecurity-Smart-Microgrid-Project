"""Smart Controller for a Grid-Connected Microgrid with cyber-resilient fail-safe logic.

Decides battery charge/discharge dispatch and utility grid import/export power
when telemetry is verified as NORMAL, and switches to SAFE_HOLD quarantine mode
whenever SHA-256 verification, data validation, or Isolation Forest detects a threat.
"""

from datetime import datetime, timezone
import threading
from typing import Any


VALID_MANUAL_MODES = ("AUTO_GRID", "ISLANDED")


class MicrogridSmartController:
    """Thread-safe rule-based Smart Controller for grid-connected microgrid operation."""

    BATTERY_MIN_SOC = 20.0
    BATTERY_MAX_SOC = 95.0
    BATTERY_MAX_CHARGE_KW = 4.0
    BATTERY_MAX_DISCHARGE_KW = 4.0

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.mode = "AUTO_GRID"  # AUTO_GRID | ISLANDED | SAFE_HOLD
        self.quarantined = False
        self.last_reason = "Controller initialized in grid-connected automatic mode."
        self.last_decision: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "reading_status": "INIT",
            "controller_mode": self.mode,
            "battery_action": "STANDBY",
            "battery_power_kw": 0.0,
            "grid_action": "BALANCED",
            "grid_exchange_kw": 0.0,
            "quarantined": False,
            "reason": self.last_reason,
            "triggered_by": "system",
        }

    def get_status(self) -> dict[str, Any]:
        """Return a snapshot of the current Smart Controller state."""
        with self._lock:
            return {
                "mode": self.mode,
                "quarantined": self.quarantined,
                "reason": self.last_reason,
                "last_decision": dict(self.last_decision),
            }

    def set_mode(self, new_mode: str, username: str) -> dict[str, Any]:
        """Manually switch controller mode (AUTO_GRID or ISLANDED) and clear SAFE_HOLD."""
        normalized = new_mode.strip().upper()
        if normalized not in VALID_MANUAL_MODES:
            raise ValueError(f"Invalid controller mode '{new_mode}'. Allowed: {', '.join(VALID_MANUAL_MODES)}")

        with self._lock:
            previous_mode = self.mode
            self.mode = normalized
            self.quarantined = False
            self.last_reason = (
                f"Operator/Admin '{username}' set mode to {normalized} "
                f"(previous={previous_mode})."
            )
            decision = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "reading_id": None,
                "reading_status": "MANUAL_OVERRIDE",
                "controller_mode": self.mode,
                "battery_action": "STANDBY",
                "battery_power_kw": 0.0,
                "grid_action": "ISLANDED" if self.mode == "ISLANDED" else "BALANCED",
                "grid_exchange_kw": 0.0,
                "quarantined": False,
                "reason": self.last_reason,
                "triggered_by": f"user:{username}",
            }
            self.last_decision = decision
            return dict(decision)

    def evaluate_reading(
        self,
        *,
        reading_id: int | None,
        status: str,
        solar: float | None,
        battery: float | None,
        load: float | None,
        timestamp: str,
        source: str,
    ) -> dict[str, Any]:
        """Compute Smart Controller dispatch decision for an incoming telemetry packet."""
        with self._lock:
            # 1. Cyber Fail-Safe: never act on tampered, invalid, or ML-anomalous readings
            if status != "NORMAL":
                self.mode = "SAFE_HOLD"
                self.quarantined = True
                self.last_reason = (
                    f"Quarantined untrusted reading ({status} from {source}); "
                    "holding battery & isolating grid dispatch until cleared."
                )
                decision = {
                    "timestamp": timestamp,
                    "reading_id": reading_id,
                    "reading_status": status,
                    "controller_mode": self.mode,
                    "battery_action": "HOLD",
                    "battery_power_kw": 0.0,
                    "grid_action": "ISOLATED_SAFE",
                    "grid_exchange_kw": 0.0,
                    "quarantined": True,
                    "reason": self.last_reason,
                    "triggered_by": source,
                }
                self.last_decision = decision
                return dict(decision)

            # 2. If SAFE_HOLD is latched from an earlier attack, keep holding until operator clears it
            if self.mode == "SAFE_HOLD":
                self.last_reason = (
                    "SAFE_HOLD remains latched after prior cyber alert; "
                    "valid reading logged while waiting for Operator/Admin reset."
                )
                decision = {
                    "timestamp": timestamp,
                    "reading_id": reading_id,
                    "reading_status": status,
                    "controller_mode": self.mode,
                    "battery_action": "HOLD",
                    "battery_power_kw": 0.0,
                    "grid_action": "ISOLATED_SAFE",
                    "grid_exchange_kw": 0.0,
                    "quarantined": False,
                    "reason": self.last_reason,
                    "triggered_by": source,
                }
                self.last_decision = decision
                return dict(decision)

            # 3. Normal verified reading: calculate battery charge/discharge & grid import/export
            solar_val = float(solar or 0.0)
            battery_val = float(battery or 0.0)
            load_val = float(load or 0.0)
            net_power = round(solar_val - load_val, 2)

            battery_action = "STANDBY"
            battery_power_kw = 0.0
            grid_action = "ISLANDED" if self.mode == "ISLANDED" else "BALANCED"
            grid_exchange_kw = 0.0

            if net_power > 0.05:
                # Solar > Load: charge battery first, export remaining surplus to grid
                if battery_val < self.BATTERY_MAX_SOC:
                    battery_action = "CHARGING"
                    battery_power_kw = round(min(net_power, self.BATTERY_MAX_CHARGE_KW), 2)
                    remaining_surplus = round(net_power - battery_power_kw, 2)
                else:
                    battery_action = "FULL_STANDBY"
                    remaining_surplus = net_power

                if self.mode == "AUTO_GRID":
                    if remaining_surplus > 0.05:
                        grid_action = "EXPORTING"
                        grid_exchange_kw = round(-remaining_surplus, 2)
                    else:
                        grid_action = "BALANCED"
                else:
                    grid_action = "ISLANDED_CURTAILED" if remaining_surplus > 0.05 else "ISLANDED"

                reason = (
                    f"Solar ({solar_val:.2f} kW) > Load ({load_val:.2f} kW): "
                    f"battery {battery_action.lower()} {battery_power_kw:.2f} kW, "
                    f"grid {grid_action.lower()} ({abs(grid_exchange_kw):.2f} kW)."
                )

            elif net_power < -0.05:
                # Solar < Load: discharge battery first, import remaining deficit from grid
                deficit = round(abs(net_power), 2)
                if battery_val > self.BATTERY_MIN_SOC:
                    battery_action = "DISCHARGING"
                    battery_power_kw = round(min(deficit, self.BATTERY_MAX_DISCHARGE_KW), 2)
                    unmet_load = round(deficit - battery_power_kw, 2)
                else:
                    battery_action = "LOW_SOC_HOLD"
                    unmet_load = deficit

                if self.mode == "AUTO_GRID":
                    if unmet_load > 0.05:
                        grid_action = "IMPORTING"
                        grid_exchange_kw = round(unmet_load, 2)
                    else:
                        grid_action = "BALANCED"
                else:
                    grid_action = "ISLANDED_LOAD_SHED" if unmet_load > 0.05 else "ISLANDED"

                reason = (
                    f"Solar ({solar_val:.2f} kW) < Load ({load_val:.2f} kW): "
                    f"battery {battery_action.lower()} {battery_power_kw:.2f} kW, "
                    f"grid {grid_action.lower()} ({abs(grid_exchange_kw):.2f} kW)."
                )

            else:
                reason = f"Generation matches load ({solar_val:.2f} kW); battery standby."

            self.quarantined = False
            self.last_reason = reason
            decision = {
                "timestamp": timestamp,
                "reading_id": reading_id,
                "reading_status": status,
                "controller_mode": self.mode,
                "battery_action": battery_action,
                "battery_power_kw": battery_power_kw,
                "grid_action": grid_action,
                "grid_exchange_kw": grid_exchange_kw,
                "quarantined": False,
                "reason": reason,
                "triggered_by": source,
            }
            self.last_decision = decision
            return dict(decision)
