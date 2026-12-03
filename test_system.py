"""End-to-end integration test suite for the Microgrid Security application."""

import json
from pathlib import Path
import tempfile
import threading
import time
import urllib.error
import urllib.request
from werkzeug.serving import make_server

import config
from controller import MicrogridSmartController
import database


def _http_json(url: str, method: str = "GET", body: dict | None = None, token: str | None = None) -> tuple[int, dict]:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _http_text(url: str) -> tuple[int, str]:
    with urllib.request.urlopen(url, timeout=10) as resp:
        return resp.status, resp.read().decode("utf-8")


def test_smart_controller_rules() -> None:
    """Verify deterministic battery dispatch, grid import/export, and SAFE_HOLD rules."""
    ctrl = MicrogridSmartController()

    # Solar > Load: battery charges (up to 4 kW) and exports remaining surplus
    d_surplus = ctrl.evaluate_reading(
        reading_id=1,
        status="NORMAL",
        solar=9.5,
        battery=60.0,
        load=3.0,
        timestamp="2026-12-03T10:30:00+05:30",
        source="unit_test",
    )
    assert d_surplus["controller_mode"] == "AUTO_GRID"
    assert d_surplus["battery_action"] == "CHARGING" and d_surplus["battery_power_kw"] == 4.0
    assert d_surplus["grid_action"] == "EXPORTING" and d_surplus["grid_exchange_kw"] == -2.5

    # Solar < Load: battery discharges (up to 4 kW) and imports remaining deficit
    d_deficit = ctrl.evaluate_reading(
        reading_id=2,
        status="NORMAL",
        solar=1.0,
        battery=60.0,
        load=7.0,
        timestamp="2026-12-03T20:00:00+05:30",
        source="unit_test",
    )
    assert d_deficit["battery_action"] == "DISCHARGING" and d_deficit["battery_power_kw"] == 4.0
    assert d_deficit["grid_action"] == "IMPORTING" and d_deficit["grid_exchange_kw"] == 2.0

    # Cyberattack triggers SAFE_HOLD & quarantine
    d_attack = ctrl.evaluate_reading(
        reading_id=3,
        status="HASH_TAMPERED",
        solar=12.0,
        battery=60.0,
        load=2.0,
        timestamp="2026-12-03T20:01:00+05:30",
        source="unit_test",
    )
    assert d_attack["controller_mode"] == "SAFE_HOLD"
    assert d_attack["quarantined"] is True
    assert d_attack["battery_action"] == "HOLD"
    assert d_attack["grid_action"] == "ISOLATED_SAFE"
    print("[PASS] 0. Smart Controller dispatch & SAFE_HOLD quarantine unit checks passed")


def run_tests() -> None:
    test_smart_controller_rules()
    orig_db_path = config.DB_PATH
    with tempfile.TemporaryDirectory() as tmpdir:
        config.DB_PATH = Path(tmpdir) / "test_microgrid.db"

        import app as app_module

        flask_app = app_module.create_app(start_mqtt=True, start_auto_sim=False)
        server = make_server("127.0.0.1", 5055, flask_app, threaded=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        base = "http://127.0.0.1:5055"
        try:
            # Wait up to 5s for MQTT subscriber to connect to Mosquitto
            health = {}
            for _ in range(25):
                _, health = _http_json(f"{base}/api/health")
                if health.get("mqtt_connected"):
                    break
                time.sleep(0.2)

            assert health.get("status") == "ok", f"Health failed: {health}"
            assert health.get("ml_model_loaded") is True, "ML model not loaded"
            assert health.get("mqtt_connected") is True, f"MQTT not connected: {health}"
            print("[PASS] 1. Health check: Flask + ML model + Mosquitto MQTT connected")

            # Verify dashboard static assets load
            s_html, html = _http_text(f"{base}/")
            s_css, _ = _http_text(f"{base}/static/css/style.css")
            s_js, _ = _http_text(f"{base}/static/js/app.js")
            assert s_html == 200 and "Microgrid Security Dashboard" in html
            assert s_css == 200 and s_js == 200
            print("[PASS] 2. Dashboard HTML, CSS, and JS served cleanly")

            # Verify JWT authentication
            bad_code, _ = _http_json(
                f"{base}/api/auth/login",
                method="POST",
                body={"username": "admin", "password": "wrong"},
            )
            assert bad_code == 401

            tokens = {}
            for uname, pwd, _ in config.DEFAULT_USERS:
                code, res = _http_json(
                    f"{base}/api/auth/login",
                    method="POST",
                    body={"username": uname, "password": pwd},
                )
                assert code == 200 and "token" in res, f"Login failed for {uname}: {res}"
                tokens[res["user"]["role"]] = res["token"]
            print("[PASS] 3. JWT authentication passed (invalid rejected, 3 roles issued tokens)")

            # Verify RBAC enforcement
            code_v_logs, _ = _http_json(f"{base}/api/security-logs", token=tokens["viewer"])
            code_v_sim, _ = _http_json(f"{base}/api/simulate/normal", method="POST", token=tokens["viewer"])
            code_o_sim, _ = _http_json(f"{base}/api/simulate/fdi", method="POST", token=tokens["operator"])
            code_o_logs, _ = _http_json(f"{base}/api/security-logs", token=tokens["operator"])
            assert code_v_logs == 403 and code_v_sim == 403
            assert code_o_sim == 403 and code_o_logs == 200
            print("[PASS] 4. RBAC verified (viewer & operator blocked from privileged actions)")

            # Verify end-to-end Mosquitto MQTT flow for Normal, FDI, Hash Tamper, ML Anomaly, and Replay
            for mode in ("normal", "fdi", "hash_tamper", "ml_anomaly", "replay"):
                code, sim_res = _http_json(
                    f"{base}/api/simulate/{mode}",
                    method="POST",
                    token=tokens["admin"],
                )
                assert code == 200 and sim_res.get("via") == "mqtt", f"Simulate {mode} failed: {sim_res}"

            # Give MQTT subscriber a moment to process all 5 QoS-1 messages
            expected_statuses = {"NORMAL", "INVALID_DATA", "HASH_TAMPERED", "ML_ANOMALY"}
            found_statuses = set()
            readings = []
            for _ in range(30):
                _, r_res = _http_json(f"{base}/api/readings?limit=20", token=tokens["admin"])
                readings = r_res.get("readings", [])
                found_statuses = {r["status"] for r in readings}
                if len(readings) >= 5 and expected_statuses.issubset(found_statuses):
                    break
                time.sleep(0.2)

            assert len(readings) >= 5 and expected_statuses.issubset(found_statuses), (
                f"Missing expected statuses. Found={found_statuses}, Readings={readings}"
            )
            print("[PASS] 5. End-to-end Mosquitto -> Security Pipeline -> SQLite verified for Normal, FDI, Hash Tamper, ML Anomaly, and Replay")

            # Verify Smart Controller entered SAFE_HOLD after attacks, and Operator/Admin can reset it
            code_ctrl, ctrl_res = _http_json(f"{base}/api/controller/status?limit=20", token=tokens["viewer"])
            assert code_ctrl == 200
            assert ctrl_res["status"]["mode"] == "SAFE_HOLD", f"Expected SAFE_HOLD, got {ctrl_res['status']}"
            assert ctrl_res["status"]["quarantined"] is True
            assert len(ctrl_res["actions"]) >= 5

            code_v_ctrl, _ = _http_json(
                f"{base}/api/controller/mode",
                method="POST",
                body={"mode": "AUTO_GRID"},
                token=tokens["viewer"],
            )
            assert code_v_ctrl == 403, "Viewer should be blocked from changing controller mode"

            code_o_ctrl, o_ctrl_res = _http_json(
                f"{base}/api/controller/mode",
                method="POST",
                body={"mode": "AUTO_GRID"},
                token=tokens["operator"],
            )
            assert code_o_ctrl == 200 and o_ctrl_res["status"]["mode"] == "AUTO_GRID"
            assert o_ctrl_res["status"]["quarantined"] is False
            print("[PASS] 6. Smart Controller SAFE_HOLD quarantine, SQLite action history, and RBAC reset verified")

            # Verify security logs and acknowledgement
            code, logs_res = _http_json(f"{base}/api/security-logs?limit=25", token=tokens["operator"])
            assert code == 200
            logs = logs_res.get("logs", [])
            event_types = {l["event_type"] for l in logs}
            for expected_evt in (
                "FDI_VALIDATION_FAILED",
                "HASH_TAMPERING",
                "ML_ANOMALY",
                "RBAC_DENIED",
                "AUTH_FAILURE",
                "CONTROLLER_MODE_CHANGE",
            ):
                assert expected_evt in event_types, f"Missing expected security log {expected_evt}; got {event_types}"

            open_alert = next(l for l in logs if l["acknowledged"] == 0)
            ack_code, ack_res = _http_json(
                f"{base}/api/security-logs/{open_alert['id']}/acknowledge",
                method="POST",
                token=tokens["operator"],
            )
            assert ack_code == 200 and ack_res["log"]["acknowledged"] == 1
            print("[PASS] 7. Security alert logging and Operator acknowledgement verified")

            # Verify dashboard summary counters and ML evaluation metrics
            _, summary = _http_json(f"{base}/api/dashboard/summary", token=tokens["viewer"])
            stats = summary["reading_stats"]
            assert stats["normal"] >= 1 and stats["invalid"] >= 2 and stats["tampered"] >= 1 and stats["anomalies"] >= 1
            assert summary["controller_status"]["mode"] == "AUTO_GRID"

            code_ml, ml_res = _http_json(f"{base}/api/ml/metrics", token=tokens["viewer"])
            assert code_ml == 200 and ml_res.get("available") is True and ml_res.get("accuracy", 0) > 80
            print(f"[PASS] 8. Dashboard summary & ML metrics verified: stats={stats}, ml_accuracy={ml_res['accuracy']}%")

        finally:
            state = flask_app.extensions["microgrid_state"]
            state.stop_auto_simulator()
            state.stop_mqtt_subscriber()
            server.shutdown()
            config.DB_PATH = orig_db_path


if __name__ == "__main__":
    run_tests()
    print("\nALL END-TO-END INTEGRATION TESTS PASSED!")
