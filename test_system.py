"""Comprehensive unit and end-to-end integration test suite for the Microgrid Security platform."""

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import urllib.error
import urllib.request

import numpy as np
import pandas as pd
from werkzeug.serving import make_server

os.environ["MICROGRID_SKIP_AUTOINIT"] = "1"
os.environ.setdefault("MICROGRID_ADMIN_USERNAME", "test_admin")
os.environ.setdefault("MICROGRID_ADMIN_PASSWORD", "TestAdmin#2026")
os.environ.setdefault("MICROGRID_OPERATOR_USERNAME", "test_operator")
os.environ.setdefault("MICROGRID_OPERATOR_PASSWORD", "TestOperator#2026")
os.environ.setdefault("MICROGRID_VIEWER_USERNAME", "test_viewer")
os.environ.setdefault("MICROGRID_VIEWER_PASSWORD", "TestViewer#2026")

import app as app_module
import config
from controller import MicrogridSmartController
import database
import generate_dataset
import train_model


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

    d_surplus = ctrl.evaluate_reading(
        reading_id=1,
        status="NORMAL",
        solar=9.5,
        battery=60.0,
        load=3.0,
        timestamp="2026-12-04T10:30:00+05:30",
        source="unit_test",
    )
    assert d_surplus["controller_mode"] == "AUTO_GRID"
    assert d_surplus["battery_action"] == "CHARGING" and d_surplus["battery_power_kw"] == 4.0
    assert d_surplus["grid_action"] == "EXPORTING" and d_surplus["grid_exchange_kw"] == -2.5

    d_deficit = ctrl.evaluate_reading(
        reading_id=2,
        status="NORMAL",
        solar=1.0,
        battery=60.0,
        load=7.0,
        timestamp="2026-12-04T20:00:00+05:30",
        source="unit_test",
    )
    assert d_deficit["battery_action"] == "DISCHARGING" and d_deficit["battery_power_kw"] == 4.0
    assert d_deficit["grid_action"] == "IMPORTING" and d_deficit["grid_exchange_kw"] == 2.0

    for attack_status in ("HASH_TAMPERED", "REPLAY_ATTACK", "INVALID_DATA", "ML_ANOMALY"):
        d_attack = ctrl.evaluate_reading(
            reading_id=3,
            status=attack_status,
            solar=12.0,
            battery=60.0,
            load=2.0,
            timestamp="2026-12-04T20:01:00+05:30",
            source="unit_test",
        )
        assert d_attack["controller_mode"] == "SAFE_HOLD"
        assert d_attack["quarantined"] is True
        assert d_attack["battery_action"] == "HOLD"
        assert d_attack["grid_action"] == "ISOLATED_SAFE"

    print("[PASS] 0. Smart Controller dispatch & SAFE_HOLD quarantine unit checks passed")


def test_ml_24h_stability_and_anomalies() -> None:
    """Verify 24-hour normal stability and reliable detection of genuine anomalies."""
    bundle = train_model.ensure_model_exists()
    rng = np.random.default_rng(2026)

    total = 0
    normal_ok = 0
    for hr in range(24):
        bat = float(rng.uniform(25.0, 85.0))
        for step in range(20):
            s, bat, l = generate_dataset.simulate_normal_step(hr + step * 0.02, bat, rng, dt_hours=1.0 / 120.0)
            ts = datetime(2026, 12, 4, hr, (step * 3) % 60, 0, tzinfo=timezone.utc).isoformat()
            pred, _ = train_model.predict_anomaly(bundle, s, bat, l, ts)
            total += 1
            if pred == 1:
                normal_ok += 1

    normal_rate = (normal_ok / total) * 100.0
    assert normal_rate >= 97.0, f"Too many false positives on 24h normal data: {normal_ok}/{total} ({normal_rate:.2f}%)"

    test_df = pd.read_csv(config.TEST_ANOMALIES_PATH)
    anom_df = test_df[test_df["label"] == -1]
    preds = bundle["pipeline"].predict(train_model.build_feature_dataframe(anom_df))
    recall = (preds == -1).mean() * 100.0
    assert recall >= 95.0, f"Anomaly recall too low: {recall:.2f}%"
    print(f"[PASS] 1. ML 24h normal stability ({normal_ok}/{total} = {normal_rate:.2f}%) & anomaly recall ({recall:.2f}%) verified")


def run_tests() -> None:
    test_smart_controller_rules()
    test_ml_24h_stability_and_anomalies()

    orig_db_path = config.DB_PATH
    orig_topic = config.MQTT_TOPIC
    with tempfile.TemporaryDirectory() as tmpdir:
        config.DB_PATH = Path(tmpdir) / "test_microgrid.db"
        config.MQTT_TOPIC = f"microgrid/test_{os.getpid()}"

        flask_app = app_module.create_app(start_mqtt=True, start_auto_sim=False)
        server = make_server("127.0.0.1", 5055, flask_app, threaded=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        base = "http://127.0.0.1:5055"
        try:
            # Health & MQTT connectivity
            health = {}
            for _ in range(25):
                _, health = _http_json(f"{base}/api/health")
                if health.get("mqtt_connected"):
                    break
                time.sleep(0.2)

            assert health.get("status") == "ok", f"Health failed: {health}"
            assert health.get("ml_model_loaded") is True, "ML model not loaded"
            assert health.get("mqtt_connected") is True, f"MQTT not connected: {health}"
            print("[PASS] 2. Health check: Flask + ML model + Mosquitto MQTT connected")

            # Verify dashboard static assets & no hardcoded passwords in HTML
            s_html, html = _http_text(f"{base}/")
            s_css, _ = _http_text(f"{base}/static/css/style.css")
            s_js, _ = _http_text(f"{base}/static/js/app.js")
            assert s_html == 200 and "GridShield" in html
            assert s_css == 200 and s_js == 200
            for forbidden in ("Admin@123", "Operator@123", "Viewer@123", "demo-fill"):
                assert forbidden not in html, f"Hardcoded credential artifact '{forbidden}' found in HTML!"
            print("[PASS] 3. Dashboard HTML/CSS/JS served cleanly with zero hardcoded credentials")

            # Verify JWT authentication for all 3 roles + credential sync for existing records
            bad_code, _ = _http_json(
                f"{base}/api/auth/login",
                method="POST",
                body={"username": os.environ["MICROGRID_ADMIN_USERNAME"], "password": "wrong"},
            )
            assert bad_code == 401

            tokens = {}
            for uname, pwd, role in config.get_configured_users():
                code, res = _http_json(
                    f"{base}/api/auth/login",
                    method="POST",
                    body={"username": uname, "password": pwd},
                )
                assert code == 200 and "token" in res, f"Login failed for {uname} ({role}): {res}"
                tokens[res["user"]["role"]] = res["token"]
            assert set(tokens.keys()) == {"admin", "operator", "viewer"}

            # Test credential update sync on existing DB record
            orig_op_pwd = os.environ["MICROGRID_OPERATOR_PASSWORD"]
            os.environ["MICROGRID_OPERATOR_PASSWORD"] = "UpdatedOp#2026"
            database.init_db()
            old_code, _ = _http_json(
                f"{base}/api/auth/login",
                method="POST",
                body={"username": os.environ["MICROGRID_OPERATOR_USERNAME"], "password": orig_op_pwd},
            )
            new_code, new_op_res = _http_json(
                f"{base}/api/auth/login",
                method="POST",
                body={"username": os.environ["MICROGRID_OPERATOR_USERNAME"], "password": "UpdatedOp#2026"},
            )
            assert old_code == 401 and new_code == 200
            tokens["operator"] = new_op_res["token"]
            os.environ["MICROGRID_OPERATOR_PASSWORD"] = orig_op_pwd
            print("[PASS] 4. All 3 role logins & existing-user credential sync verified")

            # Verify strict RBAC enforcement (403 on unauthorized requests)
            assert _http_json(f"{base}/api/security-logs", token=tokens["viewer"])[0] == 403
            assert _http_json(f"{base}/api/simulate/normal", method="POST", token=tokens["viewer"])[0] == 403
            assert _http_json(f"{base}/api/controller/mode", method="POST", body={"mode": "ISLANDED"}, token=tokens["viewer"])[0] == 403
            assert _http_json(f"{base}/api/users", token=tokens["viewer"])[0] == 403
            assert _http_json(f"{base}/api/simulate/fdi", method="POST", token=tokens["operator"])[0] == 403
            assert _http_json(f"{base}/api/users", token=tokens["operator"])[0] == 403
            assert _http_json(f"{base}/api/security-logs", token=tokens["operator"])[0] == 200
            assert _http_json(f"{base}/api/alerts/recent", token=tokens["viewer"])[0] == 200
            print("[PASS] 5. Strict backend RBAC (HTTP 403) verified across Admin, Operator, Viewer")

            # Verify Admin-only User Management CRUD
            c_code, c_res = _http_json(
                f"{base}/api/users",
                method="POST",
                body={"username": "temp_viewer", "password": "TempUser#2026", "role": "viewer"},
                token=tokens["admin"],
            )
            assert c_code == 201 and c_res["user"]["role"] == "viewer"
            uid = c_res["user"]["id"]
            l_code, l_res = _http_json(f"{base}/api/users", token=tokens["admin"])
            assert l_code == 200 and any(u["username"] == "temp_viewer" for u in l_res["users"])
            tv_code, _ = _http_json(
                f"{base}/api/auth/login",
                method="POST",
                body={"username": "temp_viewer", "password": "TempUser#2026"},
            )
            assert tv_code == 200
            u_code, u_res = _http_json(
                f"{base}/api/users/{uid}",
                method="PATCH",
                body={"role": "operator"},
                token=tokens["admin"],
            )
            assert u_code == 200 and u_res["user"]["role"] == "operator"
            d_code, _ = _http_json(f"{base}/api/users/{uid}", method="DELETE", token=tokens["admin"])
            assert d_code == 200
            print("[PASS] 6. Admin User Management CRUD verified")

            # Verify live SSE stream receives initial connected event and live reading
            sse_events = []
            sse_stop = threading.Event()

            def _read_sse():
                req = urllib.request.Request(f"{base}/api/stream?token={tokens['viewer']}")
                with urllib.request.urlopen(req, timeout=10) as resp:
                    while not sse_stop.is_set():
                        line = resp.readline().decode("utf-8", errors="ignore")
                        if not line:
                            break
                        sse_events.append(line.strip())
                        if any(l.startswith("event: reading") for l in sse_events):
                            break

            sse_thread = threading.Thread(target=_read_sse, daemon=True)
            sse_thread.start()
            time.sleep(0.3)

            # Verify end-to-end Mosquitto MQTT flow for Normal, FDI, Hash Tamper, ML Anomaly, Stale Replay, and Duplicate Replay
            for mode in ("normal", "fdi", "hash_tamper", "ml_anomaly", "replay", "replay_duplicate"):
                code, sim_res = _http_json(
                    f"{base}/api/simulate/{mode}",
                    method="POST",
                    token=tokens["admin"],
                )
                assert code == 200 and sim_res.get("via") == "mqtt", f"Simulate {mode} failed: {sim_res}"
                time.sleep(0.15)

            sse_thread.join(timeout=3.0)
            sse_stop.set()
            assert any("event: connected" in line for line in sse_events), f"SSE missing connected: {sse_events}"
            assert any("event: reading" in line for line in sse_events), f"SSE missing live reading: {sse_events}"
            print("[PASS] 7. Live SSE stream verified")

            expected_statuses = {"NORMAL", "INVALID_DATA", "HASH_TAMPERED", "ML_ANOMALY", "REPLAY_ATTACK"}
            found_statuses = set()
            readings = []
            for _ in range(30):
                _, r_res = _http_json(f"{base}/api/readings?limit=25", token=tokens["admin"])
                readings = r_res.get("readings", [])
                found_statuses = {r["status"] for r in readings}
                if len(readings) >= 6 and expected_statuses.issubset(found_statuses):
                    break
                time.sleep(0.2)

            assert expected_statuses.issubset(found_statuses), (
                f"Missing expected statuses. Found={found_statuses}, Readings={readings}"
            )
            replay_count = sum(1 for r in readings if r["status"] == "REPLAY_ATTACK")
            assert replay_count >= 2, f"Expected both stale and duplicate replay detections, got {replay_count}"
            print("[PASS] 8. End-to-end MQTT pipeline verified (Normal, FDI, Hash Tamper, ML Anomaly, Stale & Duplicate Replay)")

            # Verify Smart Controller entered SAFE_HOLD and Operator can reset it
            code_ctrl, ctrl_res = _http_json(f"{base}/api/controller/status?limit=20", token=tokens["viewer"])
            assert code_ctrl == 200
            assert ctrl_res["status"]["mode"] == "SAFE_HOLD"
            assert ctrl_res["status"]["quarantined"] is True

            code_o_ctrl, o_ctrl_res = _http_json(
                f"{base}/api/controller/mode",
                method="POST",
                body={"mode": "AUTO_GRID"},
                token=tokens["operator"],
            )
            assert code_o_ctrl == 200 and o_ctrl_res["status"]["mode"] == "AUTO_GRID"
            assert o_ctrl_res["status"]["quarantined"] is False
            print("[PASS] 9. Smart Controller SAFE_HOLD quarantine & Operator reset verified")

            # Verify distinct security logs (REPLAY_ATTACK separate from FDI) & acknowledgement
            code, logs_res = _http_json(f"{base}/api/security-logs?limit=50", token=tokens["operator"])
            assert code == 200
            logs = logs_res.get("logs", [])
            event_types = {l["event_type"] for l in logs}
            for expected_evt in (
                "FDI_VALIDATION_FAILED",
                "REPLAY_ATTACK",
                "HASH_TAMPERING",
                "ML_ANOMALY",
                "RBAC_DENIED",
                "AUTH_FAILURE",
                "CONTROLLER_MODE_CHANGE",
                "USER_MANAGEMENT",
            ):
                assert expected_evt in event_types, f"Missing security log {expected_evt}; got {event_types}"

            open_alert = next(l for l in logs if l["acknowledged"] == 0)
            ack_code, ack_res = _http_json(
                f"{base}/api/security-logs/{open_alert['id']}/acknowledge",
                method="POST",
                token=tokens["operator"],
            )
            assert ack_code == 200 and ack_res["log"]["acknowledged"] == 1
            print("[PASS] 10. Distinct security log events & Operator acknowledgement verified")

            # Verify summary & ML metrics
            _, summary = _http_json(f"{base}/api/dashboard/summary", token=tokens["viewer"])
            stats = summary["reading_stats"]
            assert stats["normal"] >= 1 and stats["invalid"] >= 1 and stats["tampered"] >= 1
            assert stats["anomalies"] >= 1 and stats["replay"] >= 2
            code_ml, ml_res = _http_json(f"{base}/api/ml/metrics", token=tokens["viewer"])
            assert code_ml == 200 and ml_res.get("available") is True and ml_res.get("accuracy", 0) >= 95.0

            # Verify downloadable PDF Alert Report
            pdf_req = urllib.request.Request(
                f"{base}/api/reports/alert-pdf",
                headers={"Authorization": f"Bearer {tokens['viewer']}"},
            )
            with urllib.request.urlopen(pdf_req, timeout=10) as pdf_resp:
                pdf_bytes = pdf_resp.read()
                assert pdf_resp.status == 200
                assert "application/pdf" in pdf_resp.headers.get("Content-Type", "")
                assert pdf_bytes.startswith(b"%PDF-1.4") and b"Alert Report" in pdf_bytes
            print(f"[PASS] 11. Summary, ML metrics & PDF Alert Report ({len(pdf_bytes)} bytes) verified: stats={stats}, ml_accuracy={ml_res['accuracy']}%")

        finally:
            state = flask_app.extensions["microgrid_state"]
            state.stop_auto_simulator()
            state.stop_mqtt_subscriber()
            server.shutdown()
            config.DB_PATH = orig_db_path
            config.MQTT_TOPIC = orig_topic


if __name__ == "__main__":
    run_tests()
    print("\nALL END-TO-END INTEGRATION TESTS PASSED!")
