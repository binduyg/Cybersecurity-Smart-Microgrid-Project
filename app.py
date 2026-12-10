"""Flask backend, Mosquitto MQTT subscriber, cybersecurity pipeline, and SSE live stream."""

from datetime import datetime, timezone
import json
import os
import queue
import threading
import time
from typing import Any

from flask import Flask, Response, g, jsonify, render_template, request, stream_with_context
import paho.mqtt.client as mqtt

import config
from controller import MicrogridSmartController
import database
import report_generator
import secure_publisher
import security
import train_model


class EventBroadcaster:
    """Thread-safe Server-Sent Events (SSE) broadcaster for live dashboard updates."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._clients: list[queue.Queue] = []

    def subscribe(self) -> queue.Queue:
        q: queue.Queue = queue.Queue(maxsize=100)
        with self._lock:
            self._clients.append(q)
        return q

    def unsubscribe(self, q: queue.Queue) -> None:
        with self._lock:
            if q in self._clients:
                self._clients.remove(q)

    def publish(self, event_name: str, data: dict[str, Any]) -> None:
        payload = f"event: {event_name}\ndata: {json.dumps(data)}\n\n"
        with self._lock:
            dead_clients = []
            for q in self._clients:
                try:
                    q.put_nowait(payload)
                except queue.Full:
                    dead_clients.append(q)
            for dead in dead_clients:
                self._clients.remove(dead)


class MicrogridBackendState:
    """Holds ML model, MQTT subscriber status, and optional built-in MQTT simulator."""

    def __init__(self) -> None:
        self.broadcaster = EventBroadcaster()
        self.model_bundle: dict[str, Any] = {}
        self.ml_metrics: dict[str, Any] = {}
        self.controller = MicrogridSmartController()
        self.mqtt_client: mqtt.Client | None = None
        self.mqtt_connected = False
        self.mqtt_last_error: str | None = None
        self.mqtt_last_message_at: str | None = None
        self._sim_thread: threading.Thread | None = None
        self._sim_stop_event = threading.Event()
        self._sim_running = False
        self._sim_battery = 62.0
        self._last_valid_payload: dict[str, Any] | None = None
        self._process_lock = threading.Lock()

    def broadcast_security_log(self, log_row: dict[str, Any]) -> None:
        self.broadcaster.publish("alert", log_row)

    def _run_controller_step(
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
        """Evaluate Smart Controller decision, store in SQLite, and broadcast over SSE."""
        decision = self.controller.evaluate_reading(
            reading_id=reading_id,
            status=status,
            solar=solar,
            battery=battery,
            load=load,
            timestamp=timestamp,
            source=source,
        )
        action_row = database.insert_controller_action(**decision)
        self.broadcaster.publish("controller", action_row)
        return action_row

    def process_incoming_payload(self, raw_payload: bytes | str | dict[str, Any], source: str = "mqtt") -> dict[str, Any]:
        """Run SHA-256 verification, data validation, Isolation Forest ML, and SQLite logging."""
        with self._process_lock:
            now_iso = datetime.now(timezone.utc).isoformat()

            # 1. Decode JSON payload if needed
            if isinstance(raw_payload, (bytes, bytearray)):
                try:
                    payload = json.loads(raw_payload.decode("utf-8"))
                except Exception as exc:
                    log_row = database.insert_security_log(
                        event_type="MALFORMED_PAYLOAD",
                        severity="MEDIUM",
                        source=source,
                        message="Rejected non-JSON MQTT payload",
                        details=str(exc),
                        timestamp=now_iso,
                    )
                    self.broadcaster.publish("alert", log_row)
                    ctrl_row = self._run_controller_step(
                        reading_id=None,
                        status="MALFORMED_PAYLOAD",
                        solar=None,
                        battery=None,
                        load=None,
                        timestamp=now_iso,
                        source=source,
                    )
                    return {"status": "MALFORMED_PAYLOAD", "alert": log_row, "controller_action": ctrl_row}
            elif isinstance(raw_payload, str):
                try:
                    payload = json.loads(raw_payload)
                except Exception as exc:
                    log_row = database.insert_security_log(
                        event_type="MALFORMED_PAYLOAD",
                        severity="MEDIUM",
                        source=source,
                        message="Rejected invalid JSON string payload",
                        details=str(exc),
                        timestamp=now_iso,
                    )
                    self.broadcaster.publish("alert", log_row)
                    ctrl_row = self._run_controller_step(
                        reading_id=None,
                        status="MALFORMED_PAYLOAD",
                        solar=None,
                        battery=None,
                        load=None,
                        timestamp=now_iso,
                        source=source,
                    )
                    return {"status": "MALFORMED_PAYLOAD", "alert": log_row, "controller_action": ctrl_row}
            else:
                payload = raw_payload

            if not isinstance(payload, dict):
                log_row = database.insert_security_log(
                    event_type="MALFORMED_PAYLOAD",
                    severity="MEDIUM",
                    source=source,
                    message="Rejected payload: expected a JSON object",
                    details=f"Got {type(payload).__name__}",
                    timestamp=now_iso,
                )
                self.broadcaster.publish("alert", log_row)
                ctrl_row = self._run_controller_step(
                    reading_id=None,
                    status="MALFORMED_PAYLOAD",
                    solar=None,
                    battery=None,
                    load=None,
                    timestamp=now_iso,
                    source=source,
                )
                return {"status": "MALFORMED_PAYLOAD", "alert": log_row, "controller_action": ctrl_row}

            ts_value = str(payload.get("timestamp") or now_iso)
            received_hash = payload.get("sha256")
            raw_solar = _safe_float(payload.get("solar"))
            raw_battery = _safe_float(payload.get("battery"))
            raw_load = _safe_float(payload.get("load"))
            raw_net = round(raw_solar - raw_load, 2) if (raw_solar is not None and raw_load is not None) else None

            # 2. SHA-256 Integrity Check
            hash_ok, hash_reason, rx_hash, expected_hash = security.verify_reading_hash(payload)
            if not hash_ok:
                reading_row = database.insert_reading(
                    timestamp=ts_value,
                    solar=raw_solar,
                    battery=raw_battery,
                    load=raw_load,
                    net_power=raw_net,
                    payload_hash=str(received_hash) if received_hash else None,
                    integrity_valid=False,
                    validation_valid=False,
                    ml_prediction=None,
                    ml_score=None,
                    status="HASH_TAMPERED",
                    source=source,
                )
                details = f"Reason: {hash_reason} | Received={rx_hash} | Expected={expected_hash}"
                log_row = database.insert_security_log(
                    event_type="HASH_TAMPERING",
                    severity="CRITICAL",
                    source=source,
                    message=f"SHA-256 integrity check failed: {hash_reason}",
                    details=details,
                    timestamp=ts_value,
                )
                self.broadcaster.publish("reading", reading_row)
                self.broadcaster.publish("alert", log_row)
                ctrl_row = self._run_controller_step(
                    reading_id=reading_row["id"],
                    status="HASH_TAMPERED",
                    solar=raw_solar,
                    battery=raw_battery,
                    load=raw_load,
                    timestamp=ts_value,
                    source=source,
                )
                return {"status": "HASH_TAMPERED", "reading": reading_row, "alert": log_row, "controller_action": ctrl_row}

            # 3. Replay & Timestamp Freshness Check (stale, future, or duplicate signed packet)
            is_replay, replay_reason, replay_ts = security.check_replay_attack(payload)
            if is_replay:
                reading_row = database.insert_reading(
                    timestamp=replay_ts or ts_value,
                    solar=raw_solar,
                    battery=raw_battery,
                    load=raw_load,
                    net_power=raw_net,
                    payload_hash=str(received_hash),
                    integrity_valid=True,
                    validation_valid=False,
                    ml_prediction=None,
                    ml_score=None,
                    status="REPLAY_ATTACK",
                    source=source,
                )
                log_row = database.insert_security_log(
                    event_type="REPLAY_ATTACK",
                    severity="HIGH",
                    source=source,
                    message=f"Replay attack blocked: {replay_reason}",
                    details=f"Received timestamp={ts_value}, sha256={received_hash}",
                    timestamp=replay_ts or ts_value,
                )
                self.broadcaster.publish("reading", reading_row)
                self.broadcaster.publish("alert", log_row)
                ctrl_row = self._run_controller_step(
                    reading_id=reading_row["id"],
                    status="REPLAY_ATTACK",
                    solar=raw_solar,
                    battery=raw_battery,
                    load=raw_load,
                    timestamp=replay_ts or ts_value,
                    source=source,
                )
                return {"status": "REPLAY_ATTACK", "reading": reading_row, "alert": log_row, "controller_action": ctrl_row}

            # 4. Data Validation (types, required keys, physical bounds)
            valid_ok, val_errors, cleaned = security.validate_reading_payload(payload)
            if not valid_ok or cleaned is None:
                reading_row = database.insert_reading(
                    timestamp=ts_value,
                    solar=raw_solar,
                    battery=raw_battery,
                    load=raw_load,
                    net_power=raw_net,
                    payload_hash=str(received_hash),
                    integrity_valid=True,
                    validation_valid=False,
                    ml_prediction=None,
                    ml_score=None,
                    status="INVALID_DATA",
                    source=source,
                )
                log_row = database.insert_security_log(
                    event_type="FDI_VALIDATION_FAILED",
                    severity="HIGH",
                    source=source,
                    message="False Data Injection / validation check blocked sensor reading",
                    details="; ".join(val_errors),
                    timestamp=ts_value,
                )
                self.broadcaster.publish("reading", reading_row)
                self.broadcaster.publish("alert", log_row)
                ctrl_row = self._run_controller_step(
                    reading_id=reading_row["id"],
                    status="INVALID_DATA",
                    solar=raw_solar,
                    battery=raw_battery,
                    load=raw_load,
                    timestamp=ts_value,
                    source=source,
                )
                return {"status": "INVALID_DATA", "reading": reading_row, "alert": log_row, "controller_action": ctrl_row}

            # 5. Isolation Forest ML Anomaly Detection
            prediction, score = train_model.predict_anomaly(
                self.model_bundle,
                cleaned["solar"],
                cleaned["battery"],
                cleaned["load"],
                cleaned["timestamp"],
            )
            status = "NORMAL" if prediction == 1 else "ML_ANOMALY"
            if status == "NORMAL":
                self._last_valid_payload = dict(payload)

            reading_row = database.insert_reading(
                timestamp=cleaned["timestamp"],
                solar=cleaned["solar"],
                battery=cleaned["battery"],
                load=cleaned["load"],
                net_power=cleaned["net_power"],
                payload_hash=str(received_hash),
                integrity_valid=True,
                validation_valid=True,
                ml_prediction=prediction,
                ml_score=score,
                status=status,
                source=source,
            )
            self.broadcaster.publish("reading", reading_row)

            alert_row = None
            if prediction == -1:
                alert_row = database.insert_security_log(
                    event_type="ML_ANOMALY",
                    severity="HIGH",
                    source=source,
                    message=(
                        f"Isolation Forest flagged anomalous microgrid state "
                        f"(Solar={cleaned['solar']} kW, Battery={cleaned['battery']}%, Load={cleaned['load']} kW)"
                    ),
                    details=f"ML score={score} (negative score indicates anomaly), reading_id={reading_row['id']}",
                    timestamp=cleaned["timestamp"],
                )
                self.broadcaster.publish("alert", alert_row)

            ctrl_row = self._run_controller_step(
                reading_id=reading_row["id"],
                status=status,
                solar=cleaned["solar"],
                battery=cleaned["battery"],
                load=cleaned["load"],
                timestamp=cleaned["timestamp"],
                source=source,
            )
            return {"status": status, "reading": reading_row, "alert": alert_row, "controller_action": ctrl_row}

    def start_mqtt_subscriber(self) -> None:
        """Connect to the Mosquitto broker and subscribe to microgrid telemetry."""
        if self.mqtt_client is not None:
            return

        client = mqtt.Client(
            mqtt.CallbackAPIVersion.VERSION2,
            client_id=f"MicrogridFlaskSubscriber_{os.getpid()}",
        )

        def on_connect(c, userdata, flags, reason_code, properties):
            if reason_code == 0:
                self.mqtt_connected = True
                self.mqtt_last_error = None
                c.subscribe(config.MQTT_TOPIC, qos=1)
            else:
                self.mqtt_connected = False
                self.mqtt_last_error = f"MQTT connect failed with code {reason_code}"

        def on_disconnect(c, userdata, flags, reason_code, properties):
            self.mqtt_connected = False

        def on_message(c, userdata, msg):
            self.mqtt_last_message_at = datetime.now(timezone.utc).isoformat()
            self.process_incoming_payload(msg.payload, source=f"mqtt:{msg.topic}")

        client.on_connect = on_connect
        client.on_disconnect = on_disconnect
        client.on_message = on_message
        client.reconnect_delay_set(min_delay=1, max_delay=15)

        try:
            client.connect_async(config.MQTT_BROKER_HOST, config.MQTT_BROKER_PORT, config.MQTT_KEEPALIVE)
            client.loop_start()
            self.mqtt_client = client
        except Exception as exc:
            self.mqtt_connected = False
            self.mqtt_last_error = str(exc)

    def stop_mqtt_subscriber(self) -> None:
        if self.mqtt_client is not None:
            try:
                self.mqtt_client.loop_stop()
                self.mqtt_client.disconnect()
            except Exception:
                pass
            self.mqtt_client = None
            self.mqtt_connected = False

    def start_auto_simulator(self, interval: float = 4.0) -> bool:
        """Start background simulated MQTT sensor publishing if not already running."""
        if self._sim_running:
            return True

        self._sim_stop_event.clear()

        def _loop():
            self._sim_running = True
            while not self._sim_stop_event.is_set():
                try:
                    payload, next_bat = secure_publisher.build_simulated_payload(
                        "normal",
                        self._sim_battery,
                        dt_hours=1.0 / 120.0,
                    )
                    self._sim_battery = next_bat
                    secure_publisher.publish_payload_once(payload, client_id="MicrogridAutoSimulator")
                except Exception as exc:
                    self.mqtt_last_error = f"Auto-simulator error: {exc}"
                self._sim_stop_event.wait(interval)
            self._sim_running = False

        self._sim_thread = threading.Thread(target=_loop, daemon=True, name="AutoMqttSimulator")
        self._sim_thread.start()
        return True

    def stop_auto_simulator(self) -> bool:
        if not self._sim_running:
            return False
        self._sim_stop_event.set()
        if self._sim_thread is not None:
            self._sim_thread.join(timeout=2.0)
        self._sim_running = False
        return True


def _safe_float(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    try:
        return round(float(val), 2)
    except (TypeError, ValueError):
        return None


def create_app(*, start_mqtt: bool = True, start_auto_sim: bool = True) -> Flask:
    """Application factory initializing DB, ML model, MQTT subscriber, and Flask routes."""
    app = Flask(
        __name__,
        template_folder=str(config.TEMPLATES_DIR),
        static_folder=str(config.STATIC_DIR),
    )

    database.init_db()
    state = MicrogridBackendState()
    state.model_bundle = train_model.ensure_model_exists()
    state.ml_metrics = train_model.evaluate_saved_model(state.model_bundle)
    security.set_security_event_hook(state.broadcast_security_log)
    app.extensions["microgrid_state"] = state

    if start_mqtt:
        state.start_mqtt_subscriber()
        if start_auto_sim:
            state.start_auto_simulator(interval=4.0)

    @app.route("/")
    def index():
        return render_template("index.html")

    @app.route("/api/health")
    def health():
        return jsonify(
            {
                "status": "ok",
                "mqtt_connected": state.mqtt_connected,
                "mqtt_broker": f"{config.MQTT_BROKER_HOST}:{config.MQTT_BROKER_PORT}",
                "mqtt_topic": config.MQTT_TOPIC,
                "mqtt_last_error": state.mqtt_last_error,
                "mqtt_last_message_at": state.mqtt_last_message_at,
                "auto_simulator_running": state._sim_running,
                "ml_model_loaded": bool(state.model_bundle.get("pipeline")),
                "ml_trained_at": state.model_bundle.get("trained_at"),
            }
        )

    @app.route("/api/auth/login", methods=["POST"])
    def login():
        body = request.get_json(silent=True) or {}
        username = str(body.get("username", "")).strip()
        password = str(body.get("password", ""))
        if not username or not password:
            return jsonify({"error": "Username and password are required."}), 400

        user = security.authenticate_user(username, password)
        if not user:
            log_row = database.insert_security_log(
                event_type="AUTH_FAILURE",
                severity="MEDIUM",
                source=f"login:{username or 'blank'}",
                message=f"Failed login attempt for username '{username}'",
                details=f"Remote={request.remote_addr}",
            )
            state.broadcaster.publish("alert", log_row)
            return jsonify({"error": "Invalid username or password."}), 401

        token = security.create_access_token(user)
        log_row = database.insert_security_log(
            event_type="AUTH_SUCCESS",
            severity="INFO",
            source=f"user:{user['username']}",
            message=f"User '{user['username']}' logged in (role={user['role']})",
            details=f"Remote={request.remote_addr}",
        )
        state.broadcaster.publish("alert", log_row)
        return jsonify({"token": token, "user": user})

    @app.route("/api/auth/me")
    @security.require_roles("admin", "operator", "viewer")
    def auth_me():
        return jsonify({"user": g.current_user})

    @app.route("/api/dashboard/summary")
    @security.require_roles("admin", "operator", "viewer")
    def dashboard_summary():
        summary = database.get_dashboard_summary()
        summary["mqtt_status"] = {
            "connected": state.mqtt_connected,
            "broker": f"{config.MQTT_BROKER_HOST}:{config.MQTT_BROKER_PORT}",
            "topic": config.MQTT_TOPIC,
            "last_error": state.mqtt_last_error,
            "last_message_at": state.mqtt_last_message_at,
            "auto_simulator_running": state._sim_running,
        }
        summary["ml_info"] = {
            "loaded": bool(state.model_bundle.get("pipeline")),
            "trained_at": state.model_bundle.get("trained_at"),
            "train_rows": state.model_bundle.get("train_rows"),
            "metrics": state.ml_metrics,
        }
        summary["controller_status"] = state.controller.get_status()
        return jsonify(summary)

    @app.route("/api/ml/metrics")
    @security.require_roles("admin", "operator", "viewer")
    def get_ml_metrics():
        return jsonify(state.ml_metrics)

    @app.route("/api/controller/status")
    @security.require_roles("admin", "operator", "viewer")
    def get_controller_status():
        limit = request.args.get("limit", default=20, type=int)
        return jsonify(
            {
                "status": state.controller.get_status(),
                "actions": database.get_controller_actions(limit=limit),
            }
        )

    @app.route("/api/controller/mode", methods=["POST"])
    @security.require_roles("admin", "operator")
    def set_controller_mode():
        body = request.get_json(silent=True) or {}
        mode = str(body.get("mode", "")).strip().upper()
        try:
            decision = state.controller.set_mode(mode, g.current_user["username"])
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        action_row = database.insert_controller_action(**decision)
        log_row = database.insert_security_log(
            event_type="CONTROLLER_MODE_CHANGE",
            severity="INFO",
            source=f"user:{g.current_user['username']}",
            message=f"Controller mode switched to {mode} by '{g.current_user['username']}'",
            details=decision["reason"],
        )
        state.broadcaster.publish("controller", action_row)
        state.broadcaster.publish("alert", log_row)
        return jsonify({"status": state.controller.get_status(), "action": action_row})

    @app.route("/api/readings")
    @security.require_roles("admin", "operator", "viewer")
    def get_readings():
        limit = request.args.get("limit", default=40, type=int)
        return jsonify({"readings": database.get_recent_readings(limit=limit)})

    @app.route("/api/alerts/recent")
    @security.require_roles("admin", "operator", "viewer")
    def get_recent_alerts():
        limit = request.args.get("limit", default=20, type=int)
        logs = database.get_security_logs(limit=limit)
        return jsonify({"alerts": logs})

    @app.route("/api/security-logs")
    @security.require_roles("admin", "operator")
    def get_security_logs():
        limit = request.args.get("limit", default=100, type=int)
        severity = request.args.get("severity")
        event_type = request.args.get("event_type")
        unack = request.args.get("unacknowledged", "false").lower() == "true"
        logs = database.get_security_logs(
            limit=limit,
            severity=severity,
            event_type=event_type,
            unacknowledged_only=unack,
        )
        return jsonify({"logs": logs})

    @app.route("/api/security-logs/<int:log_id>/acknowledge", methods=["POST"])
    @security.require_roles("admin", "operator")
    def acknowledge_log(log_id: int):
        updated = database.acknowledge_security_log(log_id, g.current_user["username"])
        if not updated:
            return jsonify({"error": "Security log entry not found."}), 404
        state.broadcaster.publish("alert_ack", updated)
        return jsonify({"log": updated})

    @app.route("/api/reports/alert-pdf", methods=["GET"])
    @security.require_roles("admin", "operator", "viewer")
    def download_alert_report_pdf():
        summary = database.get_dashboard_summary()
        all_logs = database.get_security_logs(limit=100)
        attack_alerts = [row for row in all_logs if row.get("event_type") != "AUTH_SUCCESS"]
        attack_readings = database.get_attack_readings(limit=30)
        generated_by = f"{g.current_user['username']} ({g.current_user['role']})"
        pdf_bytes = report_generator.build_alert_report_pdf(
            summary=summary,
            alerts=attack_alerts,
            attack_readings=attack_readings,
            generated_by=generated_by,
        )
        return Response(
            pdf_bytes,
            mimetype="application/pdf",
            headers={
                "Content-Disposition": 'attachment; filename="alert_report.pdf"',
                "Cache-Control": "no-store",
            },
        )

    @app.route("/api/simulate/<mode>", methods=["POST"])
    @security.require_roles("admin")
    def simulate_event(mode: str):
        if mode not in ("normal", "fdi", "hash_tamper", "ml_anomaly", "replay", "replay_duplicate"):
            return jsonify({"error": f"Unknown simulation mode '{mode}'."}), 400

        if mode == "replay_duplicate":
            if state._last_valid_payload is not None:
                payload = dict(state._last_valid_payload)
            else:
                seed_payload, next_bat = secure_publisher.build_simulated_payload("normal", state._sim_battery)
                state._sim_battery = next_bat
                state.process_incoming_payload(seed_payload, source="direct-sim:seed")
                payload = dict(seed_payload)
        else:
            payload, next_bat = secure_publisher.build_simulated_payload(mode, state._sim_battery)
            if mode == "normal":
                state._sim_battery = next_bat

        # Publish through Mosquitto so the simulation executes the real MQTT pipeline
        try:
            secure_publisher.publish_payload_once(payload, client_id=f"MicrogridDemo_{mode}")
            via = "mqtt"
        except Exception as exc:
            # Fallback if broker is temporarily unavailable
            result = state.process_incoming_payload(payload, source=f"direct-sim:{mode}")
            return jsonify(
                {
                    "message": f"Published '{mode}' directly (Mosquitto unreachable: {exc})",
                    "via": "direct_fallback",
                    "payload": payload,
                    "result": result,
                }
            )

        return jsonify(
            {
                "message": f"Published simulated '{mode}' packet via Mosquitto ({config.MQTT_TOPIC}).",
                "via": via,
                "payload": payload,
            }
        )

    @app.route("/api/users", methods=["GET"])
    @security.require_roles("admin")
    def get_users():
        return jsonify({"users": database.list_users()})

    @app.route("/api/users", methods=["POST"])
    @security.require_roles("admin")
    def add_user():
        body = request.get_json(silent=True) or {}
        username = str(body.get("username", "")).strip()
        password = str(body.get("password", ""))
        role = str(body.get("role", "viewer")).strip().lower()
        try:
            user = database.create_user(username, password, role)
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400

        log_row = database.insert_security_log(
            event_type="USER_MANAGEMENT",
            severity="INFO",
            source=f"user:{g.current_user['username']}",
            message=f"Admin '{g.current_user['username']}' created user '{user['username']}' (role={user['role']})",
            details=f"user_id={user['id']}",
        )
        state.broadcaster.publish("alert", log_row)
        return jsonify({"user": user}), 201

    @app.route("/api/users/<int:user_id>", methods=["PATCH"])
    @security.require_roles("admin")
    def modify_user(user_id: int):
        body = request.get_json(silent=True) or {}
        role = body.get("role")
        password = body.get("password")
        try:
            updated = database.update_user(
                user_id,
                role=str(role) if role is not None else None,
                password=str(password) if password is not None else None,
            )
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if updated is None:
            return jsonify({"error": "User not found."}), 404

        log_row = database.insert_security_log(
            event_type="USER_MANAGEMENT",
            severity="INFO",
            source=f"user:{g.current_user['username']}",
            message=f"Admin '{g.current_user['username']}' updated user '{updated['username']}' (role={updated['role']})",
            details=f"user_id={updated['id']}",
        )
        state.broadcaster.publish("alert", log_row)
        return jsonify({"user": updated})

    @app.route("/api/users/<int:user_id>", methods=["DELETE"])
    @security.require_roles("admin")
    def remove_user(user_id: int):
        target = database.get_user_by_id(user_id)
        if target is None:
            return jsonify({"error": "User not found."}), 404
        try:
            deleted = database.delete_user(user_id, g.current_user["username"])
        except ValueError as exc:
            return jsonify({"error": str(exc)}), 400
        if not deleted:
            return jsonify({"error": "User not found."}), 404

        log_row = database.insert_security_log(
            event_type="USER_MANAGEMENT",
            severity="INFO",
            source=f"user:{g.current_user['username']}",
            message=f"Admin '{g.current_user['username']}' deleted user '{target['username']}' (role={target['role']})",
            details=f"user_id={user_id}",
        )
        state.broadcaster.publish("alert", log_row)
        return jsonify({"deleted": True, "id": user_id})

    @app.route("/api/simulator/auto", methods=["POST"])
    @security.require_roles("admin")
    def toggle_auto_simulator():
        body = request.get_json(silent=True) or {}
        action = body.get("action")
        if action == "start" or (action is None and not state._sim_running):
            state.start_auto_simulator(interval=4.0)
            running = True
        else:
            state.stop_auto_simulator()
            running = False
        return jsonify({"auto_simulator_running": running})

    @app.route("/api/stream")
    @security.require_roles("admin", "operator", "viewer")
    def event_stream():
        client_queue = state.broadcaster.subscribe()

        def generate():
            try:
                yield f"event: connected\ndata: {json.dumps({'user': g.current_user['username']})}\n\n"
                while True:
                    try:
                        msg = client_queue.get(timeout=15)
                        yield msg
                    except queue.Empty:
                        yield ": keepalive\n\n"
            finally:
                state.broadcaster.unsubscribe(client_queue)

        return Response(
            stream_with_context(generate()),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    return app

if os.environ.get("MICROGRID_SKIP_AUTOINIT", "").lower() in ("1", "true", "yes"):
    app = None
else:
    app = create_app(start_mqtt=True, start_auto_sim=True)

if __name__ == "__main__":
    flask_app = app or create_app(start_mqtt=True, start_auto_sim=True)
    print(f"Starting Microgrid Security Dashboard at http://{config.FLASK_HOST}:{config.FLASK_PORT}")
    flask_app.run(host=config.FLASK_HOST, port=config.FLASK_PORT, debug=False, use_reloader=False, threaded=True)
