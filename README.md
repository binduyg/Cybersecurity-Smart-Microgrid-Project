# Microgrid Cyber-Physical Security Dashboard

A full-stack simulated microgrid monitoring and cybersecurity application built with **Python Flask**, **Mosquitto MQTT**, **SQLite**, **Scikit-Learn Isolation Forest**, and an **HTML/CSS/JavaScript** dashboard.

> Your original `simulator.py` and `mqtt_publisher.py` files were left untouched.

## Quick Start

1. Make sure the **Mosquitto Broker** Windows service is running (`localhost:1883`).
2. Activate your virtual environment and start the Flask server:
   ```powershell
   cd "C:\Users\ANJALI AG\Microgrid_Project"
   .\venv\Scripts\Activate.ps1
   python app.py
   ```
   *(On startup, `app.py` automatically ensures the synthetic dataset, Isolation Forest ML model, and SQLite database exist, connects to Mosquitto, and starts publishing simulated normal telemetry every 4 seconds.)*
3. Open **http://127.0.0.1:5000** in your browser.
4. *(Optional)* To run the standalone MQTT simulator in a second terminal:
   ```powershell
   python secure_publisher.py
   ```

## Demo RBAC Accounts

| Username | Password | Role | Permissions |
|---|---|---|---|
| `admin` | `Admin@123` | `admin` | Full dashboard, forensic logs, acknowledge alerts, Smart Controller mode control, run attack simulations, toggle auto-telemetry |
| `operator` | `Operator@123` | `operator` | Dashboard, forensic security logs, acknowledge alerts, Smart Controller mode / Safe Hold reset (simulations blocked by RBAC) |
| `viewer` | `Viewer@123` | `viewer` | Read-only dashboard, charts, Smart Controller status & recent alert feed (mode changes, log filtering, ack & simulations blocked) |

## Files Created

- `config.py` — Central settings, file paths, MQTT config, physical sensor bounds, replay window, and security keys.
- `generate_dataset.py` — Generates realistic solar, battery, and load CSV datasets (`data/microgrid_dataset.csv` and `data/microgrid_test_anomalies.csv`).
- `train_model.py` — Trains and evaluates the `IsolationForest` model (`models/isolation_forest.joblib`).
- `database.py` — Manages SQLite tables (`users`, `readings`, `security_logs`, `controller_actions`) in `data/microgrid.db`.
- `security.py` — Implements SHA-256 integrity hashing/verification, input validation + replay checks, JWT tokens, and RBAC decorators.
- `controller.py` — Rule-based Smart Controller for battery dispatch, grid import/export, and `SAFE_HOLD` cyber-quarantine.
- `secure_publisher.py` — Simulated MQTT publisher supporting `normal`, `fdi`, `hash_tamper`, `ml_anomaly`, and `replay` modes.
- `app.py` — Flask API server, Mosquitto MQTT subscriber, real-time SSE event stream, Smart Controller, and security pipeline.
- `templates/index.html`, `static/css/style.css`, `static/js/app.js` — Responsive web dashboard.
- `test_system.py` — Automated unit and end-to-end integration test suite (`python test_system.py`).
