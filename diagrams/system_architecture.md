
# SYSTEM ARCHITECTURE

## Cybersecurity-Enabled Smart Controller for Grid-Connected Microgrid

```mermaid
flowchart TD
    A[Microgrid Data Source / Simulator] --> B[MQTT Broker]

    B --> C[Flask Backend]

    C --> D[Data Validation]
    D --> E[SHA-256 Integrity Verification]
    E --> F[Isolation Forest Anomaly Detection]

    F --> G[Security Alerts and Smart Controller]

    G --> H[(SQLite Database)]

    G --> I[Web Dashboard]

    J[Administrator / Operator / Viewer] --> I
    I --> J
```

## Architecture Description

1. **Data Source:** Generates or provides microgrid readings.
2. **MQTT Broker:** Handles message communication.
3. **Flask Backend:** Receives and processes incoming data.
4. **Data Validation:** Checks the format, ranges and freshness of data.
5. **Integrity Verification:** Uses SHA-256 hashing to check data integrity.
6. **Machine Learning:** Uses the Isolation Forest algorithm to identify unusual data.
7. **Security Alerts and Controller:** Processes security events and applies configured response logic.
8. **SQLite Database:** Stores relevant application records.
9. **Web Dashboard:** Displays monitoring information and security alerts to users.
