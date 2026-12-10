```mermaid
flowchart TD
    A[MQTT Broker] -->|Microgrid readings| P1

    P1[1.0 Data Collection] -->|Incoming data| P2
    P2[2.0 Data Validation] -->|Valid data| P3
    P2 -->|Invalid data| P6

    P3[3.0 Integrity Verification] -->|Verified data| P4
    P3 -->|Integrity failure| P6

    P4[4.0 ML Anomaly Detection] -->|Normal or anomalous result| P5

    P5[5.0 Security Alerts and Smart Control] -->|Status and alerts| U[Admin / Operator / Viewer]

    P6[6.0 Event Logging] --> D[(SQLite Database)]
    P5 -->|Control and security records| D
    D -->|Historical records| P5
```
