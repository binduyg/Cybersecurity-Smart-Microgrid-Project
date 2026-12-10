
# UML SEQUENCE DIAGRAM

## Cybersecurity-Enabled Smart Controller for Grid-Connected Microgrid

```mermaid
sequenceDiagram
    participant DS as Data Source
    participant MQTT as MQTT Broker
    participant BE as Flask Backend
    participant DV as Data Validation
    participant SEC as Security Module
    participant ML as Isolation Forest ML
    participant DB as SQLite Database
    participant UI as Web Dashboard

    DS->>MQTT: Publish microgrid readings
    MQTT->>BE: Forward incoming data
    BE->>DV: Validate received data

    alt Data is invalid
        DV-->>BE: Reject or flag data
        BE->>DB: Record validation event
        BE->>UI: Display security alert
    else Data is valid
        DV-->>BE: Validation successful
        BE->>SEC: Verify data integrity

        alt Integrity verification fails
            SEC-->>BE: Integrity failure
            BE->>DB: Record integrity event
            BE->>UI: Display integrity alert
        else Integrity verified
            SEC-->>BE: Integrity verified
            BE->>ML: Analyse microgrid features
            ML-->>BE: Return prediction
            BE->>DB: Store relevant results
            BE->>UI: Update dashboard and alerts
        end
    end
```

## Description

The sequence diagram represents the interaction between the microgrid data source, MQTT broker, Flask backend, validation module, security module, Machine Learning model, SQLite database and web dashboard.

It illustrates how incoming data is received, validated, checked for integrity, analysed for anomalies and presented to users.
