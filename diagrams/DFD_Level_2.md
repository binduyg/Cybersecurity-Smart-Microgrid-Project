```mermaid
flowchart TD
    A[Incoming Microgrid Data] --> B[2.1 Receive Data]
    B --> C[2.2 Check Data Format]
    C --> D{Valid Format?}

    D -->|No| E[Reject Invalid Data]
    D -->|Yes| F[2.3 Check Parameter Ranges]

    F --> G{Within Allowed Ranges?}
    G -->|No| E
    G -->|Yes| H[2.4 Check Timestamp Freshness]

    H --> I{Timestamp Valid?}
    I -->|No| E
    I -->|Yes| J[2.5 Verify SHA-256 Integrity]

    J --> K{Integrity Verified?}
    K -->|No| L[Generate Integrity Alert]
    K -->|Yes| M[2.6 Send Data to ML Model]

    M --> N[2.7 Isolation Forest Prediction]
    N --> O{Anomaly Detected?}

    O -->|Yes| P[Generate Security Alert]
    O -->|No| Q[Mark as Normal]

    E --> R[(SQLite Event Records)]
    L --> R
    P --> R
    Q --> R
```