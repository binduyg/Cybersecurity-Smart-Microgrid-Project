flowchart TD
    A[Microgrid Data Source / Simulator] -->|Microgrid Data| S((Cybersecurity-Enabled Smart Microgrid Controller))

    S -->|Monitoring Information| U[Administrator / Operator / Viewer]

    U -->|Login and Requests| S

    S -->|Security Alerts| U