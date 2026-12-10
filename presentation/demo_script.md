# Project Demonstration Script

## 1. Introduction

Our project is titled Cybersecurity-Enabled Smart Controller for Grid-Connected Microgrid.

It demonstrates how cybersecurity techniques and machine learning can help identify suspicious activities in microgrid monitoring data.

## 2. System Architecture

The system uses the following components:

- Data Source / Simulator
- MQTT Broker
- Flask Backend
- Security Modules
- Isolation Forest ML Model
- SQLite Database
- Web Dashboard

## 3. Data Collection

The microgrid data is received through MQTT communication and processed by the Flask backend.

## 4. Data Validation

The system checks incoming data for valid formats, permitted ranges, and timestamp freshness.

## 5. Data Integrity Verification

SHA-256 hashing is used to verify whether the received data matches the expected integrity value.

## 6. Machine Learning Detection

The Isolation Forest model analyzes incoming data and identifies patterns that may be abnormal.

## 7. Security Alerts

When suspicious activity is detected, the system displays relevant security information on the dashboard and records events.

## 8. User Authentication

The system provides three user roles:

- Admin
- Operator
- Viewer

Each role has different access permissions.

## 9. Live Application

Demonstrate the deployed application:

https://cybersecurity-smart-microgrid.onrender.com

Show the dashboard, available monitoring information, and security features.

## 10. Conclusion

The project demonstrates a software-based approach to improving microgrid cybersecurity through validation, integrity verification, machine learning, and access control.

**Note:** Demonstrate only features that are currently working in the application.