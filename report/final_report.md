# CYBERSECURITY-ENABLED SMART CONTROLLER FOR GRID-CONNECTED MICROGRID

## SOFTWARE ENGINEERING AND PROJECT MANAGEMENT
### CCA PROJECT REPORT

**Submitted by:**

1. [Team Member 1 – Name and USN]
2. [Team Member 2 – Name and USN]
3. [Team Member 3 – Name and USN]

**Department:** Computer Science and Engineering

**Institution:** [College Name]

**Submitted to:** [Faculty Name]

**Academic Year:** 2026–2027

---

# ABSTRACT

The increasing integration of renewable energy sources and Internet of Things (IoT) technologies into modern electrical grids has created a need for secure and reliable microgrid management systems.

This project presents a Cybersecurity-Enabled Smart Controller for Grid-Connected Microgrid. The proposed system focuses on monitoring microgrid parameters, validating incoming data, detecting abnormal behaviour and providing security alerts.

The system uses Python and Flask for backend processing, MQTT for communication, SQLite for data storage and Machine Learning techniques, particularly the Isolation Forest algorithm, for anomaly detection. SHA-256 hashing is used to verify data integrity. User authentication and role-based access control are also incorporated to manage access for different users.

A web-based dashboard displays microgrid information, system status and security alerts. The project aims to improve the reliability, integrity and cybersecurity of microgrid monitoring and control.

---

# 1. INTRODUCTION

## 1.1 Background

A microgrid is a small-scale electrical network that consists of distributed energy resources, energy storage systems and electrical loads. It can operate while connected to the main electricity grid or independently in islanded mode.

With the increasing use of IoT devices and communication networks, microgrids are becoming more dependent on digital monitoring and control systems. However, this connectivity also introduces cybersecurity risks such as false data injection, unauthorized access, replay attacks and data tampering.

Therefore, cybersecurity mechanisms are important to ensure the reliability and secure operation of microgrids.

## 1.2 Project Overview

The project, Cybersecurity-Enabled Smart Controller for Grid-Connected Microgrid, proposes a software-based system to monitor microgrid data and identify possible cybersecurity threats.

The system collects microgrid parameters, validates incoming information, performs Machine Learning-based anomaly detection and generates security alerts when suspicious behaviour is identified.

A web-based dashboard provides information about system performance, detected anomalies and controller status.

## 1.3 Problem Statement

Microgrid monitoring systems depend on data received from sensors and communication networks. If this data is modified, falsified or accessed by unauthorized users, the monitoring and control system may make incorrect decisions.

Traditional monitoring systems may not provide sufficient mechanisms to identify malicious data or detect unusual behaviour.

The project addresses this problem by integrating data validation, integrity verification, Machine Learning-based anomaly detection and access control into a smart microgrid monitoring and control prototype.

## 1.4 Objectives

- Monitor microgrid parameters through a web-based dashboard.
- Validate incoming data before processing.
- Detect abnormal behaviour using Machine Learning.
- Verify data integrity using SHA-256 hashing.
- Provide secure user authentication.
- Implement role-based access control.
- Generate security alerts for suspicious activities.
- Support safe controller responses.

## 1.5 Scope of the Project

The project focuses on the software prototype of a cybersecurity-enabled microgrid controller.

The scope includes:

- Microgrid data monitoring.
- MQTT-based communication.
- Backend data processing using Python and Flask.
- Data storage using SQLite.
- Machine Learning-based anomaly detection.
- Data integrity verification.
- User authentication and role-based permissions.
- Security event monitoring and alerts.
- Demonstration of simulated cybersecurity scenarios.

The prototype does not claim to provide certified protection for a real electrical grid. Further hardware integration and field testing would be required for real-world deployment.

## 1.6 Stakeholders

| Stakeholder | Responsibility |
|---|---|
| Administrator | Manages users and system settings |
| Operator | Monitors the system and performs permitted operations |
| Viewer | Views dashboard information |
| Project team | Develops, tests and maintains the prototype |
| Faculty guide | Reviews project progress and provides guidance |

---

# 2. SOFTWARE REQUIREMENTS SPECIFICATION

## 2.1 Functional Requirements

The system should provide the following functions:

1. Receive microgrid data through the communication interface.
2. Validate incoming data before processing.
3. Detect abnormal data using a Machine Learning model.
4. Verify data integrity using SHA-256 hashing.
5. Authenticate users before allowing access.
6. Provide different permissions for administrator, operator and viewer roles.
7. Display system information on a dashboard.
8. Generate security alerts when suspicious activities are detected.
9. Store relevant system information and events in a database.
10. Support safe controller responses based on system conditions.

## 2.2 Non-Functional Requirements

- **Security:** Protect the application from unauthorized access.
- **Reliability:** Process incoming data consistently.
- **Performance:** Display system updates without unnecessary delays.
- **Usability:** Provide a simple and understandable dashboard.
- **Maintainability:** Organize the source code into separate modules.
- **Scalability:** Allow future integration of additional sensors and monitoring features.
- **Availability:** Provide access to the deployed application when the hosting service is available.

## 2.3 Hardware Requirements

The software prototype can be demonstrated using simulated microgrid data. The proposed hardware environment may include:

- ESP32 microcontroller.
- Solar energy source or solar panel.
- INA219 current and voltage sensor.
- Battery storage system.
- Electrical load.
- Internet or Wi-Fi connectivity.

## 2.4 Software Requirements

| Software / Technology | Purpose |
|---|---|
| Python | Backend programming |
| Flask | Web application framework |
| HTML | Webpage structure |
| CSS | Dashboard styling |
| JavaScript | Frontend interactions |
| MQTT | Message communication |
| Mosquitto | MQTT broker |
| SQLite | Database |
| Scikit-learn | Machine Learning |
| Isolation Forest | Anomaly detection |
| Git and GitHub | Version control and collaboration |
| Render | Cloud deployment |
| Visual Studio Code | Development environment |

---

# 3. SOFTWARE DEVELOPMENT PROCESS MODEL

## 3.1 Selected Process Model

The Iterative and Incremental Model is selected for the development of this project.

This model divides the project into smaller development stages. Each stage produces an improved version of the system. The team can test the implementation, identify problems and make improvements before moving to the next stage.

## 3.2 Justification

The Iterative and Incremental Model is suitable because:

- The project contains multiple independent modules.
- Requirements may change during development.
- Individual modules can be developed and tested separately.
- Problems can be identified early.
- New security features can be added incrementally.
- Feedback can be incorporated into later iterations.

## 3.3 Development Iterations

| Iteration | Activities | Expected Outcome |
|---|---|---|
| 1 | Problem identification and requirements | Defined project scope |
| 2 | System architecture and design | Design documents and diagrams |
| 3 | Backend and communication development | Data processing system |
| 4 | Security and ML implementation | Anomaly detection and integrity checks |
| 5 | Dashboard and authentication | User-facing application |
| 6 | Testing and deployment | Integrated prototype |

## 3.4 Process Model Diagram

The development process can be represented as:

Requirements → Design → Implementation → Testing → Evaluation → Improved Version

Each iteration follows these stages to gradually improve the system.

---

# 4. WORK BREAKDOWN STRUCTURE AND PROJECT SCHEDULING

## 4.1 Work Breakdown Structure (WBS)

The project is divided into the following major tasks:

**1. Project Planning**
- Identify the problem.
- Define objectives.
- Identify stakeholders.
- Prepare requirements.

**2. System Design**
- Design system architecture.
- Prepare Data Flow Diagrams.
- Prepare data dictionary.
- Prepare sequence diagram.

**3. Backend Development**
- Develop Flask application.
- Implement MQTT communication.
- Implement database operations.
- Implement data validation.

**4. Cybersecurity Development**
- Implement data integrity verification.
- Implement anomaly detection.
- Implement authentication.
- Implement role-based access control.
- Develop security alerts.

**5. Frontend Development**
- Develop dashboard structure.
- Add system monitoring information.
- Display alerts and status.
- Integrate frontend with backend.

**6. Testing and Deployment**
- Perform functional testing.
- Test simulated security scenarios.
- Correct identified issues.
- Deploy the application.

**7. Documentation and Presentation**
- Prepare project report.
- Prepare diagrams.
- Maintain GitHub repository.
- Prepare final presentation.

## 4.2 Task Allocation

| Task | Assigned To |
|---|---|
| Requirements and documentation | [Member 1] |
| Backend and database | [Member 2] |
| Dashboard and integration | [Member 3] |
| Testing and final review | All members |

*Update the allocation according to the actual contributions of your team.*

## 4.3 Project Scheduling

| Phase | Activities | Status |
|---|---|---|
| Phase 1 | Problem identification and requirements | [Completed / Pending] |
| Phase 2 | Process model and project planning | [Completed / Pending] |
| Phase 3 | System design and diagrams | [Completed / Pending] |
| Phase 4 | Backend and frontend development | [Completed / Pending] |
| Phase 5 | Security and ML integration | [Completed / Pending] |
| Phase 6 | Testing and deployment | [Completed / Pending] |
| Phase 7 | Report and presentation | [Completed / Pending] |

## 4.4 Milestones

- M1: Requirements finalized.
- M2: System design completed.
- M3: Backend and database implemented.
- M4: Security modules integrated.
- M5: Dashboard completed.
- M6: Testing completed.
- M7: Final report and presentation prepared.

## 4.5 Risk Management

| Risk | Impact | Mitigation |
|---|---|---|
| Incorrect incoming data | Wrong monitoring results | Validate incoming data |
| Unauthorized access | Security compromise | Authentication and role-based access |
| Data tampering | Loss of data integrity | Hash verification |
| Incorrect ML predictions | False alerts | Test and improve the ML model |
| MQTT connection failure | Data communication interruption | Monitor connection status |
| Deployment failure | Application unavailable | Test deployment and maintain backups |

---

# 5. SOFTWARE SYSTEM DESIGN

## 5.1 System Architecture

The project follows a modular architecture consisting of the following layers:

**1. Data Collection Layer**

Receives microgrid parameters such as solar power, battery level and load information from the data source or simulator.

**2. Communication Layer**

Uses MQTT for message exchange between the data publisher and the application.

**3. Backend Processing Layer**

Uses Python and Flask to receive, validate and process incoming information.

**4. Cybersecurity Layer**

Performs integrity verification, data validation, authentication and anomaly detection.

**5. Database Layer**

Uses SQLite to store relevant system information and records.

**6. Presentation Layer**

Provides a web-based dashboard using HTML, CSS and JavaScript.

## 5.2 System Data Flow

The overall system follows this sequence:

1. Microgrid data is generated or collected.
2. Data is transmitted through MQTT.
3. The backend receives the incoming information.
4. Data validation checks whether the information is acceptable.
5. Integrity verification checks whether the received data has been modified.
6. The Machine Learning model analyses the data for abnormal behaviour.
7. Security alerts are generated when suspicious activity is detected.
8. The dashboard displays system status and monitoring information.
9. The controller applies the configured response logic.

## 5.3 Data Flow Diagrams

The project contains three levels of Data Flow Diagrams.

### 5.3.1 DFD Level 0 – Context Diagram

The Level 0 DFD represents the complete system as a single process.

External entities include:

- Microgrid data source.
- Administrator.
- Operator.
- Viewer.

The system receives microgrid data, processes it securely and provides monitoring information and alerts to authorized users.

**Insert the diagram from:** `diagrams/DFD_Level_0.md`

### 5.3.2 DFD Level 1

The Level 1 DFD divides the main system into major processes:

- Data collection.
- Data validation.
- Security verification.
- Machine Learning anomaly detection.
- Database storage.
- Dashboard and alert generation.

**Insert the diagram from:** `diagrams/DFD_Level_1.md`

### 5.3.3 DFD Level 2

The Level 2 DFD provides a more detailed representation of the internal processes, including data checking, integrity verification, anomaly analysis and security response.

**Insert the diagram from:** `diagrams/DFD_Level_2.md`

## 5.4 Data Dictionary

A data dictionary describes the important data elements used by the system.

| Data Element | Description |
|---|---|
| Solar Power | Power generated by the solar source |
| Battery Level | Battery charge level |
| Load Power | Power consumed by connected loads |
| Timestamp | Time associated with incoming data |
| Integrity Hash | Hash used for integrity verification |
| ML Prediction | Machine Learning classification result |
| Security Status | Current security condition |
| User Role | Permission category assigned to a user |

Refer to `diagrams/data_dictionary.md` for the detailed project data dictionary.

## 5.5 UML Sequence Diagram

The sequence diagram represents the interaction between the data source, MQTT broker, backend, security modules, database and dashboard.

The general sequence is:

1. The data source publishes microgrid information.
2. The MQTT broker receives and forwards the message.
3. The backend receives the message.
4. The validation module checks the data.
5. The security module verifies data integrity.
6. The Machine Learning model analyses the data.
7. The database stores relevant information.
8. The dashboard displays the updated information and alerts.

**Insert the diagram from:** `diagrams/sequence_diagram.md`

## 5.6 Technology Architecture

The application uses the following technology stack:

| Layer | Technology |
|---|---|
| Frontend | HTML, CSS, JavaScript |
| Backend | Python, Flask |
| Communication | MQTT |
| MQTT Broker | Mosquitto |
| Database | SQLite |
| Machine Learning | Scikit-learn |
| Anomaly Detection | Isolation Forest |
| Integrity Verification | SHA-256 |
| Version Control | Git and GitHub |
| Deployment | Render |

Refer to `diagrams/system_architecture.md` for the detailed architecture.

---

# 6. CYBERSECURITY AND MACHINE LEARNING

## 6.1 Data Validation

Incoming microgrid data is checked before further processing. Validation helps identify missing, invalid or unexpected values.

The system can check:
- Required data fields.
- Valid numerical ranges.
- Timestamp freshness.
- Data format.

## 6.2 Data Integrity Verification

SHA-256 hashing is used as an integrity verification mechanism.

A hash is generated from the relevant data and compared with the expected integrity value. If the values do not match, the system can identify a possible data modification.

SHA-256 is a cryptographic hash function. It helps detect changes but does not by itself encrypt the data or guarantee the identity of the sender.

## 6.3 Machine Learning-Based Anomaly Detection

The project uses the Isolation Forest algorithm for anomaly detection.

Isolation Forest is an unsupervised Machine Learning algorithm that identifies observations that differ significantly from normal patterns.

The model analyses microgrid-related features such as:
- Solar power.
- Battery level.
- Load power.
- Net power.
- Time-related features.

The model produces a prediction that is used to classify the incoming observation as normal or potentially anomalous.

The prediction is one input to the overall security decision and should not be treated as proof of a cyberattack.

## 6.4 Authentication and Role-Based Access Control

The system provides different access levels for users.

| Role | General Permissions |
|---|---|
| Administrator | User and system management |
| Operator | Monitoring and permitted operational actions |
| Viewer | Read-only dashboard access |

The application uses authentication to verify users before granting access. Role-based access control helps restrict functions according to the assigned role.

## 6.5 Security Alerts

The system displays security alerts when it identifies suspicious events, such as:

- Invalid incoming data.
- Integrity verification failure.
- Unusual data patterns.
- Unauthorized access attempts.
- Simulated cybersecurity attacks.

## 6.6 Safe Controller Response

The controller contains response modes intended to support safer operation of the prototype.

The response logic can include automatic operation, islanded operation and safe-hold behaviour, depending on the implemented controller rules.

These functions are demonstrated in a software prototype and require additional engineering validation before use with real electrical equipment.

---

# 7. IMPLEMENTATION AND TOOLS

## 7.1 Development Environment

Visual Studio Code is used as the main development environment. Python is used for backend implementation, while HTML, CSS and JavaScript are used for the dashboard.

## 7.2 Backend Implementation

The Flask application handles incoming data, validation, security checks, database operations and communication with the frontend.

The backend is organized into separate modules to improve readability and maintainability.

## 7.3 Database Implementation

SQLite is used to store relevant application information.

The database supports the storage and retrieval of system records required by the application.

## 7.4 Frontend Implementation

The web dashboard provides a user interface for viewing microgrid information and security status.

It presents monitoring values, alerts and controller information in an understandable format.

## 7.5 Cloud Deployment

The application is deployed using Render.

**GitHub Repository:**  
https://github.com/binduyg/Cybersecurity-Smart-Microgrid-Project

**Live Application:**  
https://cybersecurity-smart-microgrid.onrender.com

The deployed application can be accessed through a web browser when the hosting service is available.

---

# 8. GITHUB COLLABORATION AND PROJECT MANAGEMENT

## 8.1 Git and GitHub

Git is a distributed version control system used to track changes in source code and documentation.

GitHub provides an online platform for storing the repository and collaborating on project development.

## 8.2 Repository Organization

The repository contains application source code, documentation, planning files and diagrams.

Important documentation folders include:

- `requirements/` – Project requirements and problem statement.
- `planning/` – Project planning documents.
- `diagrams/` – DFDs, data dictionary, sequence diagram and architecture.
- `report/` – Report and ethics documentation.
- `presentation/` – Presentation materials.

Other files support the backend, frontend, database, testing and deployment.

## 8.3 Branch Management

Branches are used to work on changes separately from the main project branch.

The team can develop documentation or software changes in separate branches and merge approved changes into the main branch.

## 8.4 GitHub Project Board

The GitHub Project board is used to track project activities through Kanban-style task management.

The board contains the following stages:

| Column | Meaning |
|---|---|
| Backlog | Future tasks and ideas |
| Todo | Tasks that are ready to start |
| In Progress | Tasks currently being worked on |
| Review | Tasks waiting for checking |
| Done | Completed tasks |

Project cards are moved between columns as work progresses.

**GitHub Project Board:** [Insert your GitHub Projects board URL]

## 8.5 Git Practical Exercises

The team practised important Git commands and operations, including:

- Repository initialization.
- Adding and committing files.
- Branch creation and merging.
- Stashing and restoring changes.
- Cloning repositories.
- Fetching and pulling changes.
- Creating tags.
- Cherry-picking commits.
- Viewing commit history.
- Reverting commits.

These exercises helped develop an understanding of version control and collaborative software development.

---

# 9. SOFTWARE TESTING AND EVALUATION

## 9.1 Testing Objectives

Testing is performed to verify that the individual modules and integrated application behave as expected.

The main objectives are:

- Verify data reception.
- Check data validation.
- Test integrity verification.
- Evaluate anomaly detection.
- Verify user authentication and permissions.
- Check dashboard updates.
- Test simulated security scenarios.

## 9.2 Test Cases

| Test ID | Test Scenario | Expected Result |
|---|---|---|
| TC01 | Valid microgrid data received | Data is processed |
| TC02 | Invalid data received | Data is rejected or flagged |
| TC03 | Integrity check fails | Integrity alert is generated |
| TC04 | Normal data analysed | Model returns its normal classification |
| TC05 | Unusual data analysed | Model may identify an anomaly |
| TC06 | Valid user login | User is authenticated |
| TC07 | Invalid login details | Access is denied |
| TC08 | Viewer accesses restricted function | Access is restricted |
| TC09 | MQTT connection available | Data communication works |
| TC10 | Security event occurs | Relevant alert is displayed |

## 9.3 Simulated Cybersecurity Scenarios

The prototype supports demonstration of simulated security scenarios, such as:

- False Data Injection (FDI).
- Data integrity tampering.
- Replay-related scenarios.
- Machine Learning anomaly detection.
- Unauthorized access attempts.

These scenarios are used to evaluate how the software responds to suspicious inputs and events.

## 9.4 Evaluation

The system is evaluated by observing the behaviour of its data processing, security and dashboard modules.

The evaluation should consider:
- Whether incoming data is processed correctly.
- Whether invalid data is identified.
- Whether integrity failures generate alerts.
- Whether the Machine Learning model identifies unusual observations.
- Whether user permissions are enforced.
- Whether dashboard information is displayed correctly.

Actual test results should be recorded after running each test case. The project should not claim a specific detection accuracy unless it has been measured and verified.

---

# 10. ETHICAL, LEGAL AND SOCIAL CONSIDERATIONS

## 10.1 Privacy

User information and system records should be handled responsibly. Only information required for application operation should be collected and stored.

## 10.2 Data Protection

Sensitive configuration details, credentials and authentication information should be protected. Secret keys and environment configuration files should not be publicly uploaded to the repository.

## 10.3 Security

Security testing should be performed only in the authorized project environment. Simulated attack scenarios should not be used against systems without permission.

## 10.4 Fairness and Bias

Machine Learning models may produce false positives or false negatives. The model should be evaluated using suitable datasets and different operating conditions.

## 10.5 Accessibility

The dashboard should use understandable labels, readable text and a clear layout so that different users can access the information.

## 10.6 Intellectual Property and Licensing

Third-party libraries, datasets and research publications should be acknowledged. Their licensing conditions should be followed.

## 10.7 Safety and Accountability

The software prototype should not be considered a certified industrial control system. Any future real-world integration must undergo suitable electrical, cybersecurity and safety testing.

Project members are responsible for documenting limitations and reporting test results accurately.

---

# 11. LIMITATIONS AND FUTURE ENHANCEMENTS

## 11.1 Current Limitations

- The current system is a software prototype.
- Some microgrid values may be generated using simulation.
- Machine Learning predictions depend on the quality and representativeness of the training dataset.
- Anomaly detection may produce false alerts.
- Real-world hardware integration requires additional testing.
- The prototype has not been certified for industrial deployment.

## 11.2 Future Enhancements

- Integrate additional physical sensors.
- Develop a complete hardware-based microgrid prototype.
- Improve the quality and diversity of the training dataset.
- Evaluate additional anomaly detection algorithms.
- Improve security monitoring and alert reporting.
- Add more detailed energy analytics.
- Conduct extensive testing under different operating conditions.
- Evaluate secure communication mechanisms for deployment.

---

# 12. CONCLUSION

The project, Cybersecurity-Enabled Smart Controller for Grid-Connected Microgrid, demonstrates the integration of software engineering, Machine Learning and cybersecurity concepts for microgrid monitoring.

The system combines MQTT-based communication, Python and Flask backend processing, SQLite data storage, Isolation Forest-based anomaly detection, SHA-256 integrity verification and role-based access control.

The web dashboard provides a convenient interface for monitoring system information and security alerts. The use of modular development, version control, project planning and testing supports the systematic development of the prototype.

Overall, the project demonstrates how cybersecurity mechanisms can be incorporated into a smart microgrid monitoring and control application. Further hardware integration, testing and validation can improve the system for future applications.

---

# REFERENCES

*Complete the publication details using the original research papers or IEEE Xplore records before final submission.*

1. “Cyber-Physical Security of Virtual Power Plants,” 2026. [Add authors, publication venue, volume, pages and DOI after verification.]

2. “Securing DC Microgrids Against Cyberattacks,” 2025. [Add authors, publication venue, volume, pages and DOI after verification.]

3. “Decentralized Detection and Mitigation of False Data Injection Attacks Using ANN,” 2025. [Add authors, publication venue, volume, pages and DOI after verification.]

4. “Identification and Alleviation of False Data Injection,” 2025. [Add authors, publication venue, volume, pages and DOI after verification.]

5. “Enhancing Cyber-Resiliency of DER-Based Smart Grid,” 2024. [Add authors, publication venue, volume, pages and DOI after verification.]

6. Scikit-learn Developers, “Isolation Forest,” Scikit-learn Documentation. [Add the documentation URL and access date.]

7. Python Software Foundation, “Python Documentation.” [Add the documentation URL and access date.]

8. Pallets Projects, “Flask Documentation.” [Add the documentation URL and access date.]

---

# APPENDIX

## Appendix A – Project Links

**GitHub Repository:**  
https://github.com/binduyg/Cybersecurity-Smart-Microgrid-Project

**Live Application:**  
https://cybersecurity-smart-microgrid.onrender.com

**GitHub Project Board:**  
[Insert Project Board URL]

## Appendix B – Supporting Documents

The following supporting documents are maintained in the project repository:

1. Problem statement.
2. Software Requirements Specification.
3. Software process model selection.
4. Work Breakdown Structure.
5. Project scheduling.
6. DFD Level 0.
7. DFD Level 1.
8. DFD Level 2.
9. Data dictionary.
10. UML sequence diagram.
11. System architecture.
12. Ethical considerations.

## Appendix C – Team Contributions

| Team Member | Contribution |
|---|---|
| [Member 1] | [Mention actual contribution] |
| [Member 2] | [Mention actual contribution] |
| [Member 3] | [Mention actual contribution] |

---

**END OF REPORT**