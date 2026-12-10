# Software Development Process Model Selection

## 1. Introduction

A software development process model defines the steps followed to plan, develop, test, and maintain a software project.

For the project **Cybersecurity-Enabled Smart Controller for Grid-Connected Microgrid**, the Iterative and Incremental Model is selected.

## 2. Selected Process Model

**Iterative and Incremental Model**

In this model, the software is developed in smaller parts. Each part is implemented, tested, reviewed, and improved through repeated iterations.

## 3. Why This Model Was Selected

The Iterative and Incremental Model is suitable because:

1. The project contains multiple modules, including data collection, validation, cybersecurity, machine learning, and dashboard development.
2. Each module can be developed and tested separately.
3. Errors can be identified and corrected during development.
4. New features can be added gradually.
5. Feedback can be incorporated into later iterations.

## 4. Development Iterations

| Iteration | Activities | Expected Output |
|---|---|---|
| 1 | Problem identification and requirement analysis | Project requirements |
| 2 | System architecture and database design | Design documents and diagrams |
| 3 | Backend and MQTT integration | Data collection system |
| 4 | Security and ML implementation | Anomaly detection and integrity verification |
| 5 | Dashboard and authentication | User interface and role-based access |
| 6 | Testing and deployment | Tested and deployed prototype |

## 5. Advantages

- Supports gradual development.
- Makes testing easier.
- Allows changes based on feedback.
- Helps identify errors early.
- Supports modular development.

## 6. Limitations

- Requires regular monitoring and coordination.
- Repeated changes may increase development time.
- Integration between modules can become challenging.
- Each iteration requires proper testing.

## 7. Comparison with Other Models

| Model | Description | Reason for Not Selecting |
|---|---|---|
| Waterfall Model | Follows a fixed sequence of development stages. | Less flexible when requirements change. |
| Spiral Model | Focuses on repeated development and risk analysis. | More complex to manage for this academic prototype. |
| Agile Model | Uses short development cycles and continuous feedback. | Could be used, but the team selected