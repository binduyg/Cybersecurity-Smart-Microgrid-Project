# Project Schedule

## 1. Introduction

The project schedule defines the activities, estimated durations, dependencies, and milestones involved in developing the Cybersecurity-Enabled Smart Controller for Grid-Connected Microgrid.

## 2. Project Timeline

The following schedule represents the planned development sequence.

| Phase | Activity | Estimated Duration |
|---|---|---|
| 1 | Problem identification and requirement analysis | 1 week |
| 2 | Software process model selection and planning | 1 week |
| 3 | System architecture and diagram design | 1 week |
| 4 | Backend and MQTT development | 2 weeks |
| 5 | Security and ML implementation | 2 weeks |
| 6 | Dashboard and authentication development | 2 weeks |
| 7 | Integration and testing | 1 week |
| 8 | Deployment and documentation | 1 week |

*Note: These are planning estimates. Update them to reflect the team's actual project timeline.*

## 3. Task Dependencies

| Task | Depends On |
|---|---|
| Requirement Analysis | Project Initiation |
| System Design | Requirement Analysis |
| Backend Development | System Design |
| Security and ML Implementation | Backend and Data Collection |
| Dashboard Development | Backend API Development |
| Integration Testing | Completion of Main Modules |
| Deployment | Successful Testing |
| Final Documentation | Project Activities and Results |

## 4. Major Milestones

1. **M1:** Project problem and requirements finalized.
2. **M2:** Software design and architecture completed.
3. **M3:** Backend and MQTT communication implemented.
4. **M4:** Security and ML modules implemented.
5. **M5:** Dashboard and authentication completed.
6. **M6:** Integration and testing completed.
7. **M7:** Application deployed and documentation prepared.

## 5. Gantt Chart

The following chart shows the planned sequence of activities.

```mermaid
gantt
    title Microgrid Cybersecurity Project Schedule
    dateFormat YYYY-MM-DD
    axisFormat %d %b

    section Planning
    Requirement Analysis :a1, 2026-01-01, 7d
    Process Model and WBS :a2, after a1, 7d

    section Design
    Architecture and DFDs :a3, after a2, 7d

    section Development
    Backend and MQTT :a4, after a3, 14d
    Security and ML :a5, after a4, 14d
    Dashboard and Authentication :a6, after a5, 14d

    section Finalization
    Integration and Testing :a7, after a6, 7d
    Deployment and Documentation :a8, after a7, 7d
```

*The dates in this illustrative chart are placeholders, not verified project dates. Replace them with your actual dates before submission.*

## 6. Progress Monitoring

Project progress can be monitored using the GitHub Projects board. Tasks are tracked through Backlog, Todo, In Progress, Review, and Done.

## 7. Conclusion

The project schedule provides a structured timeline for completing development activities. It helps the team monitor progress, manage dependencies, and complete project milestones systematically.