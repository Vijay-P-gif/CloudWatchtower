# CloudWatchtower
**AWS Cloud Security Monitoring & Threat Detection** · Vijay P · Student SOC engineering lab

A long CloudTrail history makes it hard to connect a failed request to an identity, a configuration change and an investigation. This local application gives an analyst a single workflow for reviewing those links, recording a decision and exporting evidence.

![Phase 2 demo dashboard captured in Microsoft Edge](screenshots/demo.png)

```mermaid
flowchart LR
  A[Regional CloudTrail] --> B[Host Boto3 collector]
  D[251 demo events] --> P[Python parser]
  B --> P
  P --> R[36 detection rules]
  R --> DB[(PostgreSQL or SQLite)]
  AWS[Read-only AWS configuration APIs] --> S[Posture and inventory]
  S --> DB
  DB --> F[FastAPI]
  F --> UI[React dashboard]
  UI --> I[Cases and reports]
```

## Try the offline lab
From the project root on this Windows machine run the following command in an interactive PowerShell terminal.

```powershell
.\.cw\Scripts\python.exe scripts\local.py
```

Choose your own local username and password at the first prompt. Open [the dashboard](http://127.0.0.1:5173) and sign in. Use Ctrl+C to stop. [Installation](docs/INSTALLATION.md) covers a clean checkout, configuration, PostgreSQL and Docker.

## Investigate a signal
Open Security Findings and search for “new user”. Inspect the linked CreateUser and AttachUserPolicy records. Check time, actor, target and outcome. Create an incident, assign an owner, add a verification note, and download an Incident PDF. Compare this with the informational CloudShell eligibility error. It requires an account review.

## Phase 2 monitoring
CloudTrail collection resumes bounded regional windows across polls. The SOC overview shows event and alert distributions, per-region collection health, the latest posture score and inventory. Incidents support ownership, analyst notes, status transitions and audit history. PDF and CSV exports include the findings, their risks and remediation, posture coverage and data source.

Demo is the default. In live mode, a local AWS profile issues read-only requests. Posture checks with unavailable AWS data are marked **Unknown**. Start on loopback and use separate databases for demo and each live account. [AWS setup and permissions](docs/AWS_SETUP.md) · [Security guidance](SECURITY.md)

## Scope
The dashboard now uses SQL summaries and server-side paginated records. CloudTrail covers regional management history and posture covers the seven AWS controls. Retention is advisory. [Phase 3 completion and benchmarks](docs/PHASE_3_COMPLETION.md) · [System health screenshot](screenshots/phase3-health.png)

## Local AI investigation

The alert and incident dialogs can use an installed local Ollama model to select investigation advice. AI is disabled by default. The setup guide covers enabling it on loopback, the evidence and audit boundaries, and how to reproduce the evaluation. [Local AI setup and architecture](docs/AI_ARCHITECTURE.md) · [Phase 5 completion report](docs/PHASE_5_COMPLETION.md) · [Phase 5.1 performance and reliability](docs/PHASE_5_1_COMPLETION.md)

## Learn the project

Phase 4 adds indexed Event Search, account-scoped correlations, evidence timelines, ATT&CK coverage, queued exports and independent local audit checkpoints. [SIEM operations](docs/SIEM_OPERATIONS.md) · [Phase 4 completion report](docs/PHASE_4_COMPLETION.md)

Follow one AWS event from the collector through normalization, detection, investigation and reporting. The guide includes all 36 rules, seven posture checks, two sign-in methods and 70 interview questions. [Project learning guide](docs/PROJECT_LEARNING_GUIDE.md) · [Authentication and audit setup](docs/AUTHENTICATION_AND_AUDIT.md)

[Project status](docs/PROJECT_STATUS.md) · [Architecture](docs/ARCHITECTURE.md) · [Tests](docs/TEST_REPORT.md) · [Learning guide](docs/LEARNING_NOTES.md) · [Interview practice](docs/PRACTICE.md)
