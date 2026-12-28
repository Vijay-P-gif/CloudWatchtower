# Phase 2 completion report

28 December 2026 · Windows PowerShell · Local CloudWatchtower workspace

Phase 2 extends the existing FastAPI, SQLAlchemy and React application. The starting Git branch was master with no commits and an untracked working tree. The baseline passed 50 backend tests, the frontend build and the Edge investigation workflow.

## Delivered

- **CloudTrail collection** uses the host AWS profile, normalizes the requested fields, deduplicates events and resumes capped incremental runs from a stored page cursor. It records per-region status and successful synchronization time. Polling is opt-in.
- **Detection** expands the catalog to 36 configurable rules. It covers repeated console sign-in failures, root activity, successful console sign-ins explicitly recorded without MFA, IAM user and key creation, administrator grants, security group and CloudTrail changes, S3 public access changes, unusual regions, and repeated authorization failures. Findings preserve timestamp, affected resource, evidence, severity, remediation and analyst status. A finding represents an observation that requires triage.
- **Posture and inventory** record the seven requested configuration checks and show Unknown when read access or service entitlement is unavailable. The dashboard and exports separate posture score from evaluation coverage. [Score calculation](ARCHITECTURE.md#posture-score)
- **SOC dashboard** shows mode, collection health, security event and alert totals, timeline, risk distribution, event sources, AWS regions, suspicious activity and resource inventory. It includes desktop and mobile layouts, dark and light themes, chart and table filters, search and pagination.
- **Incidents** support Open, Investigating, Resolved, False Positive and Reopened, with an owner, attributed notes, timestamped history and auditable status and ownership changes. Existing Closed cases display as Resolved.
- **Reports** combine an executive summary, severity distribution, findings, affected resources and recommendations with the latest posture assessment. PDF, CSV and existing JSON formats display the generation timestamp, data source and coverage limits. Incident reports preserve the existing seven-day evidence window.
- **Security** includes Argon2 passwords, rotation and revocation of opaque sessions, HTTP-only and SameSite Strict cookies, optional Secure cookies for HTTPS, origin validation, per-client request limits, role checks and AWS identifier pseudonymization. The AWS IAM example grants only the read actions needed by monitoring. [AWS IAM policy](../infrastructure/aws-readonly-policy.json)

## Files and architecture

| Area | Files |
| --- | --- |
| New backend | backend/posture.py, backend/versions/monitoring.py |
| Updated backend | backend/collector.py, backend/events.py, backend/store.py, backend/schema.py, backend/main.py, backend/reporting.py, backend/test_app.py |
| Updated dashboard and launcher | frontend/src/main.tsx, frontend/src/style.css, frontend/dashboard.spec.ts, scripts/local.py |
| Configuration and policy | .env.example, .gitignore, infrastructure/aws-readonly-policy.json |
| Documentation | README.md, SECURITY.md, docs/ARCHITECTURE.md, docs/AWS_SETUP.md, docs/ENVIRONMENT.md, docs/INSTALLATION.md, docs/DETECTION_RULES.md, docs/TROUBLESHOOTING.md, docs/API_REFERENCE.md, docs/TEST_REPORT.md and this report |
| Screenshots | screenshots/demo.png, screenshots/demo-mobile.png |

The CloudTrail cursor and posture snapshots use two new tables in Alembic revision 002. Mode scope isolates demo from live data. Incident history uses the existing audit store. Tests used disposable SQLite and PostgreSQL databases. [Architecture](ARCHITECTURE.md)

## Verification

| Check | Actual result |
| --- | --- |
| SQLite backend suite | 57 passed |
| PostgreSQL 19 backend suite | 57 passed, including staged Alembic upgrade from 001 to 002 |
| TypeScript and Vite production build | Passed. Vite reports a large JavaScript bundle and ignored dependency module directives |
| Microsoft Edge with SQLite | One complete desktop and mobile workflow passed |
| Microsoft Edge with PostgreSQL | The same workflow passed on a second disposable PostgreSQL database |
| Auth and incident authorization | API tests passed for login, session rotation, logout, cookie attributes, origin guard, login rate limit and role checks |
| Detection and offline AWS | All 36 rules exercised. Tests also covered cursor resume, late-arriving evidence, deduplication, read errors and all seven configuration checks using mocked AWS responses |
| Accessibility and mobile | Axe found no reported WCAG 2 A or AA violations on the tested desktop overview. The 390 px mobile view stayed within the viewport and the menu was exercised |
| Live AWS | STS caller verification and a bounded two-event CloudTrail ingest passed in ap-south-1 |

The backend runner emitted a Starlette test-client deprecation warning. The browser workflow includes search, sorting, paging, posture coverage, inventory, incident notes and transitions, theme switching and PDF and CSV downloads. The desktop screenshot shows the initial demo and the light mobile screenshot includes a reopened demonstration case. [Desktop](../screenshots/demo.png) · [Mobile](../screenshots/demo-mobile.png)

## Live AWS results and limits

Each bounded CloudTrail smoke run ingested two events with zero malformed rows. The configured two-event budget returned Capped, indicating that more pages were available. A mock test exercised continuation through the final page and checkpoint advancement. Long-running live polling remains unverified.

The posture scan completed with one Fail, four Unknown and two Not applicable observations. IAM user enumeration found zero users. S3 returned NotSignedUp. EC2 security group and volume inventory and RDS instance inventory returned OptInRequired. The CloudTrail check found no trail visible in the scoped region. The resulting posture score describes only the evaluated observations and the coverage metric makes that scope visible. The cloud verification used read-only APIs and disposable local storage.

CloudTrail monitoring covers regional management history. Posture covers the listed resource types and available metadata. S3 object access and access points, RDS network reachability, and CloudTrail delivery health and selector coverage require separate checks. Analytics currently load a complete workspace snapshot, API limits are in process, and retention is advisory.

## PowerShell startup

~~~powershell
Set-Location 'C:\Users\Vijay P\CloudWatchtower'
$env:MODE = 'demo'
Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue
.\.cw\Scripts\python.exe scripts\local.py
~~~

Open http://127.0.0.1:5173 locally and use the existing administrator account, or create one at the interactive first-run prompt. [Live startup and profile settings](AWS_SETUP.md) · [Installation and database migration](INSTALLATION.md)

## Recommended Phase 3

1. Move dashboard aggregation and pagination into SQL. Measure performance against larger datasets and introduce explicit retention and archival jobs.
2. Run prolonged authorized live collection and posture checks in an entitled test account. Measure region coverage, event delay, failure recovery and cursor behavior under sustained volume.
3. Add multi-account isolation, federated identity and tamper-evident audit storage. Extend keyboard and screen-reader coverage across the full investigation workflow.
