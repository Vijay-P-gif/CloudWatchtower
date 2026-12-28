# Phase 3 completion report

CloudWatchtower now uses SQL dashboard summaries, paginated records and on-demand evidence. It adds optional OpenID Connect, administrator user management, a signed audit trail and system health. Automatic CloudTrail polling remains opt-in. Work was done in the existing application on `master`, which had no commits and an untracked working tree at inspection.

## Implementation and migration

| Area | Changes |
| --- | --- |
| Performance | The normal browser workflow uses a compact overview, SQL aggregations, scoped search and server-side paging. The case reader batches notes and history. The legacy workspace API remains available. |
| Collection | Persistent cursors and unique event keys survive restarts. A PostgreSQL advisory lock or SQLite file lock coordinates collector processes. Retryable AWS responses use bounded exponential backoff with jitter. Workers observe shutdown signals and report consecutive failures and recovery. |
| Sign-in and roles | Local Argon2 authentication stays available. OIDC uses Authorization Code with PKCE S256, single-use state and nonce, and signature, issuer, audience and expiration validation. The default federated role is Viewer. A configured group can map to Analyst. Local administrators manage users and roles. |
| Audit | Successful and failed sign-ins, sign-out, access changes, cases, rules, exports and AWS operations are captured. Database triggers enforce append-only behavior for ordinary writes. New rows are signed with a host-managed HMAC key and verified in chain order. Existing rows remain readable and are counted as unsigned. |
| Health | The dashboard exposes database and observed AWS status, collector mode and activity, sync and recovery timestamps, event counts, detection status, freshness and AWS posture coverage. |
| Security | Session renewal revokes the previous session, access changes revoke sessions, browser mutations enforce origin and header checks, login requests are rate-limited, and CSV escaping covers formula markers and control prefixes. The frontend child process excludes AWS, OIDC, audit and database configuration. |

Alembic revision `003` creates and backfills `event_dimensions` and maintains it with database triggers. It also adds composite indexes, the local user active flag, federation identity and challenge tables, regional collection job metadata and audit columns and triggers. Revision `002` data remains readable. Upgrade tests explicitly seeded prior event and audit rows, then verified the derived projection, legacy history and related reads. All verification databases were disposable. The ordinary launcher applies the migration to the configured database on startup. [Architecture](ARCHITECTURE.md) · [Authentication and audit](AUTHENTICATION_AND_AUDIT.md)

## Benchmark results

Measurements are the median of three authenticated FastAPI TestClient requests per endpoint, from deterministic synthetic datasets with one finding per 20 events. The Phase 2 code was copied before editing into the ignored `private/phase3-baseline` directory. Summary, list and search requests have the same parameters before and after. The dashboard column compares the old full workspace response with the new compact dashboard-data response. It does not include browser rendering. Peak MiB measures the Python application's high-water resident memory for the whole benchmark, excluding Vite and the PostgreSQL server. These are local measurements on the development machine.

| SQLite events | Summary before → after | First 50 before → after | Search first 50 before → after | Dashboard before → after | Peak memory before → after |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 10,000 | 724.0 → 70.4 ms | 1,035.5 → 54.9 ms | 951.6 → 649.4 ms | 2,130.1 → 632.3 ms | 215.0 → 193.4 MiB |
| 100,000 | 6,595.5 → 82.9 ms | 9,019.4 → 58.8 ms | 8,977.5 → 836.3 ms | 11,070.2 → 2,345.8 ms | 946.8 → 193.1 MiB |

At 100,000 events the SQLite dashboard payload fell from 57,509,089 bytes to 20,613 bytes. The new first page and search page each used three SQL statements including authorization. Overview query count is fixed with respect to event count. Search across arbitrary detail text can still scan the matching event set. [Benchmark runner](../scripts/benchmark.py)

| PostgreSQL 19 events | Summary before → after | First 50 before → after | Search first 50 before → after | Dashboard before → after | Peak memory before → after |
| ---: | ---: | ---: | ---: | ---: | ---: |
| 10,000 | 352.0 → 83.9 ms | 440.8 → 77.1 ms | 498.2 → 202.0 ms | 1,190.0 → 255.3 ms | 221.2 → 200.2 MiB |
| 100,000 | 3,784.6 → 476.7 ms | 4,679.8 → 158.9 ms | 4,310.3 → 1,549.1 ms | 16,318.5 → 3,707.1 ms | 955.0 → 200.8 MiB |

## Verification

| Check | Result |
| --- | --- |
| SQLite and PostgreSQL 19 backend | 68 passed on each database, including all 57 Phase 2 tests, migration preservation, SQL paging, role boundaries, audit protection and collector retry, resume and deduplication |
| OIDC | Local mock-provider flows passed for successful sign-in, group mapping and rejection of incorrect state, nonce, issuer, audience, signature and expiration |
| TypeScript and Vite production build | Passed |
| Microsoft Edge and accessibility | Desktop investigation and 390 px mobile workflows passed on SQLite and PostgreSQL, including system health, reports and the overview Axe check |
| Dependency checks | `pip check` passed. The Python advisory audit reported no known vulnerabilities and npm audit reported zero vulnerabilities for the checked lockfile |
| Docker Compose | Configuration validated. Docker Desktop configuration access emitted a sandbox warning |
| Live AWS | Two CloudTrail records ingested in ap-south-1, zero malformed records, result Capped, and one valid signed collection audit record |

The live smoke test used an authorized host profile and an isolated database. The configured two-event cap left a continuation token. Sustained polling, throttling, restart and recovery were exercised with mocked AWS. AWS resources and account settings were outside the scope of the run. Existing service-entitlement limitations from Phase 2 remain documented. [Phase 2 AWS results](PHASE_2_COMPLETION.md#live-aws-results-and-limits)

## Files and screenshots

| Area | Files created or changed |
| --- | --- |
| Backend | `backend/audit_log.py`, `backend/federation.py`, `backend/queries.py`, `backend/versions/phase_three.py`, `backend/main.py`, `backend/collector.py`, `backend/schema.py`, `backend/store.py`, `backend/reporting.py`, `backend/requirements.txt`, `backend/test_app.py` and `backend/Dockerfile` |
| Frontend | `frontend/src/main.tsx`, `frontend/src/system.tsx`, `frontend/src/style.css` and `frontend/dashboard.spec.ts` |
| Launch and configuration | `scripts/local.py`, `scripts/benchmark.py`, `docker-compose.yml`, `.env.example` and `.gitignore` |
| Documentation | `README.md`, `SECURITY.md`, `docs/ARCHITECTURE.md`, `docs/INSTALLATION.md`, `docs/ENVIRONMENT.md`, `docs/API_REFERENCE.md`, `docs/TROUBLESHOOTING.md`, `docs/TEST_REPORT.md`, `docs/AUTHENTICATION_AND_AUDIT.md`, `docs/PROJECT_LEARNING_GUIDE.md` and this report |
| Screenshots | `screenshots/demo.png`, `screenshots/demo-mobile.png`, `screenshots/phase3-health.png` and `screenshots/phase3-health-mobile.png` |

[Desktop health](../screenshots/phase3-health.png) · [Mobile health](../screenshots/phase3-health-mobile.png) · [Overview](../screenshots/demo.png) · [Mobile overview](../screenshots/demo-mobile.png)

## Start from PowerShell

~~~powershell
Set-Location 'C:\Users\Vijay P\CloudWatchtower'
.\.cw\Scripts\python.exe -m pip install -r backend\requirements.txt
$env:MODE = 'demo'
Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue
.\.cw\Scripts\python.exe scripts\local.py
~~~

Open http://127.0.0.1:5173. In an existing configured live shell, set the named profile and database using the AWS setup guide. Start with polling disabled for a bounded manual verification. [Live AWS setup](AWS_SETUP.md) · [Learning guide with 30 interview questions](PROJECT_LEARNING_GUIDE.md)

## Remaining issues and Phase 4

- Large arbitrary text searches and deep offset pages still benefit from a text index and keyset pagination. The legacy workspace endpoint and full exports can use substantial memory on large datasets. Phase 4 can migrate legacy clients, move large exports to streaming or background jobs, and measure concurrent workload.
- Real-provider OIDC compatibility and sustained live AWS polling remain deployment-specific verification work. The existing Authlib and Starlette integrations report httpx deprecation warnings. Vite reports a large JavaScript chunk.
- Audit integrity depends on the key and an independent checkpoint. Phase 4 can anchor signed heads externally, develop a key-rotation procedure, and separate database writer and audit verifier credentials. Application-level limits remain in process.
