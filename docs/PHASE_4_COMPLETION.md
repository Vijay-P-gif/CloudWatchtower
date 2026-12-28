# Phase 4 completion report

28 December 2026 · Local CloudWatchtower workspace

Phase 4 adds indexed event search, an investigation timeline, account-scoped correlations, ATT&CK mappings, bounded-memory exports and independently stored audit checkpoints. It extends the existing React, FastAPI and SQLAlchemy application on `master`. The repository had no commits at inspection. Verification used disposable databases and synthetic fixtures.

## What changed

| Area | Implementation |
| --- | --- |
| Event search | Parameterized exact-match filters over indexed event dimensions, combinable dates, rule and incident filters, stable keyset pages, execution time, private search history and saved searches, and allowlisted share URLs |
| Correlation | Eight configurable scenarios evaluated after detection, persistent evidence, account and mode isolation, event-time replay, dispositions and idempotent case linking |
| Investigation | Chronological identity, resource and IP pivots, redacted JSON, linked findings and cases, case ownership and attributed investigation notes |
| Coverage | Curated technique mappings for selected detection and correlation rules. The interface distinguishes mapped and unmapped behavior. [Official ATT&CK release](https://attack.mitre.org/resources/updates/) |
| Reports | Batched evidence queries, streaming CSV and JSON, a page-at-a-time PDF renderer, queued jobs, progress, cancellation, owner-only file authorization, expiration and cleanup |
| Audit | Periodic HMAC-verified receipts held outside the application database. Health and verification history show missing checkpoints, corrupted receipts and inconsistent chains. Historical unsigned entries are preserved and covered by the verified legacy baseline. |

The correlation engine treats evidence as an investigation lead. It retains dispositions when supporting events arrive later. Concurrent case creation for the same correlation reuses one incident. [SIEM operations](SIEM_OPERATIONS.md) · [Learning guide](PROJECT_LEARNING_GUIDE.md#phase-4-from-monitoring-to-a-small-siem)

## Files and migration

| Area | Files |
| --- | --- |
| New backend | `backend/attack.py`, `backend/audit_checkpoint.py`, `backend/correlation.py`, `backend/export_jobs.py`, `backend/operations.py`, `backend/phase4_api.py`, `backend/report_stream.py`, `backend/security_search.py`, `backend/test_phase_four.py` and `backend/versions/phase_four.py` |
| Updated backend | `backend/audit_log.py`, `backend/events.py`, `backend/main.py`, `backend/notify.py`, `backend/queries.py`, `backend/schema.py`, `backend/store.py` and `backend/test_app.py` |
| Frontend | New `frontend/src/siem.tsx` and updates to `frontend/src/main.tsx`, `frontend/src/style.css`, `frontend/src/system.tsx` and `frontend/dashboard.spec.ts` |
| Configuration and tooling | `.env.example`, `.gitignore`, `docker-compose.yml`, `scripts/benchmark.py` and `scripts/local.py` |
| Documentation and captures | `README.md`, `docs/ARCHITECTURE.md`, `docs/PROJECT_LEARNING_GUIDE.md`, `docs/SIEM_OPERATIONS.md`, this report, and desktop/mobile captures in `screenshots/` |

Alembic revision `004` backfills columns in the existing event projection and rebuilds its maintenance trigger definition without replacing the event table. It adds composite search and timeline indexes and creates mode-scoped search, correlation, investigation-note, export and checkpoint tables. It also records the boundary for historical unsigned audit rows. The test suite migrates earlier revisions with existing event and audit records and checks that IDs, evidence and audit verification survive. Phase 4 also updates notification delivery to append signed audit entries.

## Database performance and search

The Phase 4 run repeated the Phase 3 workloads at the same 10,000 and 100,000 event sizes, with three requests per endpoint and the same one-finding-per-20-events fixture. Phase 3 values come from the verified Phase 3 report. Times are median milliseconds, measured in local authenticated FastAPI requests. Application peak memory is total Python-process resident memory during the run, excluding the browser and the PostgreSQL server. [Phase 3 baseline](PHASE_3_COMPLETION.md#benchmark-results) · [Benchmark runner](../scripts/benchmark.py)

| Database and events | Dashboard Phase 3 → 4 | Summary Phase 3 → 4 | First 50 Phase 3 → 4 | Legacy text search Phase 3 → 4 | New indexed page | Peak MiB Phase 3 → 4 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| SQLite 10,000 | 632.3 → 213.9 | 70.4 → 35.0 | 54.9 → 43.0 | 649.4 → 129.6 | 43.1 | 193.4 → 196.2 |
| SQLite 100,000 | 2,345.8 → 1,008.4 | 82.9 → 35.0 | 58.8 → 27.2 | 836.3 → 422.2 | 24.3 | 193.1 → 195.3 |
| PostgreSQL 19 10,000 | 255.3 → 182.7 | 83.9 → 75.6 | 77.1 → 57.6 | 202.0 → 186.2 | 54.4 | 200.2 → 203.3 |
| PostgreSQL 19 100,000 | 3,707.1 → 710.5 | 476.7 → 203.1 | 158.9 → 109.5 | 1,549.1 → 1,004.8 | 33.7 | 200.8 → 203.6 |

The new service search used a covering index in SQLite and an index-only backward scan in PostgreSQL. The indexed page uses exact service filtering and cursor pagination, so it is a separate measurement from the legacy substring search. Recent overview cards skip full count queries and the timeline fetch also supplies IAM activity, reducing the overview from 21 SQL statements to 18. The new indexes and features slightly increased measured query-process peak memory.

## Export benchmarks

Each export measurement generated a weekly report covering all synthetic events and consumed the output incrementally. Each format ran once in a separate Python process after seeding its disposable database. Peak figures include process startup and seeding. The application preserves the previous immediate download route and adds a background queue for large browser downloads.

| Database | Input events | Format | Render and read time | Output bytes | Peak MiB |
| --- | ---: | --- | ---: | ---: | ---: |
| SQLite | 10,000 | CSV | 614.7 ms | 973,426 | 180.5 |
| SQLite | 10,000 | PDF | 1,652.0 ms | 3,079,595 | 182.1 |
| SQLite | 100,000 | CSV | 6,060.0 ms | 9,828,930 | 180.7 |
| SQLite | 100,000 | PDF | 6,434.9 ms | 31,042,861 | 180.8 |
| PostgreSQL 19 | 10,000 | CSV | 1,073.5 ms | 973,426 | 186.4 |
| PostgreSQL 19 | 10,000 | PDF | 1,368.0 ms | 3,079,595 | 186.4 |
| PostgreSQL 19 | 100,000 | CSV | 3,501.0 ms | 9,828,930 | 185.8 |
| PostgreSQL 19 | 100,000 | PDF | 14,094.2 ms | 31,042,861 | 185.9 |

These are database-read and rendering times. The byte-count sink discards chunks, so the measurements exclude queue wait, file publication and browser transfer. The application peak during these runs did not rise above the pre-export high-water reading.

## Verification

- **Backend** — 80 tests passed on SQLite and 80 passed on PostgreSQL 19. The 68 Phase 3 tests are included. New tests cover every scenario, late evidence, duplicate suppression, account isolation, disabled rules, search and saved-search ownership, concurrent case creation, export ownership and cancellation, and missing or damaged checkpoints.
- **Large reports** — SQL batches and both serializers used the actual SQLite and PostgreSQL engines. Small PDFs were opened by pypdf during tests. CSV protection was tested with ordinary formula prefixes, control characters and a full-width prefix.
- **Collector and identity** — CloudTrail retry and restart checks used mocked AWS responses. OIDC used a local mock issuer and the existing local sign-in path was exercised by API and browser tests. AWS account and production IdP integration were outside this phase's test workload.
- **Edge desktop and mobile** — Two workflows passed on SQLite and two on PostgreSQL 19. They covered indexed search and share links, timeline notes, queued downloads and the existing incident, report and mobile dashboard workflow.
- **Tooling** — Frontend production build passed. `pip check` passed. Vite still reports its large module-bundle warning, and Starlette and Authlib report httpx deprecation warnings.

## Screenshots

[Desktop indexed search](../screenshots/phase4-search.png) · [Mobile indexed search](../screenshots/phase4-search-mobile.png)

## PowerShell startup

~~~powershell
Set-Location 'C:\Users\Vijay P\CloudWatchtower'
$env:MODE = 'demo'
Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue
.\.cw\Scripts\python.exe scripts\local.py
~~~

Open http://127.0.0.1:5173. The launcher applies schema revision `004` to the selected database. Use the existing live startup and authorization instructions for an authorized AWS profile. Automatic polling is disabled by default. [Live setup](AWS_SETUP.md) · [Export and checkpoint settings](SIEM_OPERATIONS.md) · [Updated learning guide and 20 additional interview questions](PROJECT_LEARNING_GUIDE.md#20-additional-interview-questions)

## Remaining limitations and Phase 5

- Exact search indexes normalized account, actor, IP and primary resource aliases. Indexing secondary resources and tokenized event text would extend investigative search without relying on the legacy substring scan.
- Historical access-key activity without the newer key alias has limited correlation coverage. The evidence view shows the first 500 related events and reports the total. Phase 5 can extend evidence pagination, key normalization and event-time replay across larger retained ranges.
- The local checkpoint journal and database share one host's administrative trust boundary. Phase 5 should transfer verified heads to an independently administered, access-controlled or retention-locked destination and define incident procedures for key rotation and restore.
- Background exports use local files and application processes. Phase 5 can isolate export workers, measure concurrency at greater volume and add operational quotas and retention monitoring.
