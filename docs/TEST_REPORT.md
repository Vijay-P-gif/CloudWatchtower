# Verification record
Windows 11 · Python 3.14.2 · Node 24.13 · Microsoft Edge · 27 December 2026

| Check | Result |
|---|---|
| .cw/Scripts/python -m pytest backend -q --tb=short | PASS · 50 passed in 5.68 s. Starlette warns about its httpx test client dependency |
| npm.cmd run build in frontend | PASS · TypeScript and Vite. Large JS bundle and ignored module directive warnings |
| .cw/Scripts/python scripts/local.py --test | PASS · one Playwright workflow, temporary SQLite, 9.3 s |
| Fresh private PostgreSQL 19 cluster, Alembic and Edge | PASS · workflow 9.6 s before report refinements, server stopped |
| AWS CLI STS and bounded two-event lookup | PASS |
| Boto3 host login and two parsed records in memory | PASS · no live database writes |
| docker compose config -q with dummy environment | PASS · no runtime check |
| pip check, pip-audit pinned file and npm audit | PASS · Pillow advisory led to replacement of original PDF renderer. Original lab environment may still include unused tools |
| Terraform parsing via python-hcl2 | PASS · 7 resources parsed, no provider validation |
| AWS S3 ListBuckets | BLOCKED · NotSignedUp |

Pytest covers embedded records, UTC/IST, malformed inputs, positive conditions for 33 rules, failed grant exclusion, service model names, pagination, missing profile or credentials, endpoint and AWS errors, migration, duplicate suppression, scope isolation, overlapping sync, permissions, notes, case closure, report combinations, PDF extraction, CSV escaping, S3 and Wazuh fixtures and mocked delivery retry.

Playwright exercises login, live table navigation, sort, search, filter, empty results, detail, case creation, notes, fixture testing, download, theme and mobile width. Axe checked the overview against WCAG 2 A and AA tags. The test watches page errors and unexpected HTTP errors except 401. Startup readiness retries in the private harness saw connection refusals before Uvicorn was ready. The public launcher waits for API health first. Screenshot in screenshots/demo.png is synthetic.

Not covered exhaustively are browser failure states, keyboard and screen-reader behavior, all AWS field variants, concurrent writers, long-duration polling, full live synchronization, infrastructure runtime and external delivery. No production claims.

## Phase 2 verification

The Phase 2 run exercised 57 tests on SQLite and PostgreSQL 19, the TypeScript and Vite build, and the Edge investigation workflow on both databases. Read the completion report for the capped live CloudTrail test, AWS configuration coverage and screenshots. [Phase 2 completion report](PHASE_2_COMPLETION.md)

## Phase 3 verification

The expanded backend suites passed 68 tests each on SQLite and PostgreSQL 19. The benchmark compared both databases at 10,000 and 100,000 synthetic events. The Phase 3 completion report records response times, memory usage, browser verification, dependency checks and the bounded read-only AWS test. [Phase 3 completion report](PHASE_3_COMPLETION.md)
