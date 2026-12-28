# Phase 5.1 performance and local AI reliability

**PASS for the Phase 5.1 acceptance checks.** The 100,000-event PostgreSQL benchmark completed in all four AI modes, both database regression suites passed, and the local dashboard worked through the standard launcher. Broader local model reliability remains **PARTIAL**.

## Investigation

The legacy three-request PostgreSQL benchmark reproduced a **1,652.3 ms** overview median for 100,000 events. Its slowest observed dashboard statement was the finding severity summary at 584.0 ms. The Phase 4 report recorded 710.5 ms and the Phase 5 report recorded 1,724.1 ms and 6,969.5 ms. The earlier runs lack the warm-up, distribution and resource records needed to attribute those differences to a particular code change.

The Git worktree has no commits. The local `private/phase4-baseline` snapshot predates the Phase 4 migration and indexed search, so it cannot serve as a completed Phase 4 revision. It shows that the dashboard previously shared the window for the timeline and IAM chart differently. The investigation compares the Phase 5 query implementation with the Phase 5.1 implementation using the same controlled harness. [Phase 4 benchmark](PHASE_4_COMPLETION.md#database-performance-and-search) · [Phase 5 benchmark](PHASE_5_COMPLETION.md#dashboard-benchmarks)

The controlled baseline captured 18 dashboard SQL statements. Its PostgreSQL overview median spent **693.5 ms** in cursor execution out of **721.6 ms** end to end. `EXPLAIN (ANALYZE, BUFFERS)` showed the following work.

- The single dashboard timeline statement processed 100,000 projected rows, sorted them with external merge, and wrote 511 temporary blocks in the captured plan. The distinct count statement wrote another 267 temporary blocks.
- The four category histograms each scanned the full eligible projection independently. The category statements took roughly 39–47 ms each at the median. The overview also counted source and region values separately for its all-history filter options.
- The three finding summaries each joined findings to events. One captured hash join read all 100,000 keys from the event index to match 5,000 findings. The five-record recent list queries had inexpensive index-backed limits in the captured plans.
- The indexed service search performed an index-only backward scan and read 51 index entries for the page and its continuation check. Authentication, search history and row hydration remained part of the measured request.
- The PostgreSQL baseline reported 281.4 MiB in temporary files across the measured run, including preparation of the repeated requests and warm-ups. The observer sampled I/O and interprocess waits and saw zero blockers. Autovacuum ran during the baseline. Its timing and visibility changes can affect plans and cache state. These observations explain substantial repeated work and disk pressure in the measured workload. They do not isolate the cause of the original 6.97 s result.

The benchmark uses SQLAlchemy’s normal connection pool. Dashboard queries shared one request-scoped read transaction and one authenticated session lookup, with no per-record fetch loop in the aggregates. The Phase 5.1 query changes consolidate independent histograms in PostgreSQL, consolidate finding summaries in both engines and derive counts from the existing histograms. The distinct actor count reads only actor values. The all-history filter options retain their counts and scope. Existing indexes and migrations are used. [PostgreSQL EXPLAIN](https://www.postgresql.org/docs/current/using-explain.html) · [PostgreSQL grouping sets](https://www.postgresql.org/docs/current/queries-table-expressions.html#QUERIES-GROUPING-SETS)

## Method and safety

The controlled runner uses the same synthetic distribution as the earlier runner, including one finding per 20 events, two regions and three services. It fixes the fixture clock and filter window, authenticates a local admin once per mode and uses the same dashboard and indexed search request sequence. It updates database statistics after seeding. PostgreSQL runs in a temporary loopback cluster with 32 MiB of shared buffers and I/O timing enabled. The observer samples active waits without changing autovacuum or validation.

Each endpoint has a first authenticated request, five warm-ups, and 30 measured requests. First-request latency includes the first endpoint dispatch and cache effects in the seeded database. It is separate from application import and lifespan startup. The run does not evict operating-system caches. Each output records raw latencies, minimum, maximum, mean, median, nearest-rank P95, population standard deviation, CPU time, working-set samples, transaction duration, query counts, response bytes, and statement-level timings. PostgreSQL working-set figures sum the service process and its children, so shared pages can be counted in multiple processes. Its CPU delta measures the observable process tree. Short-lived parallel workers can make that delta incomplete.

The evaluator and controlled benchmark set their database URL before importing database-backed modules. The engine is checked against the generated URL before it connects, and a pre-existing SQLite file or sidecar is rejected. PostgreSQL runs in a new cluster and stops that specific process on cleanup. SQLite data, WAL and shared-memory sidecars, audit keys, checkpoints and reports are inside the temporary workspace. Existing result paths are rejected. Verification covers inherited application URLs, sidecar placement and cleanup, existing output preservation and the offline evaluator running from an unrelated working directory.

## Dashboard results

The following runs measured 100,000 synthetic events. All latencies are in milliseconds. Each row uses five warm-ups and 30 measured requests per endpoint.

| Database and AI mode | Overview median | Overview P95 | First overview | SQL statements per overview | Indexed search median | Indexed search P95 |
|---|---:|---:|---:|---:|---:|---:|
| PostgreSQL baseline, disabled | 721.6 | 1,568.6 | 1,909.2 | 18 | 22.1 | 30.4 |
| PostgreSQL Phase 5.1, disabled | 541.0 | 636.2 | 1,045.1 | 12 | 28.5 | 33.5 |
| PostgreSQL Phase 5.1, idle | 473.7 | 572.4 | 579.6 | 12 | 39.8 | 52.4 |
| PostgreSQL Phase 5.1, unavailable | 485.2 | 520.5 | 496.2 | 12 | 28.0 | 32.2 |
| SQLite baseline, disabled | 1,071.1 | 1,753.3 | 1,136.8 | 18 | 23.2 | 45.7 |
| SQLite Phase 5.1, disabled | 1,093.2 | 1,123.6 | 1,269.4 | 16 | 27.1 | 47.1 |

With AI disabled, PostgreSQL overview median fell 25% and P95 fell 59%. Median cursor execution fell from 693.5 to 511.6 ms. SQLite overview median rose 2% and P95 fell 36%. Indexed search issued four SQL statements throughout, and its median stayed below 100 ms. The recorded PostgreSQL modes met the 1,000 ms overview median and 2,000 ms P95 targets. The final SQLite run met its 1,500 ms median target. The idle and unavailable measurements followed the disabled measurement against the same database, so cache state may contribute to their shorter overview times.

The disabled run constructed no Ollama provider. Idle mode constructed one provider and made zero Ollama requests. The unavailable run used a separate health probe and recorded two connection attempts to `/api/tags`. A repeat on a fresh 100,000-event cluster measured overview median/P95 of 520.5/593.9 ms disabled, 336.6/354.3 ms idle and 359.4/424.8 ms unavailable. Indexed search medians were 25.5, 20.9 and 20.4 ms respectively. All three modes met the targets on both runs.

The first two four-mode runs returned an empty model inventory before active timing. A standalone Ollama 0.40.26 probe listed all three installed tags. A 10,000-event PostgreSQL pilot captured requests overlapping an active advisory, with an 83.4 ms overview median, 97.0 ms overview P95 and a 17.3 ms indexed search median. The first active-only 100,000-event attempt reached inference and encountered a sampling gap when a job completed between polls. The revised runner started replacement jobs through the existing advisory endpoint and retained comparable modes when an earlier run lacked active samples.

### Four-mode verification on PostgreSQL

The follow-up used a fresh 100,000-event PostgreSQL cluster and `qwen2.5-coder:7b` for active inference. Modes ran in table order. Each mode completed one first request, five warm-ups and 30 measured requests per endpoint. Durations are in milliseconds and each query count is per request.

| AI mode | Overview first | Overview median | Overview P95 | Overview SQL | Search first | Search median | Search P95 | Search SQL |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Active | 5,242.0 | 632.9 | 1,287.4 | 12 | 93.4 | 97.3 | 297.5 | 4 |
| Disabled | 876.5 | 826.7 | 1,860.7 | 12 | 112.2 | 51.7 | 136.3 | 4 |
| Idle | 877.1 | 551.6 | 1,399.4 | 12 | 25.1 | 23.5 | 32.8 | 4 |
| Unavailable | 440.9 | 441.6 | 495.1 | 12 | 30.0 | 28.8 | 42.5 | 4 |

All four modes met the overview median, overview P95 and indexed search median targets. Two Ollama chat calls supplied the active samples. The overview and search both responded while those calls were in flight, with the same SQL counts as the other modes. Active search median was 2.75 ms below the 100 ms target. The first active overview took 5.24 seconds, and the Ollama process tree reached a sampled working set of 4,903.9 MiB. The host had 26.3 MiB of available physical memory at the start of the active overview's measured window. These observations warrant tracking first-request latency and memory headroom on this host. Run order, cache state and memory pressure limit causal comparisons between mode latencies.

The first successful four-mode run captured complete endpoint timings and Ollama memory samples. Its background PostgreSQL process sampler stopped early during active mode because concurrent Windows calls shared function signatures tied to different `ctypes` structure types. The sampler now uses independent function wrappers for those signatures. A fresh active-only repeat collected 37 overview and four search observer polls with zero reported blockers or sampling errors. It measured an overview first/median/P95 of 1,901.2/626.7/873.0 ms and search first/median/P95 of 79.8/45.0/51.7 ms, with 12 and four SQL statements respectively. The peak sampled working sets were 4,920.5 MiB for the Ollama process tree and 448.5 MiB for PostgreSQL.

## Local model evaluation

All 30 synthetic fixtures passed the offline minimization, mock advice validation and forged citation checks. The real runs used the same two selected fixtures for each model after its local tag became available.

| Local model | Valid advice | Completed response times | Highest sampled Ollama working set |
|---|---:|---|---:|
| `qwen2.5:1.5b` | 0/2 | Both timed out | 1,246 MiB |
| `qwen2.5-coder:7b` | 2/2 | 35.6 s and 36.1 s | 4,942 MiB |
| `qwen3:8b` | 2/2 | 40.4 s and 43.9 s | 5,787 MiB |

The four completed responses passed the source citation and rendered fact checks and selected the expected investigation check. The 7B model omitted a second citation in one case. Client cancellation after the first output chunk succeeded in the 1.5B and 7B probes, and both daemons passed their subsequent readiness checks. The 8B cancellation probe never received a first chunk and its subsequent readiness check failed. The captured logs contained none of the evaluator’s configured memory, overload or runner failure markers. The cause of those failures remains unconfirmed. These two-case measurements describe the recorded runs on this host.

## Regression verification

| Check | Status | Evidence |
|---|---|---|
| Backend test suite | PASS | 108 tests passed on isolated SQLite and 108 on fresh PostgreSQL. Coverage includes benchmark comparison, concurrent resource sampling, authentication, account scoping and audit checks. |
| Frontend production build | PASS | TypeScript and Vite completed. Vite reported a large bundle and dependency module directive warnings. |
| Standard local startup | PASS | A fresh demo database with a pre-created test account served HTML and API health through Vite. The overview returned 401 before sign-in and 200 afterward. An invalid password returned 401. |
| Browser workflow with AI disabled | PASS | 3 Edge tests passed. The local launcher served the dashboard and API, and the browser verified sign-in, dashboard navigation, search and investigations. |
| Browser workflow with AI enabled | PASS | 3 Edge tests passed with the mock Ollama provider. Coverage includes evidence links, copy, feedback, cancellation and the mobile incident dialog. |
| AI timeout and graceful degradation | PASS | The backend suite exercised timeout and cancellation, queue and rate limits, unavailable responses and the disabled provider path. The unavailable PostgreSQL mode also served both measured endpoints. |
| PostgreSQL dashboard with and without active inference | PASS | All four modes met the configured latency targets with 100,000 events. Active samples completed while a local model was generating. |
| Active resource telemetry | PASS | The concurrent sampler regression passed. A fresh active-only 100,000-event run captured Ollama and PostgreSQL working-set samples without observer errors. |
| Credential and artifact review | PASS | The repository scanner flagged two synthetic fixture key IDs and an example account ARN. Benchmark JSON, databases, build output and browser test output are Git-ignored. |
| Model reliability | PARTIAL | All three installed tags were visible to a standalone daemon. Real response quality and cancellation varied across the small fixture set. |

The PostgreSQL suite exposed an audit test that depended on unspecified row order. The test now sorts by audit ID, which matches the order used by audit verification. Both database runs reported existing test-client dependency deprecations.

## Reproduce the benchmark

From the project root in PowerShell, use a fresh output path for each run.

~~~powershell
.\.cw\Scripts\python.exe scripts/benchmark_dashboard.py --database sqlite --events 10000 --output private/phase51-sqlite10.json
.\.cw\Scripts\python.exe scripts/benchmark_dashboard.py --database postgresql --events 100000 --explain --output private/phase51-pg100.json
.\.cw\Scripts\python.exe scripts/benchmark_dashboard.py --database postgresql --events 100000 --explain --output private/phase51-pg100-repeat.json --compare private/phase51-pg100.json --check-targets
.\.cw\Scripts\python.exe scripts/benchmark_dashboard.py --database postgresql --events 100000 --ai disabled idle unavailable active --output private/phase51-ai-modes.json
.\.cw\Scripts\python.exe scripts/benchmark_dashboard.py --database postgresql --events 100000 --ai active disabled idle unavailable --ai-model qwen2.5-coder:7b --check-targets --output private/phase51-pg100-7b.json
.\.cw\Scripts\python.exe scripts/benchmark_dashboard.py --database postgresql --events 100000 --ai active --ai-model qwen2.5-coder:7b --output private/phase51-pg100-7b-active-repeat.json
.\.cw\Scripts\python.exe scripts/evaluate_ai.py --real --output private/phase51-ollama.json
~~~

Use `--postgres-bin` for a locally installed PostgreSQL binary directory if PostgreSQL is outside the search path. The runner can also use the locally installed embedded runtime. `--explain` collects plans after request timing, using a read-only transaction on PostgreSQL. `--compare` requires matching benchmark configurations and reports deltas for modes measured in both runs. `--check-targets` is an explicit machine-sensitive check for the 100,000-event disabled or idle run. The regular test suite checks result parity, query count and isolation instead of time.

Active measurements require a real Ollama chat request to begin before timing. The job must still be generating when the endpoint responds. The runner replaces jobs that complete before a sample can overlap them and uses the normal API admission and rate limits. It samples the Ollama process tree working set alongside accepted measurements on Windows.

## Remaining risks and Phase 6

The default 1.5B model timed out on both saved real evaluation fixtures. Ollama model discovery was intermittent across process starts, and the 8B cancellation probe was inconclusive. The 7B four-mode benchmark measured high first-request latency and limited RAM headroom on this host. The verified workload uses a single local worker and synthetic events. Further real-model evaluation should cover more cases, repeated starts and longer runs under memory pressure.

Phase 6 can add evidence coverage metrics and timestamped replay cases for late or contradictory CloudTrail events. Use the recorded fixture checks and active-mode benchmark to evaluate the resulting investigation workflow.
