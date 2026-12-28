# Phase 5 local AI-assisted investigation

CloudWatchtower now offers **Explain Alert**, **Summarize Incident**, and eight evidence-based questions in the existing record dialogs. The panel shows local model availability, generation progress, cancellation, evidence references, copy and regenerate controls, and helpful or unhelpful feedback. AI is disabled by default. Security findings, incidents, collection, posture, reports, and dashboards operate independently of the model.

## Architecture and security

FastAPI verifies the selected record through the existing signed-in session and mode. The selected alert’s account bounds its linked evidence and the incident’s linked correlations. When the account is unknown, the evidence is limited to the anchor event. The model sees allowlisted event categories and local evidence IDs. Original labels, dates, notes, raw events and credentials stay out of the inference payload. The backend checks the complete response against its schema and current evidence before rendering it. Fact text and ATT&CK mappings come from the existing data and catalog. Advisory templates cover interpretations, possible impact, investigation priorities and conditional defensive actions.

The model has no tools or autonomous actions. The HTTP client accepts loopback targets, checks the installed tag, rejects cloud model references and redirects, and streams a bounded response. On this laptop, the evaluation started a separate cloud-disabled daemon. The existing tray daemon was left running. Application health exposes configured model availability and resident model allocation when Ollama reports it. Concurrency defaults to one, with two waiting jobs, six requests per user per minute, deadlines and a context budget. Most results expire from memory after 15 minutes. See the architecture guide for limits and sources. [AI architecture](AI_ARCHITECTURE.md)

## Files and schema

| Files | Change |
| --- | --- |
| `backend/ai_evidence.py`, `backend/ai_advice.py` | Evidence partitioning, prompt projection, advice schema, citation validation and rendering |
| `backend/ai_api.py`, `backend/ollama_local.py` | Authenticated job lifecycle, resource monitoring, signed activity and local streaming transport |
| `backend/main.py`, `backend/audit_log.py` | Route/lifespan wiring, allowlisted AI audit attributes, and committed case creation and note writes before a success response |
| `frontend/src/ai.tsx`, `frontend/src/main.tsx`, `frontend/src/style.css` | Advisory controls in the current alert and incident dialogs |
| `backend/test_z_phase5.py`, `frontend/dashboard.spec.ts`, `scripts/local.py`, `scripts/mock_ollama.py` | Regression and browser workflows with isolated data and an Ollama protocol fixture |
| `sample-logs/synthetic/ai-scenarios.json`, `scripts/evaluate_ai.py` | Synthetic cases and repeatable deterministic, mock and local model evaluation |
| `.env.example`, `.gitignore`, `README.md`, `docs/`, `screenshots/` | Configuration, setup, learning guide, reports and browser captures |

The database remains at Alembic revision `004`. AI uses the existing event projection, finding, incident and correlation links. The existing `audit` JSON structure stores signed start, result and feedback metadata. The checkpoint job covers the new records through the same audit chain. Prompts and complete advisories stay out of persistent storage.

## Local Ollama models detected

The installed Windows Ollama daemon reported version `0.40.26`.

| Installed model | Quantization | Stored size |
| --- | --- | ---: |
| `qwen2.5:1.5b` | Q4_K_M | 986,061,892 B |
| `qwen2.5-coder:7b` | Q4_K_M | 4,683,087,561 B |
| `qwen3:8b` | Q4_K_M | 5,225,388,164 B |

The machine reported 15.73 GiB of physical memory. The evaluation records sampled peak Ollama daemon/runner working set, cold latency, schema validity, citation accuracy, recommended check accuracy, cancellation and the dashboard’s response time during inference. [Evaluation report](AI_EVALUATION.md)

## Regression results

| Check | Result |
| --- | --- |
| SQLite backend | 95 passed |
| PostgreSQL 19 backend | 95 passed |
| Offline scenario evaluation | 30/30 projections minimized, 30/30 mock advisories passed, 30/30 forged citation attempts rejected |
| Frontend production build | TypeScript and Vite build passed |
| Real local API smoke test | Signed-in alert explanation, E1 citation, helpful feedback and valid audit chain with `qwen2.5:1.5b` |
| Edge desktop and mobile, SQLite | Three workflows with AI disabled and three with the synthetic local model |
| Edge desktop and mobile, PostgreSQL 19 | Three workflows with AI disabled and three with the synthetic local model |

The backend suite includes the 80 existing tests. The AI cases exercise disabled mode, loopback restrictions, installed model availability, redirect and cloud model rejection, scope and account boundaries, redaction, citation validation, malformed output, stream disconnect, queue bounds, timeout, rate limiting, and signed feedback. The build reported the existing large bundle and dependency directive warnings. The backend reported two dependency deprecation warnings.

## Dashboard benchmarks

The Phase 4 workload uses local authenticated FastAPI requests with isolated synthetic databases. Each median is based on three requests. Application peak memory is the Python process’s resident peak and excludes Ollama, Edge and the PostgreSQL server. Response times fluctuate with machine load. The run below uses the same SQL query count and indexed search plans reported in Phase 4. [Phase 4 baseline](PHASE_4_COMPLETION.md#benchmark-results) · [Benchmark runner](../scripts/benchmark.py)

| Database and events | Phase 4 overview ms | Phase 5 overview ms | Phase 5 summary ms | First page ms | Substring search ms | Indexed search ms | App peak MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| SQLite 10,000 | 129.6 | 138.4 | 21.7 | 24.4 | 80.7 | 27.6 | 196.1 |
| SQLite 100,000 | 1,008.4 | 1,136.3 | 50.5 | 37.5 | 494.4 | 22.6 | 196.6 |
| PostgreSQL 19 10,000 | 186.2 | 145.7 | 50.3 | 44.7 | 114.0 | 43.7 | 205.4 |
| PostgreSQL 19 100,000 | 710.5 | 1,724.1 | 317.5 | 173.6 | 1,115.0 | 28.9 | 202.0 |
| PostgreSQL 19 100,000 repeat | 710.5 | 6,969.5 | 302.5 | 152.9 | 2,989.7 | 44.9 | 205.1 |

The 100,000-event SQLite overview was about 13% slower than the Phase 4 result. Both PostgreSQL 100,000-event runs were slower, and the repeat after model evaluation produced a wide spread in overview times. AI was disabled for both PostgreSQL runs. The overview executed 18 SQL statements and indexed search retained its index-only scan. The measured PostgreSQL slowdown is unresolved. The runs did not isolate its cause.

## Edge screenshots

These screenshots use a synthetic investigation and the local browser-test model fixture.

![AI alert explanation in the Microsoft Edge desktop dark theme](../screenshots/phase5-ai.png)

![AI incident summary in Microsoft Edge at a mobile viewport with the light theme](../screenshots/phase5-ai-mobile.png)

## Startup and verification

In an Ollama terminal, start a cloud-disabled loopback instance. Pick a free loopback port if `11435` is already occupied. Confirm the daemon reports `Ollama cloud disabled: true` and that the selected local model appears under `/api/tags`.

~~~powershell
$env:OLLAMA_HOST = '127.0.0.1:11435'
$env:OLLAMA_NO_CLOUD = '1'
$env:OLLAMA_NUM_PARALLEL = '1'
$env:OLLAMA_MAX_LOADED_MODELS = '1'
ollama serve
~~~

From the project root in a second terminal, enable AI and run the existing launcher.

~~~powershell
$env:AI_ENABLED = '1'
$env:AI_OLLAMA_URL = 'http://127.0.0.1:11435'
$env:AI_MODEL = 'qwen2.5:1.5b'
.\.cw\Scripts\python.exe scripts/local.py
~~~

To disable AI, stop CloudWatchtower, set `$env:AI_ENABLED = '0'` and run the launcher again. Run this suite from the project root to reproduce the local verification. Set `TEST_DATABASE_URL` to a fresh dedicated PostgreSQL database for backend or browser tests. Each browser command needs its own empty database. Set `BENCHMARK_DATABASE_URL` to a separate empty PostgreSQL database for each benchmark.

~~~powershell
.\.cw\Scripts\python.exe -m pytest -q backend
.\.cw\Scripts\python.exe scripts/local.py --test
.\.cw\Scripts\python.exe scripts/local.py --test --test-ai
.\.cw\Scripts\python.exe scripts/benchmark.py --events 10000 --samples 3
.\.cw\Scripts\python.exe scripts/benchmark.py --events 100000 --samples 3
.\.cw\Scripts\python.exe scripts/evaluate_ai.py --real --output private/phase5-ai-results.json
Push-Location frontend
npm.cmd run build
Pop-Location
~~~

## Limitations and Phase 6 roadmap

- The assistant uses predefined questions and a limited record slice. The timeline and search remain the places to inspect additional authorization context and the underlying event history.
- The job queue, concurrency counters and advice cache are process-local. Run a single CloudWatchtower worker for one shared budget. Disconnect means FastAPI stops waiting for the response. Ollama runner teardown is managed by the daemon.
- Cloud-disabled Ollama mode is configured by the operator. The application verifies loopback, installed model tags and remote-model metadata. The supported setup uses a trusted Ollama daemon.
- Phase 6 can collect analyst feedback on check relevance and add evidence coverage metrics, richer account-scoped context, and timestamped replay cases for late or contradictory events.
- Measure the same dashboards under controlled idle and active inference workloads across repeat runs. Consider stronger multi-worker coordination and operator dashboards when deployment needs exceed a single local work process.

The learning guide adds 20 interview questions with answers, a SOC workflow diagram, and a walkthrough from source evidence to signed AI activity. [Project learning guide](PROJECT_LEARNING_GUIDE.md#phase-5-local-ai-and-soc-investigation)
