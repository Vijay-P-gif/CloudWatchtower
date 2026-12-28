"""Controlled dashboard and indexed search benchmark on disposable local databases."""

import argparse
from collections import Counter, defaultdict
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from datetime import UTC, datetime
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import secrets
import socket
import statistics
import subprocess
import sys
from threading import Event, Thread
import time

from benchmark import peak_mib, seed
from benchmark_resources import process_usage, system_memory
from disposable import ROOT, postgres_cluster, temporary_workspace, verify_fresh, write_json

SEED_END = datetime(2026, 12, 28, 12, tzinfo=UTC)
WORKLOADS = {
    "dashboard": ["GET", "/api/dashboard/overview?hours=168&region=&source=", None],
    "indexed_search": ["POST", "/api/siem/search", {"filters": {"source": "iam.amazonaws.com"}, "limit": 50}],
}
TRACE = ContextVar("benchmark_sql", default=None)
ACTIVE = {"queued", "generating", "validating"}


class InferenceUnavailable(RuntimeError):
    def __init__(self, health, activity):
        super().__init__(health.get("message") or health["state"])
        self.health = health
        self.activity = dict(activity)


def latency(values):
    ordered = sorted(values)
    return {key: round(value, 3) for key, value in dict(
        min_ms=ordered[0], max_ms=ordered[-1], mean_ms=statistics.mean(ordered),
        median_ms=statistics.median(ordered), p95_ms=ordered[math.ceil(.95 * len(ordered)) - 1],
        stddev_ms=statistics.pstdev(ordered),
    ).items()}


def historical_delta(reference, current):
    previous_configuration = dict(reference["configuration"])
    current_configuration = dict(current["configuration"])
    previous_modes = previous_configuration.pop("modes", list(reference["modes"]))
    current_modes = current_configuration.pop("modes", list(current["modes"]))
    if previous_configuration != current_configuration or current_modes[:len(previous_modes)] != previous_modes:
        raise ValueError("Historical comparison requires matching benchmark configurations.")
    delta = {}
    for mode in previous_modes:
        previous_run = reference["modes"][mode]
        current_run = current["modes"][mode]
        previous_endpoints = previous_run["endpoints"]
        current_endpoints = current_run["endpoints"]
        if not previous_endpoints or not current_endpoints:
            continue
        previous_db = previous_run.get("database_before", {})
        current_db = current_run.get("database_before", {})
        if any(previous_db.get(key) != current_db.get(key) for key in ("version", "sqlite_version", "shared_buffers")):
            raise ValueError("Historical comparison requires the same database version and buffer configuration.")
        delta[mode] = {
            key: {metric: round(data[metric] - previous_endpoints[key][metric], 3) for metric in ("median_ms", "p95_ms")}
            for key, data in current_endpoints.items()
        }
    return delta


def target_outcomes(run):
    configuration = run["configuration"]
    if configuration["events"] != 100000:
        return {}
    dashboard_limits = {"median_ms": 1000, "p95_ms": 2000} if configuration["database"] == "postgresql" else {
        "median_ms": 1500
    }
    return {
        mode: {
            f"dashboard_{key}": {
                "measured_ms": result["endpoints"]["dashboard"][key], "target_ms": limit,
                "met": result["endpoints"]["dashboard"][key] <= limit,
            } for key, limit in dashboard_limits.items()
        } | {
            "indexed_search_median_ms": {
                "measured_ms": result["endpoints"]["indexed_search"]["median_ms"], "target_ms": 100,
                "met": result["endpoints"]["indexed_search"]["median_ms"] < 100,
            }
        }
        for mode, result in run["modes"].items() if result["endpoints"]
    }


def register_trace(app, engine):
    from sqlalchemy import event

    @app.middleware("http")
    async def track(request, next_handler):
        collection = {"sql": [], "transactions": []} if request.headers.get("X-Tower-Benchmark") == "1" else None
        token = TRACE.set(collection)
        try:
            response = await next_handler(request)
            if collection is not None:
                response.headers["X-Benchmark-Trace"] = str(len(collection["sql"]))
                request.state.benchmark_trace = collection
            return response
        finally:
            TRACE.reset(token)

    @event.listens_for(engine, "before_cursor_execute")
    def before(_conn, _cursor, _sql, _params, execution, _many):
        if TRACE.get() is not None:
            execution.benchmark_started = time.perf_counter()

    @event.listens_for(engine, "after_cursor_execute")
    def after(_conn, _cursor, sql, params, execution, _many):
        trace = TRACE.get()
        if trace is not None:
            trace["sql"].append((sql, params, 1000 * (time.perf_counter() - execution.benchmark_started)))

    @event.listens_for(engine, "begin")
    def transaction_begin(c):
        if TRACE.get() is not None:
            c.info["benchmark_transaction"] = time.perf_counter()

    @event.listens_for(engine, "commit")
    @event.listens_for(engine, "rollback")
    def transaction_end(c):
        started = c.info.pop("benchmark_transaction", None)
        trace = TRACE.get()
        if trace is not None and started is not None:
            trace["transactions"].append(1000 * (time.perf_counter() - started))


def explain(engine, statements):
    plans = {}
    with engine.begin() as connection:
        postgres = connection.dialect.name == "postgresql"
        if postgres:
            connection.exec_driver_sql("SET TRANSACTION READ ONLY")
        for sql, params, _ in statements:
            if not sql.lstrip().startswith(("SELECT", "WITH")) or not any(
                table in sql for table in ("event_dimensions", "FROM events", "FROM findings")
            ) or sql in plans:
                continue
            command = "EXPLAIN (ANALYZE, BUFFERS, TIMING OFF, FORMAT JSON) " if postgres else "EXPLAIN QUERY PLAN "
            result = connection.exec_driver_sql(command + sql, params).all()
            plans[sql] = result[0][0][0] if postgres else [row[-1] for row in result]
    return plans


def database_state(engine):
    with engine.connect() as c:
        if c.dialect.name == "sqlite":
            return {"sqlite_version": c.exec_driver_sql("SELECT sqlite_version()").scalar_one()}
        counters = c.exec_driver_sql(
            "SELECT blks_read, blks_hit, temp_files, temp_bytes, deadlocks,"
            " blk_read_time, blk_write_time FROM pg_stat_database WHERE datname = current_database()"
        ).mappings().one()
        waits = c.exec_driver_sql(
            "SELECT backend_type, state, wait_event_type, count(*) FROM pg_stat_activity "
            "WHERE datname = current_database() AND pid <> pg_backend_pid() GROUP BY 1,2,3"
        ).all()
        relations = c.exec_driver_sql(
            "SELECT relname, n_live_tup, n_dead_tup, vacuum_count, autovacuum_count, analyze_count,"
            " autoanalyze_count FROM pg_stat_user_tables WHERE relname IN ('events','event_dimensions','findings')"
            " ORDER BY relname"
        ).mappings().all()
        return dict(counters=dict(counters), waits=[list(row) for row in waits],
                    tables=[dict(row) for row in relations],
                    version=c.exec_driver_sql("SHOW server_version").scalar_one(),
                    shared_buffers=c.exec_driver_sql("SHOW shared_buffers").scalar_one())


def closed_endpoint():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return f"http://127.0.0.1:{probe.getsockname()[1]}"


@contextmanager
def observe_postgres(engine, pid):
    observations = {"polls": 0, "blockers_seen": 0, "waits": Counter(), "peak_rss_mib": 0}
    if not pid:
        yield None
        return
    stop = Event()

    def poll():
        try:
            with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
                while not stop.is_set():
                    for wait, blockers in c.exec_driver_sql(
                        "SELECT wait_event_type, CASE WHEN wait_event_type = 'Lock' "
                        "THEN cardinality(pg_blocking_pids(pid)) ELSE 0 END "
                        "FROM pg_stat_activity WHERE datname = current_database() "
                        "AND pid <> pg_backend_pid() AND state = 'active'"
                    ):
                        observations["waits"][wait or "runnable"] += 1
                        observations["blockers_seen"] += blockers
                    usage = process_usage(pid)
                    if usage:
                        observations["peak_rss_mib"] = max(observations["peak_rss_mib"], usage["rss_mib"])
                    observations["polls"] += 1
                    stop.wait(.5)
        except Exception as exc:
            observations["observation_error"] = type(exc).__name__

    observer = Thread(target=poll, daemon=True)
    observer.start()
    try:
        yield observations
    finally:
        stop.set()
        observer.join()


def observe_ollama(app):
    from ollama_local import Ollama

    activity = Counter()

    class Observed(Ollama):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            activity["initializations"] += 1

        def client(self):
            client = super().client()

            async def observe(request):
                activity[request.url.path] += 1

            client.event_hooks["request"].append(observe)
            return client

    app.ai_api.Ollama = Observed
    return activity


def run_mode(app, args, mode, username, password, target, postgres_pid, url=None, ollama_pid=None):
    from fastapi.testclient import TestClient

    os.environ.update(AI_ENABLED="0" if mode == "disabled" else "1",
                      AI_OLLAMA_URL=url or closed_endpoint(), AI_TIMEOUT_SECONDS="120",
                      AI_MODEL=args.ai_model, AI_CONTEXT_TOKENS="4096", AI_RESPONSE_TOKENS="450",
                      AI_MAX_EVIDENCE="8", AI_CONCURRENCY="1", AI_QUEUE_SIZE="2")
    activity = observe_ollama(app)
    started = time.perf_counter()
    before = database_state(app.engine)
    endpoints = {}
    plan_input = []
    with TestClient(app.app, headers={"X-Tower": "1"}) as client:
        startup_ms = 1000 * (time.perf_counter() - started)
        client.post("/api/login", json=dict(username=username, password=password)).raise_for_status()
        manager = app.app.state.local_ai
        job = None
        chat_before_job = 0
        if mode in ("active", "unavailable"):
            health = client.get("/api/ai/health").json()
            if mode == "active" and health["state"] != "ready":
                # Let the cached unavailable status expire after a daemon startup.
                time.sleep(10.1)
                health = client.get("/api/ai/health").json()
            if health["state"] != ("ready" if mode == "active" else "unavailable"):
                raise InferenceUnavailable(health, activity)
        else:
            health = None

        def active_job():
            nonlocal job, chat_before_job
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if job is None or manager.jobs[job].state == "complete":
                    chat_before_job = activity["/api/chat"]
                    response = client.post("/api/ai/jobs", json=dict(kind="alert", task="explain", target=target))
                    if not response.is_success:
                        raise InferenceUnavailable(
                            dict(state="unavailable", message=f"Advisory request returned HTTP {response.status_code}."),
                            activity,
                        )
                    job = response.json()["id"]
                state = manager.jobs[job]
                if state.state == "generating" and activity["/api/chat"] > chat_before_job:
                    return state
                if state.state not in ACTIVE and state.state != "complete":
                    raise InferenceUnavailable(dict(state=state.state, message=state.public()["message"]), activity)
                time.sleep(.025)
            raise InferenceUnavailable(
                dict(state="unavailable", message="Generation did not start within the sampling window."), activity
            )

        def sample(workload):
            method, path, payload = workload
            for _ in range(6):
                running = active_job() if mode == "active" else None
                started = time.perf_counter()
                response = client.request(method, path, json=payload, headers={"X-Tower-Benchmark": "1"})
                elapsed = 1000 * (time.perf_counter() - started)
                response.raise_for_status()
                if running is None or running.state == "generating":
                    # TestClient shares the ASGI scope state via its transport hook below.
                    trace = client.app_state.pop("benchmark_trace")
                    if len(trace["sql"]) != int(response.headers["X-Benchmark-Trace"]):
                        raise RuntimeError("Benchmark SQL trace was incomplete.")
                    return elapsed, len(response.content), trace
            raise InferenceUnavailable(
                dict(state="unavailable", message="Could not obtain an overlapping dashboard request."), activity,
            )

        # TestClient passes a copy of app_state into each request. Copy only this
        # synthetic request's trace out of the scope after the application returns.
        asgi = client.app

        async def capture(scope, receive, send):
            await asgi(scope, receive, send)
            if "benchmark_trace" in scope.get("state", {}):
                client.app_state["benchmark_trace"] = scope["state"]["benchmark_trace"]

        client._transport.app = capture
        for key, workload in WORKLOADS.items():
            provider_before = activity.copy()
            cold_ms, cold_size, cold_trace = sample(workload)
            for _ in range(args.warmup):
                sample(workload)
            db_before = process_usage(postgres_pid) if postgres_pid else None
            memory_before = system_memory()
            wall, cpu = time.perf_counter(), time.process_time()
            samples, counts, sizes, sql_time, transactions, ollama_rss = [], [], [], [], [], []
            by_sql = defaultdict(list)
            with observe_postgres(app.engine, postgres_pid) as observations:
                for index in range(args.samples):
                    elapsed, size, trace = sample(workload)
                    if index == 0:
                        plan_input.extend(trace["sql"])
                    samples.append(elapsed)
                    counts.append(len(trace["sql"]))
                    sizes.append(size)
                    sql_time.append(sum(entry[2] for entry in trace["sql"]))
                    transactions.extend(trace["transactions"])
                    for sql, _, ms in trace["sql"]:
                        by_sql[sql].append(ms)
                    usage = process_usage(ollama_pid) if mode == "active" and ollama_pid else None
                    if usage:
                        ollama_rss.append(usage["rss_mib"])
            cpu_ms = 1000 * (time.process_time() - cpu)
            span = time.perf_counter() - wall
            db_after = process_usage(postgres_pid) if postgres_pid else None
            endpoints[key] = dict(
                **latency(samples), cold_ms=round(cold_ms, 3), cold_bytes=cold_size, cold_queries=len(cold_trace["sql"]),
                samples_ms=[round(value, 3) for value in samples], queries_min=min(counts), queries_max=max(counts),
                bytes_min=min(sizes), bytes_max=max(sizes), sql_median_ms=round(statistics.median(sql_time), 3),
                transaction_duration=latency(transactions) if transactions else None,
                app_cpu_ms=round(cpu_ms, 3), app_cpu_percent=round(cpu_ms / (span * 10), 2),
                app_peak_mib=peak_mib(), app_end=process_usage(os.getpid(), descendants=False),
                postgres_tree_start=db_before, postgres_tree_end=db_after,
                postgres_cpu_ms=round(1000 * (db_after["cpu_seconds"] - db_before["cpu_seconds"]), 3)
                if db_after and db_before and db_after["cpu_seconds"] >= db_before["cpu_seconds"] else None,
                postgres_observations=observations, system_memory_start=memory_before, system_memory_end=system_memory(),
                ollama_peak_sampled_rss_mib=max(ollama_rss, default=None),
                ollama_activity=dict(activity - provider_before),
                sql=[dict(statement=sql, calls=len(times), ms=round(sum(times), 2),
                          median_ms=round(statistics.median(times), 2))
                     for sql, times in sorted(by_sql.items(), key=lambda entry: -sum(entry[1]))],
            )
        if job:
            client.request("DELETE", f"/api/ai/jobs/{job}", json={}).raise_for_status()
        jobs = len(manager.jobs)
    after = database_state(app.engine)
    plans = explain(app.engine, plan_input) if args.explain else {}
    return dict(startup_ms=round(startup_ms, 3), health=health, ollama_activity=dict(activity),
                ai_jobs=jobs, endpoints=endpoints, database_before=before, database_after=after, plans=plans)


def run(args, workspace, url, postgres_pid):
    from alembic import command
    from alembic.config import Config

    workspace.configure(url)
    sys.path.insert(0, str(ROOT / "backend"))
    started = time.perf_counter()
    import main as app
    import_ms = 1000 * (time.perf_counter() - started)
    verify_fresh(app.engine, url)
    try:
        command.upgrade(Config(str(ROOT / "backend/alembic.ini")), "head")
        seed(app, args.events, SEED_END)
        app.queries.now = lambda: SEED_END
        if args.prepare == "vacuum-analyze" and postgres_pid:
            with app.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as c:
                c.exec_driver_sql("VACUUM (ANALYZE)")
        else:
            with app.engine.begin() as c:
                c.exec_driver_sql("ANALYZE")
        password = secrets.token_urlsafe()
        app.create_user("benchmark", password)
        register_trace(app.app, app.engine)
        result = dict(
            configuration=dict(method="dashboard-v2", dataset="phase4-shape-v1", database=args.database,
                               events=args.events, preparation=args.prepare, warmup=args.warmup, samples=args.samples,
                               modes=args.ai, requests=WORKLOADS, role="admin", fixture_clock=SEED_END.isoformat(),
                               platform=platform.platform(), cpu_count=os.cpu_count()),
            app_import_ms=round(import_ms, 3), modes={},
            source_sha256=hashlib.sha256((ROOT / "backend/queries.py").read_bytes()).hexdigest(),
        )
        for mode in args.ai:
            if mode in ("idle", "active"):
                from evaluate_ai import daemon, default_ollama
                server = daemon(workspace.path, args.ollama or default_ollama())
            else:
                server = nullcontext((None, None))
            print(f"Measuring {args.database} {args.events:,} {mode}", file=sys.stderr, flush=True)
            try:
                with server as (endpoint, process):
                    result["modes"][mode] = run_mode(
                        app, args, mode, "benchmark", password, 1, postgres_pid, endpoint,
                        process.pid if process else None,
                    )
            except InferenceUnavailable as error:
                result["modes"][mode] = dict(health=error.health, ollama_activity=error.activity,
                                            endpoints={}, measurement_error=str(error))
                print(f"Timing unavailable for {mode} ({error}).", file=sys.stderr, flush=True)
            except (SystemExit, OSError, subprocess.TimeoutExpired) as error:
                if mode not in ("idle", "active"):
                    raise
                result["modes"][mode] = dict(endpoints={}, measurement_error=type(error).__name__)
                print(f"Local daemon failed in {mode} ({type(error).__name__}).", file=sys.stderr, flush=True)
        if args.compare:
            previous = json.loads(args.compare.read_text(encoding="utf-8"))
            result["delta_ms"] = historical_delta(previous, result)
        return result
    finally:
        app.engine.dispose()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", choices=("sqlite", "postgresql"), required=True)
    parser.add_argument("--events", type=int, choices=(10000, 100000), required=True)
    parser.add_argument("--warmup", type=int, default=5)
    parser.add_argument("--samples", type=int, default=30)
    parser.add_argument("--ai", nargs="+", choices=("disabled", "idle", "active", "unavailable"), default=["disabled"])
    parser.add_argument("--prepare", choices=("analyze", "vacuum-analyze"), default="analyze")
    parser.add_argument("--explain", action="store_true")
    parser.add_argument("--postgres-bin", type=Path)
    parser.add_argument("--ollama")
    parser.add_argument("--ai-model", default="qwen2.5:1.5b", help="Installed Ollama tag for the AI workload.")
    parser.add_argument("--compare", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--check-targets", action="store_true", help="Exit nonzero when an idle or disabled target is missed.")
    args = parser.parse_args()
    if args.warmup < 5 or args.samples < 30 or len(set(args.ai)) != len(args.ai):
        parser.error("Use at least five warm-ups, 30 measured requests, and distinct AI modes.")
    if args.check_targets and (args.events != 100000 or not set(args.ai) & {"disabled", "idle"}):
        parser.error("--check-targets needs 100,000 events and a disabled or idle run.")
    if args.prepare == "vacuum-analyze" and args.database != "postgresql":
        parser.error("Vacuum preparation is specific to PostgreSQL.")
    if args.output and (args.output.suffix.lower() != ".json" or args.output.exists()):
        parser.error("Choose a new .json result path.")
    with temporary_workspace("dashboard") as workspace:
        cluster = postgres_cluster(workspace, args.postgres_bin) if args.database == "postgresql" else nullcontext(
            (workspace.sqlite("benchmark.db"), None)
        )
        with cluster as (url, pid):
            result = run(args, workspace, url, pid)
    result["targets"] = target_outcomes(result)
    if args.output:
        write_json(args.output, result)
        print(json.dumps({"output": str(args.output)}))
    else:
        print(json.dumps(result, allow_nan=False))
    if args.check_targets and any(
        not target["met"] for mode in ("disabled", "idle") for target in result["targets"].get(mode, {}).values()
    ):
        raise SystemExit("Dashboard benchmark missed a configured target.")


if __name__ == "__main__":
    main()
