"""Measure authenticated dashboard and list endpoints against disposable synthetic data."""

import argparse
import ctypes
import json
import os
import secrets
import statistics
import sys
import tempfile
import time
from pathlib import Path


def peak_mib():
    if sys.platform != "win32":
        import resource

        divisor = 1024**2 if sys.platform == "darwin" else 1024
        return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / divisor, 1)
    from ctypes import wintypes

    class Memory(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD)] + [
            (name, ctypes.c_size_t)
            for name in ("peak", "rss", "a", "b", "c", "d", "e", "f", "g")
        ]

    call = ctypes.windll.psapi.GetProcessMemoryInfo
    call.argtypes = [wintypes.HANDLE, ctypes.POINTER(Memory), wintypes.DWORD]
    proc = ctypes.windll.kernel32.GetCurrentProcess
    proc.restype = wintypes.HANDLE
    memory = Memory()
    memory.cb = ctypes.sizeof(memory)
    if not call(proc(), ctypes.byref(memory), memory.cb):
        raise ctypes.WinError()
    return round(memory.peak / 1024**2, 1)


def seed(app, count, end, *, analyze=False):
    from events import fixtures, parse, timedelta

    template = parse(list(fixtures())[0], True)
    with app.engine.begin() as c:
        app.add(c, app.connections, id=1, mode="demo")
        rule = app.add(c, app.ruleset, scope=1, code="1", data={"enabled": True})
        for start in range(0, count, 1000):
            batch = []
            for index in range(start, min(start + 1000, count)):
                t = (end - timedelta(seconds=index * 5)).isoformat()
                data = dict(
                    template,
                    eventId=f"bench-{index}",
                    time=t,
                    region=("ap-south-1", "us-east-1")[index % 2],
                    source=(
                        "iam.amazonaws.com",
                        "ec2.amazonaws.com",
                        "s3.amazonaws.com",
                    )[index % 3],
                )
                batch.append(dict(scope=1, key=f"bench/{index}", time=t, data=data))
            ids = c.execute(
                app.events.insert().returning(
                    app.events.c.id, sort_by_parameter_order=True
                ),
                batch,
            ).scalars()
            signals = [
                dict(
                    event=eid,
                    rule=rule,
                    status="New",
                    data={
                        "severity": "High",
                        "guidance": "Review",
                        "evidence": [item["data"]["eventId"]],
                    },
                )
                for item, eid in zip(batch, ids)
                if (eid % 20) == 0
            ]
            if signals:
                c.execute(app.findings.insert(), signals)
        if analyze:
            c.exec_driver_sql("ANALYZE")


def run(args, directory):
    os.environ.update(
        MODE="demo",
        CLOUDTRAIL_AUTO_POLL="0",
        DATABASE_URL=os.getenv("BENCHMARK_DATABASE_URL")
        or f"sqlite:///{directory}/bench.db",
        AUDIT_KEY_FILE=f"{directory}/audit.key",
    )
    sys.path.insert(0, str(args.backend.resolve()))
    from alembic import command
    from alembic.config import Config
    from fastapi.testclient import TestClient
    from sqlalchemy import event, inspect
    from events import now
    import main as app

    if inspect(app.engine).get_table_names():
        raise SystemExit("Benchmark requires an empty dedicated database")
    command.upgrade(Config(str(args.backend.resolve() / "alembic.ini")), "head")
    seed(app, args.events, now(), analyze=True)
    if args.export:
        from report_stream import stream

        before = peak_mib()
        started = time.perf_counter()
        with app.engine.connect() as connection:
            length = sum(
                len(block) for block in stream(connection, 1, "Weekly", args.export)
            )
        print(
            json.dumps(
                dict(
                    database=app.engine.dialect.name,
                    events=args.events,
                    export=args.export,
                    bytes=length,
                    ms=round(1000 * (time.perf_counter() - started), 1),
                    baseline_peak_mib=before,
                    peak_mib=peak_mib(),
                )
            )
        )
        app.engine.dispose()
        return
    password = secrets.token_urlsafe()
    app.create_user("benchmark", password)
    client = TestClient(app.app, headers={"X-Tower": "1"})
    assert client.post(
        "/api/login", json={"username": "benchmark", "password": password}
    ).is_success
    measurements = {}
    timings = []

    @event.listens_for(app.engine, "before_cursor_execute")
    def time_query(_c, _cur, _sql, _params, context, _many):
        context.query_started = time.perf_counter()

    @event.listens_for(app.engine, "after_cursor_execute")
    def finish_query(_c, _cur, sql, _params, context, _many):
        timings.append((time.perf_counter() - context.query_started, sql))

    before = peak_mib()
    workloads = [
        ("summary", "/api/dashboard/summary"),
        ("first_page", "/api/events?limit=50"),
        ("search_page", "/api/events?limit=50&q=iam.amazonaws.com"),
        (
            "dashboard",
            "/api/dashboard/workspace" if args.baseline else "/api/dashboard/overview",
        ),
    ]
    if hasattr(app, "phase4_api"):
        workloads.append(("indexed_search", "/api/siem/search"))
    for name, path in workloads:
        samples = []
        timings.clear()
        for _ in range(args.samples):
            started = time.perf_counter()
            response = (
                client.post(
                    path, json={"filters": {"source": "iam.amazonaws.com"}, "limit": 50}
                )
                if name == "indexed_search"
                else client.get(path)
            )
            samples.append(1000 * (time.perf_counter() - started))
            response.raise_for_status()
            size = len(response.content)
            del response
        measurements[name] = dict(
            ms=round(statistics.median(samples), 1),
            bytes=size,
            queries=len(timings) // args.samples,
        )
        if args.profile_sql and timings:
            elapsed, statement = max(timings)
            print(
                f"{name} slowest SQL: {elapsed * 1000:.1f} ms\n{statement}",
                file=sys.stderr,
            )
    plan = []
    if hasattr(app, "phase4_api"):
        from sqlalchemy import select

        ix = app.event_dimensions
        with app.engine.connect() as c:
            tracked = (
                select(ix.c.id, ix.c.time)
                .where(ix.c.scope == 1, ix.c.source == "iam.amazonaws.com")
                .order_by(ix.c.time.desc(), ix.c.id.desc())
                .limit(51)
            )
            sql = str(
                tracked.compile(
                    dialect=c.dialect, compile_kwargs={"literal_binds": True}
                )
            )
            command = (
                "EXPLAIN QUERY PLAN " if c.dialect.name == "sqlite" else "EXPLAIN "
            )
            plan = [str(row[-1]) for row in c.exec_driver_sql(command + sql)]
    print(
        json.dumps(
            dict(
                phase="baseline" if args.baseline else "optimized",
                database=app.engine.dialect.name,
                events=args.events,
                samples=args.samples,
                baseline_peak_mib=before,
                peak_mib=peak_mib(),
                endpoints=measurements,
                indexed_plan=plan,
            )
        )
    )
    app.engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--backend", type=Path, default=Path(__file__).resolve().parents[1] / "backend"
    )
    parser.add_argument("--events", type=int, choices=(10000, 100000), required=True)
    parser.add_argument("--samples", type=int, default=3)
    parser.add_argument("--baseline", action="store_true")
    parser.add_argument("--profile-sql", action="store_true")
    parser.add_argument("--export", choices=("csv", "pdf"))
    with tempfile.TemporaryDirectory(prefix="tower-benchmark-") as directory:
        try:
            run(parser.parse_args(), directory)
        finally:
            if "main" in sys.modules:
                sys.modules["main"].engine.dispose()
