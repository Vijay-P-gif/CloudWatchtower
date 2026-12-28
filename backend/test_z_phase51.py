"""Functional safeguards for the performance and local evaluation tools."""

import json
import asyncio
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest
import httpx
from sqlalchemy import create_engine, event, func

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from benchmark_dashboard import historical_delta, latency
from benchmark_resources import process_usage
from disposable import temporary_workspace, verify_fresh, write_json
from evaluate_ai import dashboard as evaluation_dashboard
from ollama_local import LocalError, Ollama, Settings
from test_app import m


def test_benchmark_metrics_and_baseline_compatibility():
    data = latency(range(1, 31))
    assert data["median_ms"] == 15.5 and data["p95_ms"] == 29
    assert data["min_ms"] == 1 and data["max_ms"] == 30 and data["stddev_ms"] > 0
    run = {"configuration": {"samples": 30}, "modes": {"disabled": {"endpoints": {"dashboard": data}}}}
    assert historical_delta(run, run) == {"disabled": {"dashboard": {"median_ms": 0, "p95_ms": 0}}}
    extra = {**run, "modes": {**run["modes"], "idle": run["modes"]["disabled"]}}
    assert historical_delta(run, extra) == historical_delta(run, run)
    with pytest.raises(ValueError, match="matching"):
        historical_delta({**run, "configuration": {"samples": 3}}, run)
    with pytest.raises(ValueError, match="matching"):
        historical_delta(run, {**extra, "configuration": {"samples": 30, "modes": ["idle", "disabled"]}})


def test_benchmark_comparison_skips_modes_without_measurements():
    endpoint = {"median_ms": 20, "p95_ms": 25}
    disabled = {"endpoints": {"dashboard": endpoint}}
    active = {**disabled, "database_before": {"version": "PostgreSQL 19", "shared_buffers": "32MB"}}
    measured = {"configuration": {}, "modes": {"disabled": disabled, "active": active}}
    unavailable = {**measured, "modes": {"disabled": disabled, "active": {"endpoints": {}}}}
    expected = {"disabled": {"dashboard": {"median_ms": 0, "p95_ms": 0}}}
    assert historical_delta(unavailable, measured) == expected
    assert historical_delta(measured, unavailable) == expected


@pytest.mark.skipif(os.name != "nt", reason="Process resource counters use Windows APIs")
def test_process_resource_samples_can_run_concurrently():
    with ThreadPoolExecutor(max_workers=4) as pool:
        samples = list(pool.map(process_usage, [os.getpid()] * 32))
    assert all(sample and sample["rss_mib"] > 0 for sample in samples)


def test_disposable_database_checks_before_connect(tmp_path):
    original = tmp_path / "application.db"
    with sqlite3.connect(original) as c:
        c.execute("CREATE TABLE sentinel (value TEXT)")
        c.execute("INSERT INTO sentinel VALUES ('preserve')")
    engine = create_engine(f"sqlite:///{original}")
    connections = []
    event.listen(engine, "connect", lambda *_: connections.append(True))
    with temporary_workspace("test-isolation") as workspace:
        expected = workspace.sqlite("evaluation.db")
        with pytest.raises(ValueError, match="engine"):
            verify_fresh(engine, expected)
        with pytest.raises(ValueError, match="engine"), evaluation_dashboard(expected):
            pytest.fail("Evaluator reached an engine outside its temporary workspace")
        assert connections == []
        assert not Path(expected.database).exists()
        for name in ("../escape.db", str(original), "unrelated.json"):
            with pytest.raises(ValueError):
                workspace.sqlite(name)
    engine.dispose()
    with sqlite3.connect(original) as c:
        assert c.execute("SELECT value FROM sentinel").fetchone() == ("preserve",)


def test_disposable_sidecars_and_exclusive_results(tmp_path):
    with temporary_workspace("test-sidecars") as workspace:
        url = workspace.sqlite("evaluation.db")
        root = workspace.path
        path = Path(url.database)
        sidecar = path.with_suffix(".db-wal")
        sidecar.write_bytes(b"existing sidecar")
        with pytest.raises(ValueError, match="already exists"):
            workspace.sqlite("evaluation.db")
        sidecar.unlink()
        engine = create_engine(url)
        try:
            verify_fresh(engine, url)
            with engine.connect() as c:
                c.exec_driver_sql("PRAGMA journal_mode=WAL")
                c.exec_driver_sql("CREATE TABLE scratch (value TEXT)")
                c.exec_driver_sql("INSERT INTO scratch VALUES ('synthetic')")
                c.commit()
                assert path.exists()
                assert sidecar.exists()
                assert sidecar.parent == root
            with pytest.raises(ValueError, match="already exists"):
                verify_fresh(engine, url)
        finally:
            engine.dispose()
    assert not root.exists()
    original = tmp_path / "original.json"
    write_json(original, {"keep": True})
    with pytest.raises(FileExistsError):
        write_json(original, {"replace": True})
    with pytest.raises(ValueError):
        write_json(tmp_path / "application.db", {"bad": True})
    assert json.loads(original.read_text()) == {"keep": True}


def test_offline_evaluation_ignores_application_database_and_cwd(tmp_path):
    old = tmp_path / "application.db"
    old.write_bytes(b"existing")
    output = tmp_path / "evaluation.json"
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/evaluate_ai.py"), "--output", str(output)],
        cwd=tmp_path, env=dict(os.environ, DATABASE_URL=f"sqlite:///{old}"),
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(output.read_text())["offline"]["scenarios"] == 30
    assert old.read_bytes() == b"existing"
    assert not list(tmp_path.glob("tower.db*"))


@pytest.mark.parametrize("region,source", [("", ""), ("ap-south-1", ""), ("", "iam.amazonaws.com"),
                                           ("unknown-test-region", "unknown-test-source")])
def test_consolidated_dashboard_preserves_scope_filters_and_counts(region, source):
    q = m.queries
    filters = q.Filter(region=region, source=source, start="2000-01-01T00:00:00+00:00")
    sql = []
    with m.engine.connect() as c:
        event.listen(c, "before_cursor_execute", lambda _c, _cur, statement, *_: sql.append(statement))
        overview = q.dashboard(c, m.scope, filters)
        assert len(sql) <= (10 if c.dialect.name == "postgresql" else 14)
        assert all("audit" not in statement.lower() and "security_searches" not in statement.lower()
                   for statement in sql)
        t = m.event_dimensions
        for key, expr in {
            "timeline": func.substr(t.c.time, 1, 13), "services": q.source_value(t),
            "regions": q.region_value(t), "operations": func.coalesce(t.c.name, "Unknown"),
            "outcomes": func.coalesce(t.c.outcome, "Unknown"),
        }.items():
            assert overview["charts"][key] == q.grouped(c, m.scope, t, expr, filters)
        assert overview["charts"]["severity"] == q.grouped(
            c, m.scope, m.findings, q.text_value(m.findings, "severity"), filters
        )
        assert overview["charts"]["findingTrend"] == q.grouped(
            c, m.scope, m.findings, func.substr(m.events.c.time, 1, 13), filters
        )
        assert overview["options"] == {
            "regions": q.grouped(c, m.scope, t, q.region_value(t)),
            "sources": q.grouped(c, m.scope, t, q.source_value(t)),
        }
        metrics = overview["metrics"]
        assert metrics["events"] == c.scalar(filters.apply(q.scope_query(t, m.scope, func.count()), t))
        assert metrics["actors"] == c.scalar(
            filters.apply(q.scope_query(t, m.scope, func.count(func.distinct(t.c.actor))), t)
        )


def test_disabled_manager_does_not_construct_a_provider(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Disabled AI touched the provider")

    monkeypatch.setattr(m.ai_api, "Ollama", forbidden)
    manager = m.ai_api.Manager(m.ai_log, Settings(enabled=False))
    assert manager.provider is None and not manager.jobs
    assert asyncio.run(manager.health()) == {"state": "disabled", "model": None}
    asyncio.run(manager.shutdown())


def test_local_transport_retries_only_initial_connection_failure():
    async def run():
        calls = []
        terminal = dict(message={"content": "{}"}, done=True, done_reason="stop",
                        load_duration=123_000_000, eval_count=7, private="untrusted")

        def connect_retry(request):
            calls.append(request.url.path)
            if len(calls) == 1:
                raise httpx.ConnectError("local daemon startup")
            return httpx.Response(200, content=json.dumps(terminal) + "\n")

        telemetry = {}
        provider = Ollama(Settings(), httpx.MockTransport(connect_retry))
        assert await provider.generate("{}", {}, lambda: None, telemetry.update) == "{}"
        assert calls == ["/api/chat", "/api/chat"]
        assert telemetry == {"load_duration": 123_000_000, "eval_count": 7}

        for status, text, expected in (
            (500, "model requires more system memory", "memory"),
            (503, "server is busy", "busy"),
            (404, "private model path", "model_missing"),
        ):
            calls.clear()

            def reject(request):
                calls.append(request.url.path)
                return httpx.Response(status, json={"error": text})

            provider = Ollama(Settings(), httpx.MockTransport(reject))
            with pytest.raises(LocalError, match="^unavailable$") as error:
                await provider.generate("{}", {}, lambda: None)
            assert error.value.status == status and error.value.detail == expected
            assert calls == ["/api/chat"]

    asyncio.run(run())


def test_empty_local_inventory_is_rechecked_once():
    async def run():
        replies = iter([[], [{"name": Settings.model, "size": 986061892}]])
        calls = []

        def tags(request):
            calls.append(request.url.path)
            return httpx.Response(200, json={"models": next(replies)})

        provider = Ollama(Settings(), httpx.MockTransport(tags))
        assert await provider.available()
        assert provider.readiness_detail is None
        assert calls == ["/api/tags", "/api/tags"]

    asyncio.run(run())
