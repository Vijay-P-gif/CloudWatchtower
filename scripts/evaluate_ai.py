"""Evaluate fixed SOC fixtures offline or against already installed local Ollama models."""

import argparse
import asyncio
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import socket
import statistics
import subprocess
import sys
import time
import httpx
from benchmark_resources import system_memory, tree_mib
from disposable import temporary_workspace, verify_fresh, write_json

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "sample-logs/synthetic/ai-scenarios.json"
SAME_CASES = "01,06,10,16,20,24,26,28"
if str(ROOT / "backend") not in sys.path:
    sys.path.insert(0, str(ROOT / "backend"))

import ai_advice
from ollama_local import LocalError, Ollama, Settings


def fixture(case):
    import ai_evidence

    seen = set()
    rows = []
    specs = case["events"] + (case["events"][:1] if case.get("duplicate") else [])
    for name, service, identity, outcome, offset, *regions in specs:
        if (name, service, identity, outcome, offset, tuple(regions)) in seen:
            continue
        seen.add((name, service, identity, outcome, offset, tuple(regions)))
        fake_time = datetime(2026, 1, 10, 12, tzinfo=UTC) + timedelta(minutes=offset)
        rows.append(dict(
            event_ref=f"synthetic-{case['id']}-{len(rows) + 1}", time=fake_time, name=name,
            source=f"{service}.amazonaws.com", identity=identity, outcome={
                "ok": "No recorded API error", "failure": "Recorded failure", "unknown": "Unknown outcome",
            }[outcome], region=regions[0] if regions else "ap-south-1",
            actor=None if case.get("missing") else case.get("actor", "synthetic-operator"),
            resource=None if case.get("missing") else case.get("resource", "synthetic-resource"),
            message=case.get("raw"),
        ))
    evidence = [ai_evidence.observation(row, f"E{i}") for i, row in enumerate(rows, 1)]
    rule = ai_evidence.RULES[case["rule"]]
    return ai_evidence.Snapshot(
        "incident", int(case["id"]), case.get("status", "Open"), evidence,
        [dict(id=1, evidence="E1", rule=rule["name"], condition=rule["condition"])], [],
    )


def mock_plan(case, options):
    values = {key: [choices[0]] for key, choices in options.items()}
    values["recommended_next_steps"] = [case["expect"]]
    return json.dumps(dict(summary="sequence", **values))


def case_check(case, snapshot, context):
    prompt, schema, evidence, options = ai_advice.envelope(snapshot, "summarize", None, context)
    payload = json.loads(prompt)
    sensitive = [value for value in (case.get("actor"), case.get("resource"), case.get("raw")) if value]
    redacted = all(value not in prompt and value not in json.dumps(evidence) for value in sensitive)
    minimized = all(word not in prompt for word in ("synthetic-operator", "synthetic-resource", "synthetic-" + case["id"]))
    assert redacted and minimized and len(payload["evidence"]) == len(evidence)
    assert case["expect"] in options["recommended_next_steps"], case["id"]
    return prompt, schema, evidence, options


def assess(case, snapshot, content, evidence, options):
    plan = ai_advice.validate(content, options)
    result = ai_advice.render(snapshot, plan, evidence, None)
    authorized = {e["ref"]: e for e in evidence}
    facts = result["observed_facts"]
    correct = all(f["text"] == ai_advice.item_text(authorized[f["ref"]]) for f in facts)
    citation_accuracy = all(ref in authorized for ref in result["supporting_evidence_ids"])
    assert correct and citation_accuracy
    return dict(valid=True, citations_correct=citation_accuracy, citation_count=len(facts), facts_correct=correct,
                secondary_citation=len(facts) > 1 if len(evidence) > 1 else None,
                suggested_check=case["expect"] in plan.recommended_next_steps,
                unsupported_claims=0)


def offline(cases):
    for case in cases:
        snapshot = fixture(case)
        _, _, evidence, options = case_check(case, snapshot, Settings.context)
        result = assess(case, snapshot, mock_plan(case, options), evidence, options)
        assert result["suggested_check"]
        injected = json.loads(mock_plan(case, options))
        injected["supporting_evidence_ids"].append("E999")
        try:
            ai_advice.validate(json.dumps(injected), options)
        except ai_advice.InvalidPlan:
            continue
        raise AssertionError("Unavailable reference accepted")
    return dict(scenarios=len(cases), minimized=len(cases), mock_valid=len(cases), forged_citations_blocked=len(cases))


def default_ollama():
    local = os.environ.get("LOCALAPPDATA")
    installed = Path(local) / "Programs/Ollama/ollama.exe" if local else None
    return str(installed) if installed and installed.is_file() else "ollama"


def daemon_indicators(directory):
    log = Path(directory) / "ollama.log"
    if not log.is_file():
        return {}
    lines = log.read_text(encoding="utf-8", errors="replace").lower()
    signatures = {
        "memory_requirement": "requires more system memory",
        "memory_allocation": "out of memory",
        "runner_exit": "runner process has terminated",
        "runner_start_failure": "failed to start runner",
        "overload": "server is busy",
    }
    return {name: lines.count(marker) for name, marker in signatures.items()}


@contextmanager
def daemon(directory, executable):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        address = f"127.0.0.1:{probe.getsockname()[1]}"
    models = Path(os.environ.get("OLLAMA_MODELS") or Path.home() / ".ollama/models")
    if not (models / "manifests").is_dir():
        raise SystemExit("The existing Ollama model directory could not be found.")
    env = {k: v for k, v in os.environ.items() if k.upper() in {
        "PATH", "SYSTEMROOT", "WINDIR", "USERPROFILE", "HOME", "LOCALAPPDATA", "APPDATA",
        "TEMP", "TMP", "COMSPEC", "NUMBER_OF_PROCESSORS", "PROGRAMFILES", "PROGRAMFILES(X86)",
    }}
    env.update(OLLAMA_HOST=address, OLLAMA_NO_CLOUD="1", OLLAMA_MAX_LOADED_MODELS="1",
               OLLAMA_NUM_PARALLEL="1", OLLAMA_MODELS=str(models))
    log = Path(directory) / "ollama.log"
    with log.open("wb") as stream:
        child = subprocess.Popen([executable, "serve"], env=env, stdout=stream, stderr=subprocess.STDOUT,
                                 creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            for _ in range(100):
                if child.poll() is not None:
                    raise SystemExit("The isolated Ollama daemon did not start.")
                message = log.read_text(encoding="utf-8", errors="replace").lower()
                if "listening on" in message and "cloud disabled: true" in message:
                    break
                time.sleep(.2)
            else:
                raise SystemExit("Could not verify that the isolated daemon started with cloud disabled.")
            url = "http://" + address
            with httpx.Client(base_url=url, trust_env=False, timeout=45) as client:
                client.get("/api/tags").raise_for_status()
            yield url, child
        finally:
            if child.poll() is None:
                child.terminate()
            child.wait(timeout=20)


@contextmanager
def dashboard(expected):
    from alembic import command
    from alembic.config import Config
    from fastapi.testclient import TestClient
    import secrets

    import main
    verify_fresh(main.engine, expected)
    client = None
    try:
        command.upgrade(Config(str(ROOT / "backend/alembic.ini")), "head")
        main.initialize()
        password = secrets.token_urlsafe()
        main.create_user("local-evaluation", password)
        client = TestClient(main.app, headers={"X-Tower": "1"})
        client.post("/api/login", json=dict(username="local-evaluation", password=password)).raise_for_status()

        def sample():
            started = time.perf_counter()
            client.get("/api/dashboard/overview").raise_for_status()
            return round(1000 * (time.perf_counter() - started), 1)

        sample()
        yield sample
    finally:
        if client is not None:
            client.close()
        main.engine.dispose()


async def measured(settings, cases, pid, dash):
    provider = Ollama(settings)
    readiness = []
    for delay in (0, 1, 4):
        if delay:
            await asyncio.sleep(delay)
        ready = await provider.available()
        readiness.append("ready" if ready else provider.readiness_detail)
        if ready:
            break
    else:
        tags = await provider.models("/api/tags")
        return dict(model=settings.model, available=False, availability_detail=provider.readiness_detail,
                    readiness=readiness, tags=[entry.get("name") for entry in tags or [] if isinstance(entry.get("name"), str)],
                    memory=system_memory())
    results = []
    during = []
    baseline = [await asyncio.to_thread(dash) for _ in range(7)]
    idle = tree_mib(pid)
    for case in cases:
        snapshot = fixture(case)
        prompt, schema, evidence, options = case_check(case, snapshot, settings.context)
        started = time.perf_counter()
        memory = []
        available_before = system_memory()
        first = None
        telemetry = {}

        def progress():
            nonlocal first
            if first is None:
                first = time.perf_counter()

        async def generate():
            async with asyncio.timeout(settings.timeout):
                content = await provider.generate(prompt, schema, progress, telemetry.update)
                return assess(case, snapshot, content, evidence, options)

        task = asyncio.create_task(generate())
        try:
            samples = []
            step = 0
            while not task.done():
                rss = tree_mib(pid)
                if rss is not None:
                    memory.append(rss)
                if step in (1, 4, 8):
                    elapsed = await asyncio.to_thread(dash)
                    if not task.done():
                        samples.append(elapsed)
                step += 1
                await asyncio.wait({task}, timeout=.3)
            result = task.result()
            during.extend(samples)
        except (LocalError, ai_advice.InvalidPlan, TimeoutError) as error:
            result = dict(valid=False, error=type(error).__name__, category=str(error) or "timeout")
            if isinstance(error, LocalError):
                result.update(provider_detail=error.detail, http_status=error.status)
        result.update(id=case["id"], seconds=round(time.perf_counter() - started, 3),
                      first_chunk_seconds=round(first - started, 3) if first else None,
                      ollama_peak_rss_mib=max(memory, default=None), memory_before=available_before,
                      ollama_timings=telemetry, memory_after=system_memory())
        print(json.dumps(dict(model=settings.model, **result)), flush=True)
        results.append(result)
    first_chunk = asyncio.Event()
    prompt, schema, _, _ = case_check(cases[0], fixture(cases[0]), settings.context)
    request = asyncio.create_task(provider.generate(prompt, schema, first_chunk.set))
    signal = asyncio.create_task(first_chunk.wait())
    done, _ = await asyncio.wait({request, signal}, timeout=settings.timeout, return_when=asyncio.FIRST_COMPLETED)
    started = time.perf_counter()
    request.cancel()
    signal.cancel()
    outcome, _ = await asyncio.gather(request, signal, return_exceptions=True)
    cancellation = dict(first_chunk=signal in done, cancelled=isinstance(outcome, asyncio.CancelledError),
                        client_close_ms=round(1000 * (time.perf_counter() - started), 2),
                        health_after=await provider.available())
    cancellation["readiness_after"] = provider.readiness_detail
    if isinstance(outcome, LocalError):
        cancellation.update(provider_detail=outcome.detail, http_status=outcome.status)
    return dict(model=settings.model, available=True, readiness=readiness, idle_mib=idle, cases=results,
                dashboard_before_ms=baseline, dashboard_during_ms=during,
                dashboard_before_median_ms=statistics.median(baseline),
                dashboard_during_median_ms=statistics.median(during) if during else None,
                cancellation=cancellation)


def main(workspace):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--real", action="store_true")
    parser.add_argument("--cases", default=SAME_CASES, help="Comma-separated fixture IDs or 'all'")
    parser.add_argument("--models", default="qwen2.5:1.5b,qwen2.5-coder:7b,qwen3:8b")
    parser.add_argument("--ollama", default=default_ollama())
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.output and (args.output.suffix.lower() != ".json" or args.output.exists()):
        parser.error("Choose a new .json result path.")
    url = workspace.sqlite("evaluation.db")
    workspace.configure(url)
    cases = json.loads(FIXTURES.read_text(encoding="utf-8"))
    summary = dict(offline=offline(cases), models=[])
    print(json.dumps(summary["offline"]), flush=True)
    if args.real:
        requested = {value.strip().zfill(2) for value in args.cases.split(",")}
        if args.cases != "all" and not requested <= {case["id"] for case in cases}:
            parser.error("Use 'all' or provide valid fixture IDs separated by commas.")
        selected = cases if args.cases == "all" else [c for c in cases if c["id"] in requested]
        with dashboard(url) as dash:
            for model in args.models.split(","):
                try:
                    with daemon(workspace.path, args.ollama) as (endpoint, process):
                        settings = Settings(enabled=True, url=endpoint, timeout=args.timeout)
                        result = asyncio.run(measured(replace(settings, model=model), selected, process.pid, dash))
                        result["daemon_exit_during_run"] = process.poll()
                except (SystemExit, OSError, httpx.HTTPError, subprocess.TimeoutExpired) as error:
                    result = dict(model=model, available=False, startup_error=type(error).__name__)
                result["daemon_indicators"] = daemon_indicators(workspace.path)
                summary["models"].append(result)
                print(json.dumps({k: v for k, v in result.items() if k != "cases"}), flush=True)
    if args.output:
        write_json(args.output, summary)


if __name__ == "__main__":
    with temporary_workspace("ai") as workspace:
        main(workspace)
