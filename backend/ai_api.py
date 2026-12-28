"""Authenticated, in-memory advisory jobs backed by signed audit metadata."""

import asyncio
from collections import Counter, deque
from dataclasses import dataclass, field
import logging
import secrets
import time
from typing import Literal

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select

import ai_advice
import ai_evidence
import store
from ollama_local import LocalError, Ollama, Settings
from schema import event_dimensions, findings, incidents, ruleset

MESSAGES = {
    "unavailable": "The configured local Ollama model is unavailable.",
    "invalid": "The local model returned an invalid or unsupported response.",
    "timeout": "The local generation exceeded the configured time limit.",
    "audit_error": "The application could not record this advisory in the audit log.",
    "failed": "The local advisory could not be completed.",
    "connect": "CloudWatchtower could not reach the local Ollama service.",
    "model_missing": "The configured model is missing from Ollama's installed local models.",
    "inventory_empty": "Ollama returned an empty model list. Check its local model directory.",
    "memory": "Ollama could not allocate enough memory for this model.",
    "runner": "Ollama could not load or keep the local model running.",
    "busy": "Ollama is busy. Try again after the current generation finishes.",
    "interrupted": "The connection to Ollama was interrupted during the request.",
}
ACTIVE = {"queued", "generating", "validating"}


@dataclass
class Job:
    id: str
    owner: int
    scope: int
    username: str
    request: ai_advice.Start
    created: float = field(default_factory=time.monotonic)
    state: str = "queued"
    chunks: int = 0
    result: dict | None = None
    error: str | None = None
    feedback: str | None = None
    task: asyncio.Task | None = None
    prepared: bool = False
    cancel: bool = False
    finalizing: bool = False
    feedback_pending: bool = False
    ended: float | None = None
    provider_detail: str | None = None

    def public(self):
        return dict(id=self.id, state=self.state, chunks=self.chunks, result=self.result,
                    feedback=self.feedback, message=MESSAGES.get(self.provider_detail) or MESSAGES.get(self.error),
                    error=self.error)


class Manager:
    def __init__(self, audit, settings=None, provider=None):
        self.settings = settings or Settings.read()
        self.provider = provider
        if provider is None and self.settings.enabled and not self.settings.error:
            self.provider = Ollama(self.settings)
        self.audit = audit
        self.jobs = {}
        self.hits = {}
        self.slots = asyncio.Semaphore(self.settings.concurrency)
        self.admission = asyncio.Lock()
        self.health_lock = asyncio.Lock()
        self.cached_health = (0, False)
        self.cached_resources = (0, None)
        self.metrics = Counter()
        self.closing = False

    async def health(self, fresh=False):
        if not self.settings.enabled:
            return dict(state="disabled", model=None)
        if self.settings.error:
            return dict(state="configuration_error", model=None)
        async with self.health_lock:
            expires, ready = self.cached_health
            if fresh or expires <= time.monotonic():
                ready = await self.provider.available()
                self.cached_health = time.monotonic() + 10, ready
            expires, capacity = self.cached_resources
            if ready and not fresh and expires <= time.monotonic():
                capacity = await self.provider.resources()
                self.cached_resources = time.monotonic() + 10, capacity
        active = Counter(job.state for job in self.jobs.values() if job.state in ACTIVE)
        return dict(state="ready" if ready else "unavailable", model=self.settings.model,
                    running=active["generating"] + active["validating"], queued=active["queued"],
                    concurrency=self.settings.concurrency, outcomes=dict(self.metrics),
                    message=None if ready else MESSAGES.get(getattr(self.provider, "readiness_detail", None)),
                    resources=capacity if ready and not fresh else None)

    def prune(self):
        now = time.monotonic()
        for key, job in list(self.jobs.items()):
            if job.ended is not None and now - job.ended > 900:
                del self.jobs[key]
        for key, bucket in list(self.hits.items()):
            while bucket and now - bucket[0] >= 60:
                bucket.popleft()
            if not bucket:
                del self.hits[key]

    def budget(self, owner):
        self.prune()
        bucket = self.hits.get(owner)
        if ((bucket is not None and len(bucket) >= 6) or (bucket is None and len(self.hits) >= 256)):
            raise HTTPException(429, "AI request limit reached. Try again shortly.", headers={"Retry-After": "60"})
        self.hits.setdefault(owner, deque()).append(time.monotonic())

    def audit_job(self, c, job, action, outcome, validation, feedback=None):
        details = dict(target=job.request.target, targetKind=job.request.kind, aiTask=job.request.task,
                       jobId=job.id, model=self.settings.model, status=outcome, validation=validation,
                       durationMs=round(1000 * max(0, (job.ended or time.monotonic()) - job.created)))
        if job.request.kind == "incident":
            details["incident"] = job.request.target
        if feedback is not None:
            details["feedback"] = feedback
        self.audit(c, job, action, **details)

    def prepare(self, job):
        with store.engine.begin() as c:
            snapshot = ai_evidence.load(c, job.scope, job.request.kind, job.request.target, self.settings.evidence)
            if snapshot:
                self.audit_job(c, job, "AI request", "queued", "pending")
        return snapshot

    def record(self, job, action, outcome, validation, feedback=None):
        with store.engine.begin() as c:
            self.audit_job(c, job, action, outcome, validation, feedback)

    async def start(self, user, scope, request):
        if not self.settings.enabled or self.settings.error or self.closing:
            raise HTTPException(503, "Local AI is disabled or unavailable.")
        self.budget(user.id)
        await asyncio.to_thread(target_visible, scope, request.kind, request.target)
        if self.closing:
            raise HTTPException(503, "Local AI is shutting down.")
        if sum(j.state in ACTIVE for j in self.jobs.values()) >= self.settings.concurrency + self.settings.queue:
            raise HTTPException(429, "The local generation queue is full.")
        if len(self.jobs) >= 48:
            expired = next((key for key, job in self.jobs.items() if job.ended is not None and not job.feedback_pending), None)
            if expired is None:
                raise HTTPException(429, "The local advisory store is busy.")
            del self.jobs[expired]
        job = Job(secrets.token_urlsafe(18), user.id, scope, user.username, request)
        self.jobs[job.id] = job
        job.task = asyncio.create_task(self.run(job))
        return job

    async def run(self, job):
        result = None
        outcome, validation, error = "failed", "skipped", "failed"
        admitted = False
        try:
            # Finish the start transaction before handling cancellation or a terminal audit.
            async with self.admission:
                snapshot = await asyncio.to_thread(self.prepare, job)
            admitted = snapshot is not None
            job.prepared = True
            if not admitted:
                error = "not_found"
            elif job.cancel:
                outcome, error = "cancelled", None
            else:
                remaining = self.settings.timeout - (time.monotonic() - job.created)
                async with asyncio.timeout(max(0, remaining)), self.slots:
                    job.state = "generating"
                    if (await self.health(fresh=True))["state"] != "ready":
                        raise LocalError("unavailable", getattr(self.provider, "readiness_detail", None))
                    prompt, schema, evidence, options = ai_advice.envelope(
                        snapshot, job.request.task, job.request.focus, self.settings.context
                    )

                    def progress():
                        job.chunks += 1

                    content = await self.provider.generate(prompt, schema, progress)
                    job.state = "validating"
                    plan = ai_advice.validate(content, options)
                    result = ai_advice.render(snapshot, plan, evidence, job.request.focus)
                    outcome, validation, error = "complete", "passed", None
        except asyncio.CancelledError:
            outcome, error = "cancelled", None
        except TimeoutError:
            outcome, error = "timed_out", "timeout"
        except ai_advice.InvalidPlan:
            validation, error = "rejected", "invalid"
        except LocalError as exc:
            error = str(exc) if str(exc) in ("invalid", "unavailable") else "failed"
            job.provider_detail = exc.detail if error == "unavailable" and exc.detail in MESSAGES else None
            validation = "rejected" if error == "invalid" else "skipped"
        except Exception as exc:
            logging.error("Local advisory failed (%s)", type(exc).__name__)
        job.finalizing = True
        if admitted:
            try:
                await asyncio.to_thread(self.record, job, "AI result", outcome, validation)
            except Exception as exc:
                logging.error("Local advisory audit failed (%s)", type(exc).__name__)
                outcome, result, error = "failed", None, "audit_error"
                job.provider_detail = None
        job.result = result
        job.error = error
        job.state = outcome
        job.ended = time.monotonic()
        self.metrics[outcome] += 1

    def get(self, owner, scope, identifier):
        self.prune()
        job = self.jobs.get(identifier)
        if job is None or job.owner != owner or job.scope != scope or job.error == "not_found":
            raise HTTPException(404, "Investigation advisory not found.")
        return job

    @staticmethod
    def cancel(job):
        if job.state in ACTIVE and not job.cancel and not job.finalizing:
            job.cancel = True
            if job.prepared:
                job.task.cancel()

    async def shutdown(self):
        self.closing = True
        for job in self.jobs.values():
            self.cancel(job)
        await asyncio.gather(*(job.task for job in self.jobs.values()), return_exceptions=True)


class Feedback(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: Literal["helpful", "unhelpful"]


def authorized(c, scope, kind, target):
    base = findings.join(event_dimensions, event_dimensions.c.id == findings.c.event).join(
        ruleset, ruleset.c.id == findings.c.rule
    )
    if kind == "incident":
        base = base.join(incidents, incidents.c.finding == findings.c.id)
    identifier = incidents.c.id if kind == "incident" else findings.c.id
    return c.scalar(select(identifier).select_from(base).where(
        identifier == target, event_dimensions.c.scope == scope, ruleset.c.scope == scope
    ))


def target_visible(scope, kind, target):
    with store.engine.connect() as c:
        if not authorized(c, scope, kind, target):
            raise HTTPException(404, "Investigation record not found.")


def attach(app, auth, log):
    def manager(request: Request):
        manager = getattr(request.app.state, "local_ai", None)
        if manager is None:
            manager = request.app.state.local_ai = Manager(log)
        return manager

    @app.get("/api/ai/health")
    async def health(u=Depends(auth), ai=Depends(manager)):
        return await ai.health()

    @app.post("/api/ai/jobs", status_code=202)
    async def start(body: ai_advice.Start, u=Depends(auth), ai=Depends(manager)):
        if not body.valid_task():
            raise HTTPException(422, "Select an investigation task.")
        return (await ai.start(u, store.scope, body)).public()

    @app.get("/api/ai/jobs/{identifier}")
    async def status(identifier: str, u=Depends(auth), ai=Depends(manager)):
        job = ai.get(u.id, store.scope, identifier)
        if job.result:
            await asyncio.to_thread(target_visible, store.scope, job.request.kind, job.request.target)
        return job.public()

    @app.delete("/api/ai/jobs/{identifier}")
    async def cancel(identifier: str, u=Depends(auth), ai=Depends(manager)):
        job = ai.get(u.id, store.scope, identifier)
        ai.cancel(job)
        return dict(id=job.id, state=job.state, cancelling=job.cancel and job.state in ACTIVE)

    @app.post("/api/ai/jobs/{identifier}/feedback")
    async def feedback(identifier: str, body: Feedback, u=Depends(auth), ai=Depends(manager)):
        job = ai.get(u.id, store.scope, identifier)
        if job.state != "complete" or job.feedback_pending:
            raise HTTPException(409, "Feedback is available once the advisory completes.")
        if job.feedback != body.value:
            job.feedback_pending = True
            try:
                await asyncio.to_thread(target_visible, store.scope, job.request.kind, job.request.target)
                await asyncio.to_thread(ai.record, job, "AI feedback", "complete", "passed", body.value)
                job.feedback = body.value
            finally:
                job.feedback_pending = False
        return dict(feedback=job.feedback)
