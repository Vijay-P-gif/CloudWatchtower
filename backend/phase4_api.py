"""HTTP entry points for SIEM workflows, exports and audit checkpoints."""

from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select

import attack
import audit_checkpoint
import correlation
import export_jobs
import queries
import store
from report_stream import FORMATS
from reporting import kinds
from schema import (
    correlation_cases,
    correlation_evidence,
    correlations,
    event_dimensions as index,
)
from schema import events, findings, incidents, ruleset, searches, timeline_notes, users
from security_search import (
    EventFilters,
    SavedSearch,
    SearchRequest,
    configurations,
    execute,
    personal,
    redact,
    remember,
)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class CorrelationRule(Strict):
    enabled: bool | None = None
    threshold: int | None = Field(None, ge=1, le=50, strict=True)
    window: int | None = Field(None, ge=30, le=86400, strict=True)


class CorrelationAction(Strict):
    status: Literal["Open", "Investigating", "Resolved", "False Positive"]


class Replay(Strict):
    hours: int = Field(24, ge=1, le=2160, strict=True)
    after: int = Field(0, ge=0, le=2**31 - 1)
    until: str | None = Field(None, max_length=40)


class CaseAction(Strict):
    owner: int = Field(gt=0, le=2**31 - 1)
    title: str = Field(min_length=2, max_length=120)
    incident: int | None = Field(None, gt=0, le=2**31 - 1)


class TimelineRequest(Strict):
    pivot: Literal["all", "actor", "resource", "ip"] = "all"
    hours: int = Field(24, ge=1, le=720, strict=True)
    cursor: str | None = Field(None, max_length=220)
    start: str | None = Field(None, max_length=40)
    end: str | None = Field(None, max_length=40)


class Note(Strict):
    text: str = Field(min_length=1, max_length=1000)


class Export(Strict):
    kind: Literal[
        "Daily", "Weekly", "Incident", "IAM", "Failures", "Executive", "Coverage"
    ]
    format: Literal["csv", "pdf", "json"]
    incident: int | None = Field(None, gt=0, le=2**31 - 1)


def attach(app: FastAPI, auth, db, allow, log):
    def signal(c, identifier):
        row = correlation.entry(c, store.scope, identifier)
        if not row:
            raise HTTPException(404, "Correlation missing")
        return row

    @app.post("/api/siem/search")
    def search(body: SearchRequest, u=Depends(auth), c=Depends(db)):
        try:
            result = execute(c, store.scope, body)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        if body.cursor is None:
            remember(c, store.scope, u.id, body.filters)
        return result

    @app.get("/api/siem/searches")
    def find_searches(u=Depends(auth), c=Depends(db)):
        return dict(
            history=configurations(c, store.scope, u.id, False),
            saved=configurations(c, store.scope, u.id, True),
        )

    @app.post("/api/siem/searches", status_code=201)
    def save_search(body: SavedSearch, u=Depends(auth), c=Depends(db)):
        try:
            return {"id": remember(c, store.scope, u.id, body.filters, body.name)}
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.delete("/api/siem/searches/{identifier}")
    def delete_search(identifier: int, u=Depends(auth), c=Depends(db)):
        result = c.execute(
            searches.delete().where(
                searches.c.id == identifier,
                searches.c.scope == store.scope,
                searches.c.owner == u.id,
            )
        )
        if not result.rowcount:
            raise HTTPException(404, "Search missing")
        return {}

    @app.get("/api/siem/coverage")
    def coverage(u=Depends(auth), c=Depends(db)):
        mapped = []
        for row in c.execute(
            select(ruleset.c.code, ruleset.c.data)
            .where(ruleset.c.scope == store.scope)
            .order_by(ruleset.c.id)
        ):
            mapped.append(
                dict(
                    group="Detection",
                    code=row.code,
                    name=row.data["name"],
                    enabled=row.data["enabled"],
                    mappings=attack.mappings("detections", row.code),
                )
            )
        for rule in correlation.settings(c, store.scope).values():
            mapped.append(dict(group="Correlation", **rule))
        return dict(
            version=attack.RELEASE,
            source=attack.SOURCE,
            rules=mapped,
            mapped=sum(bool(rule["mappings"]) for rule in mapped),
            total=len(mapped),
        )

    @app.get("/api/siem/correlations/rules")
    def rule_list(u=Depends(auth), c=Depends(db)):
        return list(correlation.settings(c, store.scope).values())

    @app.patch("/api/siem/correlations/rules/{code}")
    def configure(code: str, body: CorrelationRule, u=Depends(auth), c=Depends(db)):
        allow(u, True)
        if code not in correlation.RULES:
            raise HTTPException(404, "Rule missing")
        if (
            body.threshold is not None
            and code
            in ("multi-region", "resource-alerts", "repeated-denial", "login-recovery")
            and body.threshold < 2
        ):
            raise HTTPException(422, "Choose a threshold of at least two")
        store.lock_scope(c)
        correlation.save_rule(c, store.scope, code, body.model_dump(exclude_none=True))
        log(c, u, "Updated correlation rule " + code, enabled=body.enabled)
        return {}

    @app.post("/api/siem/correlations/replay")
    def replay(body: Replay, u=Depends(auth), c=Depends(db)):
        allow(u, True)
        store.lock_scope(c)
        try:
            end = store.stamp(body.until) if body.until else store.now()
        except (ValueError, TypeError):
            raise HTTPException(422, "Invalid replay time") from None
        if end > store.now():
            raise HTTPException(422, "Replay time cannot be in the future")
        start = (end - store.timedelta(hours=body.hours)).isoformat()
        ids = list(
            c.scalars(
                select(index.c.id)
                .where(
                    index.c.scope == store.scope,
                    index.c.id > body.after,
                    index.c.time.between(start, end.isoformat()),
                    index.c.account.is_not(None),
                )
                .order_by(index.c.id)
                .limit(1001)
            )
        )
        correlation.process(c, store.scope, ids[:1000])
        log(c, u, "Replayed correlation input", count=min(1000, len(ids)))
        return dict(
            processed=min(1000, len(ids)),
            after=ids[999] if len(ids) > 1000 else None,
            until=end.isoformat(),
        )

    @app.get("/api/siem/correlations")
    def signals(
        offset: int = Query(0, ge=0, le=1_000_000), u=Depends(auth), c=Depends(db)
    ):
        rows = c.execute(
            select(correlations)
            .where(correlations.c.scope == store.scope)
            .order_by(correlations.c.last.desc(), correlations.c.id.desc())
            .offset(offset)
            .limit(31)
        ).all()
        return dict(
            items=[correlation.encode(row) for row in rows[:30]], more=len(rows) > 30
        )

    @app.get("/api/siem/correlations/{identifier}")
    def detail(identifier: int, u=Depends(auth), c=Depends(db)):
        return correlation.details(c, store.scope, signal(c, identifier))

    @app.patch("/api/siem/correlations/{identifier}")
    def disposition(
        identifier: int, body: CorrelationAction, u=Depends(auth), c=Depends(db)
    ):
        allow(u)
        store.lock_scope(c)
        row = signal(c, identifier)
        c.execute(
            correlations.update()
            .where(correlations.c.id == row.id)
            .values(status=body.status)
        )
        log(
            c,
            u,
            "Updated correlation disposition",
            target=row.id,
            fromStatus=row.status,
            toStatus=body.status,
        )
        return {}

    @app.post("/api/siem/correlations/{identifier}/incident")
    def case(identifier: int, body: CaseAction, u=Depends(auth), c=Depends(db)):
        allow(u)
        store.lock_scope(c)
        row = signal(c, identifier)
        linked = c.scalar(
            select(correlation_cases.c.incident).where(
                correlation_cases.c.correlation == row.id
            )
        )
        if linked:
            return {"id": linked, "existing": True}
        if row.status == "False Positive":
            raise HTTPException(409, "Reopen the correlation before linking a case")
        proof = select(correlation_evidence.c.event).where(
            correlation_evidence.c.correlation == row.id
        )
        eligible = correlation.incident_scope(store.scope, row.account)
        if body.incident:
            linked = c.scalar(
                eligible.with_only_columns(incidents.c.id).where(
                    incidents.c.id == body.incident
                )
            )
            if not linked:
                raise HTTPException(404, "Case missing in this AWS account")
        else:
            linked = c.scalar(
                eligible.with_only_columns(incidents.c.id)
                .where(findings.c.event.in_(proof))
                .order_by(incidents.c.id)
                .limit(1)
            )
        existing = bool(linked)
        if not linked:
            alert = c.scalar(
                select(findings.c.id)
                .join(index, findings.c.event == index.c.id)
                .where(
                    findings.c.event.in_(proof),
                    index.c.scope == store.scope,
                    index.c.account == row.account,
                )
                .order_by(findings.c.id)
                .limit(1)
            )
            if not alert:
                raise HTTPException(
                    409,
                    "Link an existing case when the correlation has no detection finding",
                )
            if not c.scalar(
                select(users.c.id).where(
                    users.c.id == body.owner, users.c.active.is_(True)
                )
            ):
                raise HTTPException(422, "Select an active owner")
            title = redact(body.title.strip())
            if len(title) < 2:
                raise HTTPException(422, "Enter a case title")
            linked = store.add(
                c,
                incidents,
                finding=alert,
                owner=body.owner,
                status="Open",
                time=store.clock(),
                data={"title": title},
            )
        store.add(c, correlation_cases, correlation=row.id, incident=linked)
        log(c, u, "Linked correlation to incident", incident=linked, target=row.id)
        return {"id": linked, "existing": existing}

    def timeline_seed(c, identifier):
        row = c.execute(
            select(index).where(index.c.id == identifier, index.c.scope == store.scope)
        ).first()
        if row is None:
            raise HTTPException(404, "Event missing")
        return row

    @app.post("/api/siem/timeline/{identifier}")
    def timeline(
        identifier: int, body: TimelineRequest, u=Depends(auth), c=Depends(db)
    ):
        seed = timeline_seed(c, identifier)
        distance = store.timedelta(hours=body.hours)
        try:
            lower = (
                store.stamp(body.start)
                if body.start
                else store.stamp(seed.time) - distance
            )
            upper = (
                store.stamp(body.end) if body.end else store.stamp(seed.time) + distance
            )
            filters = EventFilters(start=lower, end=upper)
        except (ValueError, TypeError):
            raise HTTPException(422, "Invalid timeline range") from None
        columns = ("actor", "resource", "ip") if body.pivot == "all" else (body.pivot,)
        related = [
            index.c[name] == getattr(seed, name)
            for name in columns
            if getattr(seed, name)
        ]
        from security_search import safe_event

        extra = (
            (index.c.account == seed.account) & or_(index.c.id == identifier, *related)
            if seed.account
            else index.c.id == identifier
        )
        try:
            result = execute(
                c,
                store.scope,
                SearchRequest(filters=filters, cursor=body.cursor, sort="oldest"),
                extra=extra,
                binding=f"{identifier}:{body.pivot}",
            )
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        found = [r["id"] for r in result["items"]] + [identifier]
        alerts_query = (
            queries.base("findings", store.scope)
            .where(findings.c.event.in_(found))
            .order_by(findings.c.id.desc())
            .limit(100)
        )
        alerts = queries.read(c, "findings", alerts_query)
        via_correlation = (
            select(correlation_cases.c.incident)
            .join(
                correlation_evidence,
                correlation_evidence.c.correlation == correlation_cases.c.correlation,
            )
            .where(correlation_evidence.c.event.in_(found))
        )
        cases = queries.read(
            c,
            "incidents",
            queries.base("incidents", store.scope)
            .where(
                or_(
                    incidents.c.finding.in_([r["id"] for r in alerts]),
                    incidents.c.id.in_(via_correlation),
                )
            )
            .order_by(incidents.c.id.desc())
            .limit(100),
        )
        notes = c.execute(
            select(timeline_notes, users.c.username)
            .join(users, users.c.id == timeline_notes.c.owner)
            .where(
                timeline_notes.c.scope == store.scope,
                timeline_notes.c.event == identifier,
            )
            .order_by(timeline_notes.c.id.desc())
            .limit(100)
        )
        return dict(
            result,
            seed=safe_event(queries.one(c, store.scope, "events", identifier)),
            alerts=alerts,
            incidents=cases,
            notes=[
                dict(id=r.id, author=r.username, time=r.time, text=r.data["text"])
                for r in notes
            ],
        )

    @app.post("/api/siem/timeline/{identifier}/notes", status_code=201)
    def add_note(identifier: int, body: Note, u=Depends(auth), c=Depends(db)):
        allow(u)
        timeline_seed(c, identifier)
        text = redact(body.text.strip())
        if not text:
            raise HTTPException(422, "Enter an investigation note")
        note = store.add(
            c,
            timeline_notes,
            scope=store.scope,
            owner=u.id,
            time=store.clock(),
            event=identifier,
            data={"text": text},
        )
        log(c, u, "Added timeline note", note=note, target=identifier)
        return {"id": note}

    @app.post("/api/exports", status_code=202)
    def add_export(body: Export, u=Depends(auth), c=Depends(db)):
        if body.incident is not None and body.kind != "Incident":
            raise HTTPException(422, "Choose Incident")
        if body.incident is not None and not queries.one(
            c, store.scope, "incidents", body.incident
        ):
            raise HTTPException(404, "Case missing")
        try:
            return {
                "id": export_jobs.enqueue(c, u, body.kind, body.format, body.incident)
            }
        except ValueError as exc:
            raise HTTPException(409, str(exc)) from None

    @app.get("/api/exports")
    def exports(u=Depends(auth), c=Depends(db)):
        return [
            export_jobs.encode(r)
            for r in c.execute(
                export_jobs.owner_query(u.id)
                .order_by(export_jobs.export_jobs.c.id.desc())
                .limit(30)
            )
        ]

    def owned_export(c, owner, identifier):
        row = c.execute(
            export_jobs.owner_query(owner).where(
                export_jobs.export_jobs.c.id == identifier
            )
        ).first()
        if not row:
            raise HTTPException(404, "Export missing")
        return row

    @app.get("/api/exports/{identifier}")
    def export_status(identifier: int, u=Depends(auth), c=Depends(db)):
        return export_jobs.encode(owned_export(c, u.id, identifier))

    @app.post("/api/exports/{identifier}/cancel")
    def cancel_export(identifier: int, u=Depends(auth), c=Depends(db)):
        row = owned_export(c, u.id, identifier)
        if row.status not in ("Queued", "Running") or not export_jobs.cancel(c, row, u):
            raise HTTPException(409, "Export is no longer cancellable")
        return {}

    @app.get("/api/exports/{identifier}/download")
    def download(identifier: int, u=Depends(auth), c=Depends(db)):
        row = owned_export(c, u.id, identifier)
        path = export_jobs.file_path(row)
        if (
            row.status != "Completed"
            or row.expires <= store.clock()
            or not path.is_file()
        ):
            raise HTTPException(404, "Export file unavailable")
        fmt, kind = row.data["format"], row.data["kind"]
        log(c, u, "Downloaded report export", target=identifier, format=fmt)
        c.commit()
        return FileResponse(
            path, media_type=FORMATS[fmt], filename=f"tower-{store.mode}-{kind}.{fmt}"
        )

    @app.get("/api/integrity/checkpoints")
    def integrity(u=Depends(auth), c=Depends(db)):
        allow(u, True)
        return dict(
            health=audit_checkpoint.health(c), history=audit_checkpoint.history(c)
        )

    @app.post("/api/integrity/checkpoints")
    def checkpoint(u=Depends(auth)):
        allow(u, True)
        return audit_checkpoint.check(create=True)
