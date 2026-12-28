"""Indexed event search and analyst-owned search configurations."""

import base64
import binascii
import hashlib
import json
import re
import time
from datetime import UTC, datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import and_, or_, select

import queries
import store
from events import stamp
from schema import (
    event_dimensions as index,
    events,
    findings,
    incidents,
    ruleset,
    searches,
)

Identifier = Annotated[
    str, Field(min_length=1, max_length=160, pattern=r"^[\w.:/@+=-]+$")
]
Severity = Literal["Informational", "Low", "Medium", "High", "Critical"]
CaseStatus = Literal["Open", "Investigating", "Resolved", "False Positive", "Reopened"]

REDACTIONS = (
    re.compile(r"\b(?:AKIA|ASIA|A3T[A-Z0-9])[A-Z0-9]{16}\b", re.I),
    re.compile(
        r"(?i)\b(?:password|secret(?:_access)?_?key|authorization|session_?token|access_?token)\s*[:=]\s*(?:bearer\s+)?[^\s,;]+"
    ),
    re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"),
)
EVENT_FIELDS = (
    "id",
    "eventId",
    "time",
    "ist",
    "name",
    "source",
    "region",
    "account",
    "category",
    "type",
    "identity",
    "actor",
    "role",
    "ip",
    "readOnly",
    "mfa",
    "error",
    "message",
    "resource",
    "resourceType",
    "resources",
    "login",
    "outcome",
    "severity",
)


def redact(value):
    if isinstance(value, str):
        for pattern in REDACTIONS:
            value = pattern.sub("[redacted]", value)
    elif isinstance(value, list):
        value = [redact(item) for item in value if isinstance(item, (str, int, bool))]
    return value


def safe_event(row):
    return {name: redact(row[name]) for name in EVENT_FIELDS if name in row}


class EventFilters(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: Identifier | None = None
    name: Identifier | None = None
    account: Identifier | None = None
    actor: Identifier | None = None
    identity: Identifier | None = None
    ip: Identifier | None = None
    region: Identifier | None = None
    source: Identifier | None = None
    resource: Identifier | None = None
    error: Identifier | None = None
    outcome: (
        Literal["Recorded failure", "No recorded API error", "Unknown outcome"] | None
    ) = None
    severity: Severity | None = None
    rule: int | None = Field(None, ge=1, le=36, strict=True)
    incident_status: CaseStatus | None = None
    start: datetime | None = None
    end: datetime | None = None

    @field_validator(
        "event_id",
        "name",
        "account",
        "actor",
        "identity",
        "ip",
        "region",
        "source",
        "resource",
        "error",
    )
    @classmethod
    def no_credentials(cls, value):
        if value is not None and redact(value) != value:
            raise ValueError("Use a recorded event alias")
        return value

    @field_validator("start", "end")
    @classmethod
    def utc(cls, value):
        if value is None:
            return None
        if value.tzinfo is None:
            raise ValueError("Specify a timezone")
        return value.astimezone(UTC)

    @model_validator(mode="after")
    def check_range(self):
        if self.start and self.end and self.end < self.start:
            raise ValueError("End must follow start")
        return self


class SearchRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    filters: EventFilters = Field(default_factory=EventFilters)
    sort: Literal["oldest", "newest"] = "newest"
    cursor: str | None = Field(None, max_length=220)
    limit: int = Field(30, ge=1, le=100, strict=True)


class SavedSearch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=80)
    filters: EventFilters

    @field_validator("name")
    @classmethod
    def clean_name(cls, value):
        name = redact(value.strip())
        if not name:
            raise ValueError("Enter a name")
        return name


def source_columns(filters):
    return filters.model_dump(mode="json", exclude_none=True)


def safe_share(filters):
    values = source_columns(filters)
    public = {
        field: values[field]
        for field in ("start", "end", "outcome", "severity", "rule", "incident_status")
        if field in values
    }
    if filters.region and re.fullmatch(r"[a-z]{2}(-[a-z0-9]+)+-\d", filters.region):
        public["region"] = filters.region
    if filters.source and re.fullmatch(
        r"[a-z0-9-]+\.amazonaws\.com(?:\.cn)?", filters.source
    ):
        public["source"] = filters.source
    return public


def predicates(query, filters):
    columns = {
        "event_id": index.c.event_ref,
        "name": index.c.name,
        "account": index.c.account,
        "actor": index.c.actor,
        "identity": index.c.identity,
        "ip": index.c.ip,
        "region": index.c.region,
        "source": index.c.source,
        "resource": index.c.resource,
        "outcome": index.c.outcome,
        "error": index.c.error,
    }
    for field, column in columns.items():
        value = getattr(filters, field)
        if value is not None:
            query = query.where(column == value)
    if filters.start:
        query = query.where(index.c.time >= filters.start.isoformat())
    if filters.end:
        query = query.where(index.c.time <= filters.end.isoformat())
    if filters.severity or filters.rule or filters.incident_status:
        related = select(1).select_from(findings).where(findings.c.event == index.c.id)
        if filters.severity:
            related = related.where(
                findings.c.data["severity"].as_string() == filters.severity
            )
        if filters.rule:
            related = related.join(ruleset, ruleset.c.id == findings.c.rule).where(
                ruleset.c.scope == index.c.scope, ruleset.c.code == str(filters.rule)
            )
        if filters.incident_status:
            case_states = (
                (filters.incident_status, "Closed")
                if filters.incident_status == "Resolved"
                else (filters.incident_status,)
            )
            related = related.join(
                incidents, incidents.c.finding == findings.c.id
            ).where(incidents.c.status.in_(case_states))
        query = query.where(related.exists())
    return query


def cursor_key(scope, request, binding):
    return hashlib.sha256(
        json.dumps(
            [scope, request.sort, source_columns(request.filters), binding],
            sort_keys=True,
        ).encode()
    ).hexdigest()[:20]


def after_clause(column_time, column_id, position, oldest=False):
    date, identifier = position
    if oldest:
        return or_(
            column_time > date, and_(column_time == date, column_id > identifier)
        )
    return or_(column_time < date, and_(column_time == date, column_id < identifier))


def execute(c, scope, request, *, extra=None, binding=None):
    started = time.perf_counter()
    oldest = request.sort == "oldest"
    digest = cursor_key(scope, request, binding)
    query = predicates(
        select(index.c.id, index.c.time).where(index.c.scope == scope), request.filters
    )
    if extra is not None:
        query = query.where(extra)
    if request.cursor:
        try:
            date, identifier, token_digest = json.loads(
                base64.urlsafe_b64decode(request.cursor.encode())
            )
            if (
                stamp(date).isoformat() != date
                or type(identifier) is not int
                or not 0 < identifier <= 2**31 - 1
            ):
                raise ValueError
            if token_digest != digest:
                raise ValueError
        except (ValueError, TypeError, UnicodeError, binascii.Error):
            raise ValueError("Invalid search cursor") from None
        query = query.where(
            after_clause(index.c.time, index.c.id, (date, identifier), oldest)
        )
    rows = c.execute(
        query.order_by(
            index.c.time.asc() if oldest else index.c.time.desc(),
            index.c.id.asc() if oldest else index.c.id.desc(),
        ).limit(request.limit + 1)
    ).all()
    result = {}
    if rows:
        result = {
            item["id"]: safe_event(item)
            for item in queries.read(
                c,
                "events",
                queries.base("events", scope).where(
                    events.c.id.in_([r.id for r in rows[: request.limit]])
                ),
            )
        }
    cursor = None
    if len(rows) > request.limit:
        last = rows[request.limit - 1]
        cursor = base64.urlsafe_b64encode(
            json.dumps([last.time, last.id, digest]).encode()
        ).decode()
    return dict(
        items=[result[row.id] for row in rows[: request.limit] if row.id in result],
        next_cursor=cursor,
        elapsed_ms=round(1000 * (time.perf_counter() - started), 2),
        share=safe_share(request.filters),
    )


def personal(scope, owner):
    return select(searches).where(searches.c.scope == scope, searches.c.owner == owner)


def configurations(c, scope, owner, named):
    query = personal(scope, owner)
    query = query.where(searches.c.name != "" if named else searches.c.name == "")
    return [
        dict(id=r.id, name=r.name, time=r.time, filters=r.data)
        for r in c.execute(query.order_by(searches.c.id.desc()).limit(30))
    ]


def remember(c, scope, owner, filters, name=""):
    payload = source_columns(filters)
    if not name:
        if not payload:
            return None
        latest = c.scalar(
            personal(scope, owner)
            .with_only_columns(searches.c.data)
            .where(searches.c.name == "")
            .order_by(searches.c.id.desc())
            .limit(1)
        )
        if payload == latest:
            return None
    # Serialize this scope's history retention across simultaneously submitted requests.
    store.lock_scope(c)
    saved = personal(scope, owner).where(searches.c.name != "")
    if (
        name
        and len(c.scalars(saved.with_only_columns(searches.c.id).limit(30)).all()) == 30
    ):
        raise ValueError("Remove a saved search before adding another")
    identifier = store.add(
        c,
        searches,
        scope=scope,
        owner=owner,
        name=name,
        time=store.clock(),
        data=payload,
    )
    if not name:
        recent = (
            select(searches.c.id)
            .where(
                searches.c.scope == scope,
                searches.c.owner == owner,
                searches.c.name == "",
            )
            .order_by(searches.c.id.desc())
            .limit(30)
        )
        c.execute(
            searches.delete().where(
                searches.c.scope == scope,
                searches.c.owner == owner,
                searches.c.name == "",
                searches.c.id.not_in(recent),
            )
        )
    return identifier
