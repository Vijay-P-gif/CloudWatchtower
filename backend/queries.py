"""Mode-scoped SQL for dashboard reads, evidence and reports."""

from collections import defaultdict
from dataclasses import dataclass

from sqlalchemy import String, case, cast, func, or_, select, tuple_

from events import levels, now, timedelta
from schema import (
    audit,
    event_dimensions,
    events,
    findings,
    inbox,
    incidents,
    jobs,
    notes,
    reports,
    ruleset,
    users,
)

TABLES = dict(
    events=events,
    findings=findings,
    incidents=incidents,
    detections=ruleset,
    notifications=inbox,
    reports=reports,
    audit=audit,
    **{"sync-history": jobs},
)


def text_value(table, field):
    return table.c.data[field].as_string()


def event_severity():
    rank = case(
        {label: i for i, label in enumerate(levels)},
        value=text_value(findings, "severity"),
    )
    highest = (
        select(func.max(rank))
        .where(findings.c.event == events.c.id)
        .correlate(events)
        .scalar_subquery()
    )
    return case(dict(enumerate(levels)), value=highest)


def region_value(table=events):
    return func.coalesce(
        table.c.region if table == event_dimensions else text_value(events, "region"),
        "Unknown",
    )


def source_value(table=events):
    return func.coalesce(
        table.c.source if table == event_dimensions else text_value(events, "source"),
        "Unknown",
    )


def scope_query(table, scope, *columns):
    source = table
    if table == findings:
        source = table.join(events, events.c.id == findings.c.event)
    elif table == incidents:
        source = table.join(findings, findings.c.id == incidents.c.finding).join(
            events, events.c.id == findings.c.event
        )
    elif table == inbox:
        source = table.join(findings, findings.c.id == inbox.c.finding).join(
            events, events.c.id == findings.c.event
        )
    scoped = events if table in (findings, incidents, inbox) else table
    return (
        select(*(columns or (table,)))
        .select_from(source)
        .where(scoped.c.scope == scope)
    )


@dataclass
class Filter:
    hours: int | None = None
    region: str = ""
    source: str = ""
    start: str | None = None

    def apply(self, query, table):
        if table in (events, event_dimensions, findings):
            dimensions = event_dimensions if table == event_dimensions else events
            if self.region:
                query = query.where(region_value(dimensions) == self.region)
            if self.source:
                query = query.where(source_value(dimensions) == self.source)
        if table in (events, event_dimensions, findings, incidents):
            since = self.start or (
                (now() - timedelta(hours=self.hours)).isoformat()
                if self.hours is not None
                else None
            )
            if since:
                time = events.c.time if table == findings else table.c.time
                query = query.where(time >= since)
        return query


def base(kind, scope):
    table = TABLES[kind]
    extra = []
    if table == events:
        extra.append(event_severity().label("eventSeverity"))
    if table == findings:
        extra.extend([events.c.time.label("time"), events.c.data.label("eventData")])
    return scope_query(table, scope, table, *extra)


def columns(kind):
    t = TABLES[kind]
    cols = {"id": t.c.id}
    for label in ("time", "status", "owner", "code", "finding", "event", "rule"):
        if label in t.c:
            cols[label] = t.c[label]
    payload = {
        "events": (
            "name",
            "source",
            "region",
            "actor",
            "ip",
            "outcome",
            "identity",
            "resource",
        ),
        "findings": ("name", "severity", "description"),
        "incidents": ("title",),
        "detections": ("name", "severity", "description", "enabled"),
        "reports": ("kind", "format"),
        "audit": ("user", "action"),
    }.get(kind, ())
    cols.update((name, text_value(t, name)) for name in payload)
    if t == events:
        cols["severity"] = event_severity()
    if t == findings:
        cols.update(
            time=events.c.time,
            source=source_value(),
            region=region_value(),
            actor=text_value(events, "actor"),
            outcome=text_value(events, "outcome"),
            resource=func.coalesce(
                text_value(events, "resource"), text_value(events, "actor"), "Unknown"
            ),
        )
    if t == incidents:
        cols["status"] = case(
            (incidents.c.status == "Closed", "Resolved"), else_=incidents.c.status
        )
    return cols


def encode(kind, row):
    values = row._mapping
    excluded = {
        "scope",
        "data",
        "key",
        "eventData",
        "eventSeverity",
        "previous",
        "seal",
    }
    result = dict(
        values.get("data", {}), **{k: v for k, v in values.items() if k not in excluded}
    )
    if kind == "events" and values["eventSeverity"]:
        result["severity"] = values["eventSeverity"]
    if kind == "events":
        result.pop("credential", None)
        result.pop("issuedCredential", None)
    if kind == "findings":
        event = values["eventData"]
        result.update(
            {k: event.get(k) for k in ("actor", "outcome", "region", "source")}
        )
        result["resource"] = event.get("resource") or event.get("actor") or "Unknown"
        result.setdefault("description", result.get("guidance", result.get("name", "")))
        result["evidenceCount"] = len(result.get("evidence", []))
    if kind == "incidents" and result["status"] == "Closed":
        result["status"] = "Resolved"
    return result


def read(c, kind, query):
    return [encode(kind, row) for row in c.execute(query)]


def case_history(c, scope, cases):
    if not cases:
        return cases
    ids = [row["id"] for row in cases]
    case_notes = defaultdict(list)
    history = defaultdict(list)
    # Use the scoped case query for large exports as well as bounded detail reads.
    for start in range(0, len(ids), 500):
        batch = ids[start : start + 500]
        for row in c.execute(
            select(notes, users.c.username)
            .join(users, users.c.id == notes.c.owner)
            .where(notes.c.incident.in_(batch))
            .order_by(notes.c.id)
        ):
            case_notes[row.incident].append(
                dict(row.data, time=row.time, owner=row.owner, user=row.username)
            )
        for row in read(
            c,
            "audit",
            base("audit", scope)
            .where(audit.c.incident.in_(batch))
            .order_by(audit.c.id),
        ):
            history[row["incident"]].append(row)
    for row in cases:
        row.update(notes=case_notes[row["id"]], history=history[row["id"]])
        row["updatedAt"] = row["history"][-1]["time"] if row["history"] else row["time"]
    return cases


def page(
    c, scope, kind, filters, *, q="", value="", sort="id", desc=True, offset=0, limit=50
):
    table = TABLES[kind]
    cols = columns(kind)
    query = filters.apply(base(kind, scope), table)
    if q:
        fields = [cast(cols["id"], String)]
        if table != inbox:
            fields.append(cast(table.c.data, String))
        names = (
            "status",
            "time",
            "resource",
            "actor",
            "source",
            "region",
            "outcome",
            "owner",
        )
        if table != findings:
            names = ("status", "time", "owner")
        fields.extend(cast(cols[name], String) for name in names if name in cols)
        query = query.where(
            or_(*(field.icontains(q, autoescape=True) for field in fields))
        )
    if value:
        keys = ("outcome", "status", "severity", "source", "region")
        matches = [cols[field] == value for field in keys if field in cols]
        from sqlalchemy import false

        query = query.where(or_(*matches) if matches else false())
    sort_column = cols.get(sort, table.c.id)
    if sort == "evidenceCount" and table == findings:
        from sqlalchemy import literal_column

        # SQLite and PostgreSQL use distinct functions for JSON array length.
        index = literal_column("'evidence'")
        if c.dialect.name == "postgresql":
            sort_column = func.json_array_length(findings.c.data.op("->")(index))
        else:
            sort_column = func.json_array_length(findings.c.data, "$.evidence")
    total = c.scalar(query.with_only_columns(func.count(), maintain_column_froms=True))
    ordered = query.order_by(
        sort_column.desc() if desc else sort_column.asc(), table.c.id.desc()
    )
    items = read(c, kind, ordered.offset(offset).limit(limit))
    if table == incidents:
        case_history(c, scope, items)
    return dict(total=total, items=items)


def one(c, scope, kind, identifier):
    t = TABLES[kind]
    result = c.execute(base(kind, scope).where(t.c.id == identifier)).first()
    if result is None:
        return None
    row = encode(kind, result)
    if t == incidents:
        case_history(c, scope, [row])
    return row


def grouped(c, scope, table, expr, filters=None):
    query = scope_query(table, scope, expr.label("name"), func.count().label("value"))
    if filters:
        query = filters.apply(query, table)
    return [
        dict(name=name, value=value)
        for name, value in c.execute(query.group_by(expr).order_by(expr))
    ]


def finding_summary(c, scope, filters):
    severity = text_value(findings, "severity")
    hour = func.substr(events.c.time, 1, 13)
    active = findings.c.status.in_(("New", "Investigating", "Confirmed"))
    query = filters.apply(
        scope_query(findings, scope, severity, hour, func.count(), func.count().filter(active)),
        findings,
    ).group_by(severity, hour).order_by(severity, hour)
    severities = defaultdict(int)
    trend = defaultdict(int)
    opened = 0
    for label, bucket, count, active_count in c.execute(query):
        severities[label] += count
        trend[bucket] += count
        opened += active_count
    return opened, severities, trend


def projection_groupings(c, scope, dimensions, filters=None):
    """PostgreSQL can produce independent histograms in a single projection scan."""
    t = event_dimensions
    expressions = tuple(dimensions.values())
    marker = func.grouping(*expressions)
    query = scope_query(t, scope, marker.label("group_mask"), *(
        expression.label(key) for key, expression in dimensions.items()
    ), func.count().label("value"))
    if filters:
        query = filters.apply(query, t)
    query = query.group_by(func.grouping_sets(*(tuple_(expression) for expression in expressions)))
    query = query.order_by(marker, *expressions)
    # GROUPING sets the bit for each expression omitted from a given grouping.
    mask = (1 << len(expressions)) - 1
    keys = {mask ^ (1 << (len(expressions) - 1 - i)): key for i, key in enumerate(dimensions)}
    charts = {key: [] for key in dimensions}
    for row in c.execute(query).mappings():
        key = keys[row["group_mask"]]
        charts[key].append(dict(name=row[key], value=row["value"]))
    return charts


def overview_event_charts(c, scope, filters):
    t = event_dimensions
    hour = func.substr(t.c.time, 1, 13)
    axes = dict(services=source_value(t), regions=region_value(t),
                operations=func.coalesce(t.c.name, "Unknown"), outcomes=func.coalesce(t.c.outcome, "Unknown"))
    timeline_query = (
        filters.apply(
            scope_query(t, scope, hour, func.count(), func.count().filter(t.c.source == "iam.amazonaws.com")),
            t,
        ).group_by(hour)
    )
    if c.dialect.name == "postgresql":
        # Sorting the small result keeps the hour key out of the category grouping sets.
        timeline = sorted(c.execute(timeline_query), key=lambda row: row[0])
        breakdown = projection_groupings(c, scope, axes, filters)
    else:
        timeline = c.execute(timeline_query.order_by(hour))
        breakdown = {key: grouped(c, scope, t, expression, filters) for key, expression in axes.items()}
    timeline = list(timeline)
    return dict(
        timeline=[dict(name=name, value=count) for name, count, _ in timeline],
        iam=[dict(name=name, value=count) for name, _, count in timeline if count],
        **breakdown,
    )


def dashboard(c, scope, filters):
    t = event_dimensions
    actor_ids = filters.apply(scope_query(t, scope, t.c.actor), t).where(t.c.actor.is_not(None)).distinct()
    actors = c.scalar(select(func.count()).select_from(actor_ids.subquery()))
    charts = overview_event_charts(c, scope, filters)
    outcomes = {row["name"]: row["value"] for row in charts["outcomes"]}
    opened, severities, trend = finding_summary(c, scope, filters)
    charts.update(
        severity=[dict(name=label, value=count) for label, count in severities.items()],
        findingTrend=[dict(name=hour, value=count) for hour, count in sorted(trend.items())],
    )
    i = filters.apply(scope_query(incidents, scope, func.count()), incidents).where(
        incidents.c.status.in_(("Open", "Investigating", "Reopened"))
    )
    return dict(
        metrics=dict(
            events=sum(outcomes.values()),
            failures=outcomes.get("Recorded failure", 0),
            actors=actors,
            services=len(charts["services"]),
            opened=opened,
            critical=severities.get("Critical", 0),
            high=severities.get("High", 0),
            incidents=c.scalar(i),
        ),
        charts=charts,
        options=options(c, scope),
        recent={
            kind: read(
                c,
                kind,
                filters.apply(base(kind, scope), TABLES[kind])
                .order_by(events.c.time.desc(), TABLES[kind].c.id.desc())
                .limit(5),
            )
            for kind in ("events", "findings")
        },
        enabledRules=c.scalar(
            scope_query(ruleset, scope, func.count()).where(
                ruleset.c.data["enabled"].as_boolean().is_(True)
            )
        ),
        rules=c.scalar(scope_query(ruleset, scope, func.count())),
    )


def options(c, scope):
    t = event_dimensions
    if c.dialect.name == "postgresql":
        return projection_groupings(c, scope, dict(regions=region_value(t), sources=source_value(t)))
    return dict(
        regions=grouped(c, scope, t, region_value(t)),
        sources=grouped(c, scope, t, source_value(t)),
    )


def evidence(c, scope, kind, row):
    query = base("findings", scope)
    if kind == "events":
        from sqlalchemy import literal

        if c.dialect.name == "postgresql":
            match = (
                func.json_typeof(findings.c.data.op("->")(literal("evidenceKeys")))
                == "array"
            )
            proof = func.json_array_elements(
                findings.c.data.op("->")(literal("evidenceKeys"))
            ).table_valued("value")
            get = lambda key: proof.c.value.op("->>")(literal(key))
            legacy = func.json_array_elements_text(
                findings.c.data.op("->")(literal("evidence"))
            ).table_valued("value")
        else:
            match = func.json_type(findings.c.data, "$.evidenceKeys") == "array"
            proof = func.json_each(findings.c.data, "$.evidenceKeys").table_valued(
                "value"
            )
            get = lambda key: func.json_extract(proof.c.value, "$." + key)
            legacy = func.json_each(findings.c.data, "$.evidence").table_valued("value")
        matching = (
            select(1)
            .select_from(proof)
            .where(
                get("eventId") == row["eventId"],
                get("account").is_not_distinct_from(row["account"]),
                get("region").is_not_distinct_from(row["region"]),
            )
            .exists()
        )
        historical = (
            select(1)
            .select_from(legacy)
            .where(legacy.c.value == row["eventId"])
            .exists()
        )
        query = query.where(
            or_(matching, func.coalesce(match, False).is_(False) & historical)
        )
    elif kind == "detections":
        query = query.where(findings.c.rule == row["id"])
    else:
        query = query.where(
            findings.c.id == (row["id"] if kind == "findings" else row["finding"])
        )
    signals = read(c, "findings", query.order_by(findings.c.id.desc()).limit(100))
    if not signals:
        return dict(findings=[], events=[], incidents=[])
    parts = [part for signal in signals for part in signal.get("evidenceKeys", ())]
    keys = [
        "/".join(str(part[k]) for k in ("account", "region", "eventId"))
        for part in parts
    ]
    old = [
        key
        for signal in signals
        if "evidenceKeys" not in signal
        for key in signal["evidence"]
    ]
    records = {}
    for start in range(0, max(len(keys), len(old)), 350):
        batch = base("events", scope).where(
            or_(
                events.c.key.in_(keys[start : start + 350]),
                text_value(events, "eventId").in_(old[start : start + 350]),
            )
        )
        records.update((event["id"], event) for event in read(c, "events", batch))
    cases = read(
        c,
        "incidents",
        base("incidents", scope)
        .where(incidents.c.finding.in_([signal["id"] for signal in signals]))
        .order_by(incidents.c.id.desc())
        .limit(100),
    )
    return dict(findings=signals, events=list(records.values()), incidents=cases)
