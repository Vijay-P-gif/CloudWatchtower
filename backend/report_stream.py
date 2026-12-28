"""Bounded SQL and incremental serializers for analyst reports."""

import csv
import io
import itertools
import json
import os
import textwrap
from datetime import timedelta

from sqlalchemy import and_, func, literal, select, true

import posture
import queries
import store
from schema import event_dimensions as ix, events, findings, incidents, notes, ruleset
from security_search import redact

FORMATS = {"csv": "text/csv", "pdf": "application/pdf", "json": "application/json"}
BATCH = 400


def limit():
    return max(100, min(500_000, int(os.getenv("REPORT_MAX_ROWS", "250000"))))


def csv_cell(value):
    text = str(value)
    risky = text.startswith(("\t", "\r", "\n")) or text.lstrip(
        "\ufeff \t\r\n"
    ).startswith(("=", "+", "-", "@", "\uff1d", "\uff0b", "\uff0d", "\uff20"))
    return "'" + text if risky else value


def iterate(c, query):
    with c.execute(query.execution_options(yield_per=BATCH)) as result:
        for batch in result.partitions(BATCH):
            yield from batch


def count(c, query):
    return c.scalar(select(func.count()).select_from(query.order_by(None).subquery()))


def incident_events(c, signals, scope):
    root = signals.with_only_columns(findings.c.data, maintain_column_froms=True).cte(
        "incident_signals"
    )
    if c.dialect.name == "postgresql":
        keys = root.c.data.op("->")(literal("evidenceKeys"))
        values = func.json_array_elements(keys).table_valued("value")
        old = func.json_array_elements_text(
            root.c.data.op("->")(literal("evidence"))
        ).table_valued("value")
        lookup = lambda key: values.c.value.op("->>")(literal(key))
    else:
        keys = func.json_extract(root.c.data, "$.evidenceKeys")
        values = func.json_each(root.c.data, "$.evidenceKeys").table_valued("value")
        old = func.json_each(root.c.data, "$.evidence").table_valued("value")
        lookup = lambda key: func.json_extract(values.c.value, "$." + key)
    exact = select(ix.c.id).select_from(
        root.join(values, true()).join(
            ix,
            and_(
                ix.c.scope == scope,
                ix.c.event_ref == lookup("eventId"),
                ix.c.account.is_not_distinct_from(lookup("account")),
                ix.c.region.is_not_distinct_from(lookup("region")),
            ),
        )
    )
    legacy = (
        select(ix.c.id)
        .select_from(
            root.join(old, true()).join(
                ix,
                and_(ix.c.scope == scope, ix.c.event_ref == old.c.value),
            )
        )
        .where(keys.is_(None))
    )
    return exact.union(legacy)


def report_rows(c, scope, kind, incident, generated, maximum):
    start = (generated - timedelta(days=1 if kind == "Daily" else 7)).isoformat()
    end = generated.isoformat()
    timeline = ix.c.time.between(start, end)
    if kind == "IAM":
        timeline &= ix.c.source == "iam.amazonaws.com"
    if kind == "Failures":
        timeline &= ix.c.outcome == "Recorded failure"
    case_join = incidents.join(findings, findings.c.id == incidents.c.finding).join(
        ix, ix.c.id == findings.c.event
    )
    cases = (
        select(incidents).select_from(case_join).where(ix.c.scope == scope, timeline)
    )
    if incident is not None:
        cases = cases.where(incidents.c.id == incident)
    event_rows = select(ix).where(ix.c.scope == scope, timeline)
    signal_rows = (
        select(findings, ix.c.time, ix.c.outcome, ix.c.resource)
        .select_from(findings.join(ix, ix.c.id == findings.c.event))
        .where(ix.c.scope == scope, timeline)
    )
    if kind == "Incident":
        signal_rows = signal_rows.where(
            findings.c.id.in_(
                cases.with_only_columns(incidents.c.finding).correlate(None)
            )
        )
        event_rows = event_rows.where(
            ix.c.id.in_(incident_events(c, signal_rows, scope))
        )
    risk = findings.c.data["severity"].as_string()
    risk_rows = signal_rows.with_only_columns(
        risk, func.count(), maintain_column_froms=True
    ).group_by(risk)
    distribution = dict(c.execute(risk_rows).all())
    rules = queries.read(c, "detections", queries.base("detections", scope))
    yield ("CloudWatchtower", store.mode.upper() + " / " + kind)
    yield ("Generated UTC", end)
    yield ("Since", start)
    yield (
        "Executive summary",
        f"{count(c, event_rows)} events, {sum(distribution.values())} signals, {count(c, cases)} cases",
    )
    yield ("Risk distribution", str(distribution))
    yield (
        "Coverage",
        f"{sum(bool(r.get('enabled')) for r in rules)} enabled of {len(rules)}",
    )
    yield (
        "Limits",
        f"CloudTrail management history in the selected scope. Evidence rows capped at {maximum}.",
    )
    snapshot = posture.latest(c)
    yield (
        "Security posture",
        snapshot["score"] if snapshot["score"] is not None else "Unknown",
        snapshot["coverage"],
        str(snapshot["counts"]),
    )
    yield (
        "Posture timestamp",
        snapshot["time"]
        or ("Synthetic fixture" if store.mode == "demo" else "No scan"),
    )
    yield (
        "Posture calculation",
        "Pass / (Pass + Fail); coverage includes Unknown in the denominator.",
    )
    yield ("Inventory resources", len(snapshot["inventory"]))
    yield ("Posture coverage limits", snapshot["limits"])
    if kind == "Executive":
        top = (
            event_rows.with_only_columns(ix.c.source, func.count())
            .group_by(ix.c.source)
            .order_by(func.count().desc())
            .limit(3)
        )
        yield ("Top services", str(c.execute(top).all()))
        active = cases.where(
            incidents.c.status.in_(("Open", "Investigating", "Reopened"))
        )
        yield ("Active cases", count(c, active))
        yield (
            "Priority",
            "Review critical signals first and confirm scope with system owners.",
        )
    if kind == "Coverage":
        for rule in rules:
            yield ("Rule", rule["name"], rule["enabled"])
    if kind in ("Executive", "Coverage"):
        signal_rows = (
            signal_rows.where(risk.in_(("High", "Critical")))
            .order_by(findings.c.id.desc())
            .limit(5)
        )
        event_rows = event_rows.where(
            ix.c.id.in_(signal_rows.with_only_columns(findings.c.event).correlate(None))
        )
        yield ("Evidence sample", "Up to five recent high or critical signals")
    else:
        signal_rows = signal_rows.order_by(findings.c.id.desc())

    def evidence_rows():
        for r in snapshot["checks"]:
            if r["status"] in ("Fail", "Unknown"):
                yield (
                    "Posture",
                    r["code"],
                    r["status"],
                    r["region"],
                    r["resource"] or "",
                    r["reason"],
                    r["remediation"],
                )
        for case in iterate(c, cases.order_by(incidents.c.id.desc())):
            yield (
                "Incident",
                case.id,
                case.time,
                "Resolved" if case.status == "Closed" else case.status,
                "Finding",
                case.finding,
            )
        recent_notes = (
            select(notes.c.incident, notes.c.time)
            .where(
                notes.c.incident.in_(
                    cases.with_only_columns(incidents.c.id).correlate(None)
                )
            )
            .order_by(notes.c.id)
        )
        for note in iterate(c, recent_notes):
            yield (
                "Analyst note",
                note.incident,
                note.time,
                "Text withheld for privacy",
            )
        for signal in iterate(c, signal_rows):
            data = signal.data
            yield (
                "Finding",
                signal.id,
                data.get("name", ""),
                data.get("severity", ""),
                signal.outcome,
                signal.time,
                signal.resource or "Unknown",
                signal.status,
                ",".join(data.get("evidence", [])),
                data.get("remediation", ""),
            )
        for event in iterate(c, event_rows.order_by(ix.c.time.desc(), ix.c.id.desc())):
            yield ("Evidence", event.event_ref, event.time, event.name, event.outcome)

    with_rows = evidence_rows()
    try:
        yield from itertools.islice(with_rows, maximum)
        if next(with_rows, None) is not None:
            yield (
                "Limit reached",
                f"Additional rows omitted after {maximum} evidence rows.",
            )
    finally:
        with_rows.close()
    yield ("Conclusion", "Validate open signals with owners before containment.")


def pdf_chunks(rows, title):
    """Emit one page at a time, retaining only the page list and object offsets."""
    position = 0
    offsets = {}

    def emit(data):
        nonlocal position
        position += len(data)
        return data

    def obj(identifier, body):
        offsets[identifier] = position
        return emit(f"{identifier} 0 obj\n".encode() + body + b"\nendobj\n")

    def line(x, y, size, text):
        quoted = str(text).encode("ascii", "replace").hex()
        return f"BT /F {size} Tf {x} {y} Td <{quoted}> Tj ET\n"

    yield emit(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    yield obj(1, b"<< /Type /Catalog /Pages 2 0 R >>")
    yield obj(3, b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")
    pages = []
    lines = (
        wrapped
        for row in rows
        for wrapped in textwrap.wrap(" / ".join(map(str, row)), 86) + [""]
    )
    while page := list(itertools.islice(lines, 44)):
        identifier = 4 + 2 * len(pages)
        pages.append(f"{identifier} 0 R")
        yield obj(
            identifier,
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
                f"/Resources << /Font << /F 3 0 R >> >> /Contents {identifier + 1} 0 R >>"
            ).encode(),
        )
        body = line(34, 801, 14, title) + line(34, 32, 9, f"Page {len(pages)}")
        body += "".join(line(34, 747 - 15 * i, 10, text) for i, text in enumerate(page))
        stream = body.encode("ascii")
        yield obj(
            identifier + 1,
            f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"endstream",
        )
    yield obj(
        2, f"<< /Type /Pages /Count {len(pages)} /Kids [{' '.join(pages)}] >>".encode()
    )
    start = position
    size = len(offsets) + 1
    yield emit(f"xref\n0 {size}\n0000000000 65535 f \n".encode())
    for n in range(1, size):
        yield emit(f"{offsets[n]:010} 00000 n \n".encode())
    yield emit(
        f"trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{start}\n%%EOF\n".encode()
    )


def serialize(rows, fmt, title):
    if fmt == "pdf":
        yield from pdf_chunks(rows, title)
    elif fmt == "json":
        yield b"["
        for i, row in enumerate(rows):
            yield (("," if i else "") + json.dumps(row, ensure_ascii=True)).encode()
        yield b"]"
    else:
        buffer = io.StringIO()
        writer = csv.writer(buffer, quoting=csv.QUOTE_ALL)
        for row in rows:
            writer.writerow([csv_cell(value) for value in row])
            yield buffer.getvalue().encode("utf-8")
            buffer.seek(0)
            buffer.truncate(0)


def stream(
    c, scope, kind, fmt, incident=None, *, generated=None, maximum=None, progress=None
):
    rows = report_rows(
        c, scope, kind, incident, generated or store.now(), maximum or limit()
    )

    def measured():
        for number, row in enumerate(rows, 1):
            if progress and number % BATCH == 1:
                progress(number - 1)
            yield tuple(redact(value) for value in row)
        if progress:
            progress(number)

    try:
        with_rows = measured()
        chunks = serialize(
            with_rows, fmt, f"CloudWatchtower / {store.mode.upper()} / {kind}"
        )
        buffer = bytearray()
        for chunk in chunks:
            buffer.extend(chunk)
            if len(buffer) >= 65536:
                yield bytes(buffer)
                buffer.clear()
        if buffer:
            yield bytes(buffer)
    finally:
        rows.close()
