import os, logging
from collections import deque
from sqlalchemy import create_engine, select, insert, update
from schema import *
from events import (
    parse,
    rules,
    matches,
    fixtures,
    now,
    levels,
    stamp,
    timedelta,
    window_seconds,
)
from argon2 import PasswordHasher
import getpass, sys, re

mode = os.getenv("MODE", "demo")
if mode not in ("demo", "live"):
    raise ValueError("Invalid mode")
scope = 1 if mode == "demo" else 2
engine = create_engine(
    os.getenv("DATABASE_URL", "sqlite:///tower.db"), hide_parameters=True
)
hasher = PasswordHasher()


def clock():
    return now().isoformat()


def add(c, t, **fields):
    return c.execute(insert(t).values(**fields)).inserted_primary_key[0]


def record(c, t, **data):
    extra = {"region": data.get("region")} if t == jobs else {}
    return add(c, t, scope=scope, time=clock(), data=data, **extra)


def config(c):
    return {
        int(r.code): (r.id, r.data)
        for r in c.execute(select(ruleset).where(ruleset.c.scope == scope))
    }


def lock_scope(c):
    c.execute(
        update(connections)
        .where(connections.c.id == scope)
        .values(mode=connections.c.mode)
    )


def ingest(c, batch, acquired=False):
    if not batch:
        return 0
    if not acquired:
        lock_scope(c)
    cfg = config(c)
    inserted = {}
    for e in sorted(batch, key=lambda x: x["time"]):
        key = "/".join(str(e[k]) for k in ("account", "region", "eventId"))
        if c.scalar(
            select(events.c.id).where(events.c.scope == scope, events.c.key == key)
        ):
            continue
        eid = add(c, events, scope=scope, key=key, time=e["time"], data=e)
        inserted[eid] = e["time"]
    if not inserted:
        return 0
    window = timedelta(seconds=window_seconds())
    first = stamp(min(inserted.values()))
    stop = stamp(max(inserted.values())) + window
    neighborhood = c.execute(
        select(events.c.id, events.c.data)
        .where(
            events.c.scope == scope,
            events.c.time.between((first - window).isoformat(), stop.isoformat()),
        )
        .order_by(events.c.time, events.c.id)
    ).all()
    prior = deque()
    affected = set(inserted)
    latest = first - window - timedelta(seconds=1)
    for eid, e in neighborhood:
        current = stamp(e["time"])
        while prior and prior[0][0] < current - window:
            prior.popleft()
        if eid in inserted:
            latest = current
        if current - latest <= window:
            if detect(c, cfg, eid, e, [item for _, item in prior]):
                affected.add(eid)
        prior.append((current, e))
    from correlation import process

    process(c, scope, sorted(affected))
    return len(inserted)


def detect(c, cfg, eid, e, prior):
    matched = matches(e, prior)
    if not matched:
        return
    existing = set(c.scalars(select(findings.c.rule).where(findings.c.event == eid)))
    changed = False
    for code, proof in matched.items():
        rid, r = cfg[code]
        if not r["enabled"] or rid in existing:
            continue
        changed = True
        level = (
            "Low"
            if e["outcome"] == "Recorded failure"
            and code not in (10, 11, 12, 27, 29, 30, 34)
            else r["severity"]
        )
        fid = add(
            c,
            findings,
            event=eid,
            rule=rid,
            status="New",
            data=dict(
                **{
                    k: r[k]
                    for k in (
                        "name",
                        "description",
                        "guidance",
                        "remediation",
                        "version",
                    )
                },
                code=code,
                severity=level,
                evidence=[a["eventId"] for a in proof],
                evidenceKeys=[
                    {k: a[k] for k in ("eventId", "account", "region")} for a in proof
                ],
            ),
        )
        if levels.index(level) >= levels.index(os.getenv("ALERT_LEVEL", "High")):
            cutoff = (
                stamp(e["time"]) - timedelta(seconds=int(os.getenv("COOLDOWN", 300)))
            ).isoformat()
            previous = c.scalar(
                select(inbox.c.id)
                .select_from(
                    inbox.join(findings).join(events, findings.c.event == events.c.id)
                )
                .where(
                    findings.c.rule == rid,
                    events.c.time.between(cutoff, e["time"]),
                    inbox.c.status != "Cooldown",
                )
            )
            add(
                c,
                inbox,
                finding=fid,
                time=clock(),
                status="Cooldown" if previous else "Local",
            )
            if not previous:
                logging.warning('{"notification":%d}', fid)
    return changed


def initialize():
    if engine.dialect.name == "sqlite" and engine.url.database not in (
        None,
        "",
        ":memory:",
    ):
        with engine.connect() as c:
            c.exec_driver_sql("PRAGMA journal_mode=WAL").scalar()
    with engine.begin() as c:
        if not c.scalar(select(connections.c.id).where(connections.c.id == scope)):
            add(c, connections, id=scope, mode=mode)
        lock_scope(c)
        cfg = config(c)
        for r in rules:
            if r["id"] not in cfg:
                add(c, ruleset, scope=scope, code=str(r["id"]), data=r)
            else:
                rid, saved = cfg[r["id"]]
                if saved.get("version", 0) < r["version"]:
                    updated = dict(
                        r, enabled=saved["enabled"], severity=saved["severity"]
                    )
                    c.execute(
                        update(ruleset).where(ruleset.c.id == rid).values(data=updated)
                    )
        if scope == 1 and not c.scalar(
            select(events.c.id).where(events.c.scope == scope)
        ):
            record(
                c,
                jobs,
                status="Synthetic",
                count=ingest(c, [parse(x, True) for x in fixtures()]),
            )


def create_user(name, password, role="admin"):
    if (
        not re.fullmatch("[a-zA-Z0-9_-]{2,32}", name)
        or len(password) < 14
        or len(password) > 128
        or role not in ("admin", "analyst", "viewer")
    ):
        raise ValueError("Invalid user, password length or role")
    with engine.begin() as c:
        add(c, users, username=name, password=hasher.hash(password), role=role)


if __name__ == "__main__":
    initialize()
    if len(sys.argv) > 1 and not sys.stdin.isatty():
        raise SystemExit("Use interactive terminal")
    if len(sys.argv) > 1:
        create_user(
            sys.argv[1],
            getpass.getpass("Local password (14-128 characters) "),
            sys.argv[2] if len(sys.argv) > 2 else "admin",
        )
