"""Durable, owner-scoped exports with bounded generation and resumable claims."""

import logging
import os
import re
import secrets
from pathlib import Path

from sqlalchemy import and_, func, or_, select

import store
from audit_log import append
from events import stamp, timedelta
from report_stream import limit, stream
from schema import export_jobs, reports, users

LEASE_SECONDS = 120
ACTIVE = ("Queued", "Running", "Cancelling")


class Cancelled(Exception):
    pass


def data_dir():
    path = Path(
        os.getenv("REPORT_EXPORT_DIR")
        or Path(__file__).resolve().parent.parent / "private" / "exports"
    )
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def expiry():
    return (
        store.now()
        + timedelta(hours=max(1, min(168, int(os.getenv("REPORT_EXPIRY_HOURS", "24")))))
    ).isoformat()


def lease():
    return (store.now() + timedelta(seconds=LEASE_SECONDS)).isoformat()


def file_path(row):
    if not re.fullmatch(r"[0-9a-f]{32}", row.token):
        raise ValueError("Invalid export token")
    return data_dir() / row.token


def owner_query(owner):
    return select(export_jobs).where(
        export_jobs.c.scope == store.scope, export_jobs.c.owner == owner
    )


def encode(row):
    return dict(
        id=row.id,
        status=row.status,
        kind=row.data["kind"],
        format=row.data["format"],
        incident=row.data.get("incident"),
        time=row.time,
        done=row.done,
        expires=row.expires,
    )


def enqueue(c, user, kind, fmt, incident):
    store.lock_scope(c)
    active = c.scalar(
        select(func.count())
        .select_from(export_jobs)
        .where(
            export_jobs.c.scope == store.scope,
            export_jobs.c.owner == user.id,
            export_jobs.c.status.in_(ACTIVE),
        )
    )
    if active >= 3:
        raise ValueError("Finish or cancel an active export first")
    identifier = store.add(
        c,
        export_jobs,
        scope=store.scope,
        owner=user.id,
        time=store.clock(),
        done=0,
        token=secrets.token_hex(16),
        status="Queued",
        data=dict(kind=kind, format=fmt, incident=incident),
    )
    append(
        c,
        user.username,
        "Queued report export",
        actorId=user.id,
        target=identifier,
        format=fmt,
    )
    return identifier


def cancel(c, row, user):
    new_status = "Cancelled" if row.status == "Queued" else "Cancelling"
    result = c.execute(
        export_jobs.update()
        .where(
            export_jobs.c.id == row.id,
            export_jobs.c.status == row.status,
            export_jobs.c.owner == user.id,
            export_jobs.c.scope == store.scope,
        )
        .values(status=new_status)
    )
    if result.rowcount:
        append(
            c,
            user.username,
            "Cancelled report export",
            actorId=user.id,
            target=row.id,
            status=new_status,
        )
    return bool(result.rowcount)


def claim(c, now):
    runnable = or_(
        export_jobs.c.status == "Queued",
        and_(export_jobs.c.status == "Running", export_jobs.c.lease <= now),
    )
    next_job = (
        select(export_jobs.c.id)
        .where(export_jobs.c.scope == store.scope, runnable)
        .order_by(export_jobs.c.id)
        .limit(1)
        .scalar_subquery()
    )
    statement = (
        export_jobs.update()
        .where(export_jobs.c.id == next_job, runnable)
        .values(
            status="Running",
            lease=lease(),
            worker=secrets.token_hex(12),
            done=0,
        )
        .returning(export_jobs)
    )
    return c.execute(statement).first()


def progress(row, amount, stop):
    with store.engine.begin() as c:
        result = c.execute(
            export_jobs.update()
            .where(
                export_jobs.c.id == row.id,
                export_jobs.c.worker == row.worker,
                export_jobs.c.status == "Running",
            )
            .values(done=amount, lease=lease())
        )
    if stop.is_set() or not result.rowcount:
        raise Cancelled()


def cleanup(c, now):
    stale = or_(
        and_(export_jobs.c.status == "Cancelling", export_jobs.c.lease <= now),
        and_(export_jobs.c.status == "Completed", export_jobs.c.expires <= now),
    )
    for row in c.execute(
        select(export_jobs).where(export_jobs.c.scope == store.scope, stale).limit(50)
    ):
        file_path(row).unlink(missing_ok=True)
        c.execute(
            export_jobs.update()
            .where(export_jobs.c.id == row.id, export_jobs.c.status == row.status)
            .values(status="Expired" if row.status == "Completed" else "Cancelled")
        )
    # Staging files of an interrupted worker eventually age out.
    for path in data_dir().glob("*.part"):
        try:
            if store.now().timestamp() - path.stat().st_mtime > LEASE_SECONDS * 10:
                path.unlink(missing_ok=True)
        except FileNotFoundError:
            pass


def run_one(stop):
    with store.engine.begin() as c:
        row = claim(c, store.clock())
    if row is None:
        return False
    target = file_path(row)
    temporary = target.with_suffix("." + row.worker + ".part")
    fmt = row.data["format"]
    kind = row.data["kind"]
    try:
        with (
            store.engine.connect() as c,
            os.fdopen(
                os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "wb"
            ) as output,
        ):
            payload = stream(
                c,
                row.scope,
                kind,
                fmt,
                row.data.get("incident"),
                generated=stamp(row.time),
                maximum=limit(),
                progress=lambda amount: progress(row, amount, stop),
            )
            for block in payload:
                output.write(block)
            output.flush()
            os.fsync(output.fileno())
        with store.engine.begin() as c:
            # Transition and publish together. A crash before commit is retried after the lease.
            result = c.execute(
                export_jobs.update()
                .where(
                    export_jobs.c.id == row.id,
                    export_jobs.c.worker == row.worker,
                    export_jobs.c.status == "Running",
                )
                .values(status="Completed", expires=expiry(), lease=None)
            )
            if not result.rowcount:
                raise Cancelled()
            target = file_path(row)
            temporary.replace(target)
            actor = c.scalar(select(users.c.username).where(users.c.id == row.owner))
            store.add(
                c,
                reports,
                scope=row.scope,
                time=store.clock(),
                data=dict(
                    kind=kind,
                    format=fmt,
                    incident=row.data.get("incident"),
                    job=row.id,
                ),
            )
            append(
                c,
                actor or "export-worker",
                "Completed report export",
                scope=row.scope,
                target=row.id,
                format=fmt,
                status="Completed",
            )
    except Cancelled:
        with store.engine.begin() as c:
            current = c.scalar(
                select(export_jobs.c.status).where(
                    export_jobs.c.id == row.id, export_jobs.c.worker == row.worker
                )
            )
            if current in ("Running", "Cancelling"):
                c.execute(
                    export_jobs.update()
                    .where(
                        export_jobs.c.id == row.id,
                        export_jobs.c.worker == row.worker,
                        export_jobs.c.status == current,
                    )
                    .values(
                        status="Cancelled" if current == "Cancelling" else "Queued",
                        lease=None,
                        worker=None,
                    )
                )
    except Exception as exc:
        logging.error("Export job failed (%s)", type(exc).__name__)
        with store.engine.begin() as c:
            result = c.execute(
                export_jobs.update()
                .where(
                    export_jobs.c.id == row.id,
                    export_jobs.c.worker == row.worker,
                    export_jobs.c.status == "Running",
                )
                .values(status="Failed", lease=None)
            )
            if result.rowcount:
                append(
                    c,
                    "export-worker",
                    "Report export failed",
                    scope=row.scope,
                    target=row.id,
                    format=fmt,
                    status="Failed",
                )
    finally:
        temporary.unlink(missing_ok=True)
    return True
