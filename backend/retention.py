"""Read-only preview of records eligible for archival. Never delete evidence."""

from store import engine, scope, now, timedelta, os
from schema import events
from sqlalchemy import select, func


def estimate():
    days = int(os.getenv("RETENTION_DAYS", 30))
    if days < 1:
        raise ValueError("Invalid retention")
    cutoff = (now() - timedelta(days=days)).isoformat()
    with engine.connect() as c:
        return c.scalar(
            select(func.count())
            .select_from(events)
            .where(events.c.scope == scope, events.c.time < cutoff)
        )


if __name__ == "__main__":
    print("Events outside target retention", estimate())
