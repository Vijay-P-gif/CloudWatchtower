"""Explicit single-notification delivery. Run only with an opted-in channel."""

import os, sys, time
from sqlalchemy import select, update
from store import engine, scope
from schema import events, findings, inbox
from audit_log import append
from integrations import send


def deliver(identifier, channel):
    if channel not in ("smtp", "sns") or os.getenv("ENABLE_DELIVERY") != channel:
        raise RuntimeError("Channel disabled")
    with engine.begin() as c:
        item = c.execute(
            select(inbox.c.status, findings.c.data)
            .select_from(
                inbox.join(findings).join(events, findings.c.event == events.c.id)
            )
            .where(inbox.c.id == identifier, events.c.scope == scope)
        ).first()
        if not item or item.status != "Local":
            return "Unavailable"
        claim = c.execute(
            update(inbox)
            .where(inbox.c.id == identifier, inbox.c.status == "Local")
            .values(status="Sending")
        )
        if claim.rowcount != 1:
            return "Busy"
    status = "Failed"
    for attempt in range(3):
        try:
            send(channel, item.data["severity"])
            status = "Sent"
            break
        except Exception:
            if attempt < 2:
                time.sleep(2**attempt)
    with engine.begin() as c:
        c.execute(update(inbox).where(inbox.c.id == identifier).values(status=status))
        append(
            c,
            "local-cli",
            f"{channel} notification",
            scope=scope,
            target=identifier,
            status=status,
        )
    return status


if __name__ == "__main__":
    print(deliver(int(sys.argv[1]), sys.argv[2]))
