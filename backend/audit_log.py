"""Append and verify a mode-scoped HMAC chain over audit records."""

import argparse
import hashlib
import hmac
import json
import os
import secrets
from functools import lru_cache
from pathlib import Path

from filelock import FileLock
from sqlalchemy import func, select

import store
from schema import audit, connections

GENESIS = "0" * 64
FIELDS = {
    "actorId",
    "incident",
    "note",
    "fromStatus",
    "toStatus",
    "fromOwner",
    "toOwner",
    "enabled",
    "severity",
    "region",
    "status",
    "count",
    "format",
    "role",
    "fromRole",
    "target",
    "reason",
    "targetKind",
    "aiTask",
    "jobId",
    "model",
    "validation",
    "durationMs",
    "feedback",
}


@lru_cache(maxsize=2)
def load_key(filename, environment):
    if environment:
        value = bytes.fromhex(environment)
    else:
        path = Path(filename)
        with FileLock(str(path) + ".lock", timeout=5):
            if not path.exists():
                with os.fdopen(
                    os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w"
                ) as output:
                    output.write(secrets.token_hex(32))
                    output.flush()
                    os.fsync(output.fileno())
            value = bytes.fromhex(path.read_text(encoding="ascii").strip())
    if len(value) != 32:
        raise ValueError("Audit key must contain 32 bytes")
    return value


def key():
    return load_key(
        os.getenv("AUDIT_KEY_FILE") or str(Path(__file__).with_name(".audit.key")),
        os.getenv("AUDIT_HMAC_KEY"),
    )


def signature(secret, identifier, scope, timestamp, data, previous, incident):
    canonical = json.dumps(
        [1, identifier, scope, timestamp, incident, data, previous],
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hmac.new(secret, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def append(c, actor, action, *, scope=None, **details):
    scope = store.scope if scope is None else scope
    # Serialize the chain head and the domain mutation in the same transaction.
    c.execute(
        connections.update()
        .where(connections.c.id == scope)
        .values(mode=connections.c.mode)
    )
    secret = key()
    head = c.execute(
        select(audit)
        .where(audit.c.scope == scope, audit.c.seal.is_not(None))
        .order_by(audit.c.id.desc())
        .limit(1)
    ).first()
    previous = GENESIS
    if head:
        expected = signature(
            secret, head.id, scope, head.time, head.data, head.previous, head.incident
        )
        if not hmac.compare_digest(expected, head.seal):
            raise RuntimeError("Audit chain head failed verification")
        previous = head.seal
    timestamp = store.clock()
    data = dict(
        user=actor, action=action, **{k: v for k, v in details.items() if k in FIELDS}
    )
    incident = details.get("incident")
    if c.dialect.name == "postgresql":
        identifier = c.exec_driver_sql(
            "SELECT nextval(pg_get_serial_sequence('audit', 'id'))"
        ).scalar_one()
    else:
        identifier = c.scalar(select(func.coalesce(func.max(audit.c.id), 0))) + 1
    return store.add(
        c,
        audit,
        id=identifier,
        scope=scope,
        time=timestamp,
        data=data,
        incident=incident,
        previous=previous,
        seal=signature(secret, identifier, scope, timestamp, data, previous, incident),
    )


def verify(c, scope, expected_head=None):
    secret = key()
    previous = GENESIS
    legacy = signed = 0
    legacy_digest = hashlib.sha256()
    legacy_through = (
        c.scalar(
            select(connections.c.legacy_audit_through).where(connections.c.id == scope)
        )
        or 0
    )
    anchor_seen = expected_head is None or expected_head == GENESIS
    for row in c.execute(
        select(audit)
        .where(audit.c.scope == scope)
        .order_by(audit.c.id)
        .execution_options(yield_per=500)
    ):
        if row.seal is None and row.previous is None and row.id <= legacy_through:
            legacy += 1
            serialized = json.dumps(
                [row.id, row.time, row.incident, row.data],
                sort_keys=True,
                ensure_ascii=True,
                separators=(",", ":"),
            )
            legacy_digest.update(serialized.encode("utf-8") + b"\n")
            continue
        tag = signature(
            secret, row.id, scope, row.time, row.data, previous, row.incident
        )
        if row.previous != previous or not hmac.compare_digest(tag, row.seal or ""):
            return dict(valid=False, invalidId=row.id, legacy=legacy, signed=signed)
        signed += 1
        previous = row.seal
        anchor_seen = anchor_seen or previous == expected_head
    return dict(
        valid=anchor_seen,
        legacy=legacy,
        signed=signed,
        head=previous,
        legacy_digest=legacy_digest.hexdigest(),
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--expected-head", help="Previously recorded chain head from trusted storage"
    )
    with store.engine.connect() as conn:
        result = verify(conn, store.scope, parser.parse_args().expected_head)
    print(json.dumps(result))
    raise SystemExit(0 if result["valid"] else 1)
