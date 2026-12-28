"""Independently stored, authenticated audit checkpoints and verification history."""

import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path

from filelock import FileLock, Timeout
from sqlalchemy import select

import store
from audit_log import GENESIS, load_key, verify
from events import stamp
from schema import audit_anchors, audit_checks


class CheckpointError(Exception):
    pass


def interval():
    return max(60, min(86400, int(os.getenv("AUDIT_CHECKPOINT_INTERVAL", "900"))))


def directory():
    path = Path(
        os.getenv("AUDIT_CHECKPOINT_DIR")
        or Path(__file__).resolve().parent.parent / "private" / "audit-checkpoints"
    )
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    return path


def sign(secret, details):
    value = json.dumps(
        details, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    )
    return hmac.new(secret, value.encode(), hashlib.sha256).hexdigest()


def head_row(c):
    return c.execute(
        select(audit_anchors).where(audit_anchors.c.scope == store.scope)
    ).first()


def namespace():
    with store.engine.begin() as c:
        store.lock_scope(c)
        anchor = head_row(c)
        if anchor:
            return anchor.namespace
        name = secrets.token_hex(16)
        store.add(
            c,
            audit_anchors,
            scope=store.scope,
            namespace=name,
            sequence=0,
            digest=GENESIS,
        )
        return name


def read_chain(root, anchor, secret):
    pattern = re.compile(anchor.namespace + r"\.(\d{12})\.json")
    paths = sorted(
        path
        for path in root.glob(anchor.namespace + ".*.json")
        if pattern.fullmatch(path.name)
    )
    if len(paths) < anchor.sequence:
        raise CheckpointError("Missing independent checkpoint")
    previous = GENESIS
    tail = None
    for sequence, path in enumerate(paths, 1):
        if pattern.fullmatch(path.name)[1] != f"{sequence:012}":
            raise CheckpointError("Checkpoint sequence is incomplete")
        if path.stat().st_size > 4096:
            raise CheckpointError("Checkpoint file exceeds expected size")
        with path.open(encoding="utf-8") as file:
            envelope = json.load(file)
        payload = envelope["payload"]
        digest = envelope["mac"]
        if (
            payload["namespace"] != anchor.namespace
            or payload["scope"] != anchor.scope
            or payload["sequence"] != sequence
            or payload["previous"] != previous
            or not hmac.compare_digest(sign(secret, payload), digest)
        ):
            raise CheckpointError("Checkpoint signature or linkage is inconsistent")
        if sequence == anchor.sequence and not hmac.compare_digest(
            anchor.digest, digest
        ):
            raise CheckpointError("Checkpoint differs from the recorded receipt")
        previous = digest
        tail = payload
    return tail, previous


def publish(root, payload, digest):
    name = f"{payload['namespace']}.{payload['sequence']:012}.json"
    temporary = root / (name + "." + secrets.token_hex(8) + ".part")
    try:
        with os.fdopen(
            os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600),
            "w",
            encoding="utf-8",
        ) as target:
            json.dump({"payload": payload, "mac": digest}, target, sort_keys=True)
            target.flush()
            os.fsync(target.fileno())
        temporary.replace(root / name)
    finally:
        temporary.unlink(missing_ok=True)


def check(*, create=False):
    name = namespace()
    if not re.fullmatch(r"[a-f0-9]{32}", name):
        raise CheckpointError("Invalid checkpoint namespace")
    try:
        root = directory()
        with FileLock(str(root / (name + ".lock")), timeout=5):
            with store.engine.begin() as c:
                store.lock_scope(c)
                anchor = head_row(c)
                secret = load_key(
                    os.getenv("AUDIT_CHECKPOINT_KEY_FILE") or str(root / ".seal.key"),
                    os.getenv("AUDIT_CHECKPOINT_HMAC_KEY"),
                )
                last, digest = read_chain(root, anchor, secret)
                result = verify(c, store.scope, last["head"] if last else None)
                if not result["valid"]:
                    raise CheckpointError(
                        "Audit chain is invalid or has rolled back past the independent checkpoint"
                    )
                if last and last.get("legacy_digest") != result["legacy_digest"]:
                    raise CheckpointError(
                        "Legacy audit records differ from the verified baseline"
                    )
                if create and (last is None or last["head"] != result["head"]):
                    payload = dict(
                        namespace=name,
                        scope=store.scope,
                        previous=digest,
                        sequence=last["sequence"] + 1 if last else 1,
                        head=result["head"],
                        signed=result["signed"],
                        legacy_digest=result["legacy_digest"],
                        time=store.clock(),
                    )
                    digest = sign(secret, payload)
                    publish(root, payload, digest)
                    last = payload
                if last and last["sequence"] > anchor.sequence:
                    c.execute(
                        audit_anchors.update()
                        .where(audit_anchors.c.id == anchor.id)
                        .values(sequence=last["sequence"], digest=digest)
                    )
                data = dict(
                    state="Healthy" if last else "Unknown",
                    message="Independent checkpoint verified"
                    if last
                    else "Audit chain verified; awaiting independent checkpoint",
                    sequence=last["sequence"] if last else 0,
                    signed=result["signed"],
                    checkpoint_time=last["time"] if last else None,
                )
    except CheckpointError as exc:
        data = dict(state="Degraded", message=str(exc))
    except (OSError, ValueError, KeyError, TypeError, Timeout):
        data = dict(
            state="Unavailable",
            message="Checkpoint storage, format or signing key is unavailable",
        )
    with store.engine.begin() as c:
        store.add(
            c,
            audit_checks,
            scope=store.scope,
            time=store.clock(),
            status=data["state"],
            data=data,
        )
    return data


def history(c, size=20):
    rows = c.execute(
        select(audit_checks)
        .where(audit_checks.c.scope == store.scope)
        .order_by(audit_checks.c.id.desc())
        .limit(size)
    )
    return [dict(row.data, time=row.time) for row in rows]


def health(c):
    result = next(
        iter(history(c, 1)),
        {"state": "Unknown", "message": "Awaiting audit verification"},
    )
    if result["state"] == "Healthy" and store.now() - stamp(
        result["time"]
    ) > store.timedelta(seconds=interval() * 2):
        return dict(result, state="Degraded", message="Last verification is overdue")
    return result
