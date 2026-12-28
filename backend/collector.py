import boto3, time, threading, random
from contextlib import contextmanager
from pathlib import Path
from botocore.config import Config
from botocore.exceptions import (
    ClientError,
    ConnectionClosedError,
    EndpointConnectionError,
    ReadTimeoutError,
)
from filelock import FileLock, Timeout
from sqlalchemy import text
from events import regions, mask
from store import *

lock = threading.Lock()
RETRYABLE = {
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "RequestLimitExceeded",
    "ServiceUnavailable",
    "ServiceUnavailableException",
    "InternalError",
    "InternalFailure",
    "RequestTimeout",
    "RequestTimeoutException",
}
GOOD_RESULTS = {"Synced", "Partial", "Capped"}


class StopCollection(Exception):
    pass


def pause(seconds, stop):
    if stop is None:
        time.sleep(seconds)
    elif stop.wait(seconds):
        raise StopCollection()


def request_with_retry(call, stop=None, **params):
    attempts = min(8, max(1, int(os.getenv("CLOUDTRAIL_RETRY_ATTEMPTS", 5))))
    for attempt in range(attempts):
        if stop and stop.is_set():
            raise StopCollection()
        try:
            return call(**params)
        except (
            ClientError,
            ConnectionClosedError,
            EndpointConnectionError,
            ReadTimeoutError,
        ) as exc:
            status = (
                exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0)
                if isinstance(exc, ClientError)
                else 0
            )
            retryable = (
                not isinstance(exc, ClientError)
                or error_code(exc) in RETRYABLE
                or status in (429, 500, 502, 503, 504)
            )
            if not retryable or attempt == attempts - 1:
                raise
            pause(random.uniform(0, min(15, 0.6 * 2**attempt)), stop)


def open_session():
    return boto3.Session(profile_name=os.getenv("AWS_PROFILE", "cloudwatchtower"))


def error_code(exc):
    code = (
        exc.response.get("Error", {}).get("Code", "")
        if isinstance(exc, ClientError)
        else type(exc).__name__
    )
    return code if re.fullmatch(r"[a-zA-Z0-9]{1,60}", code) else "Unavailable"


def poll_interval():
    return max(60, int(os.getenv("INTERVAL", 300)))


def client(session, service, region):
    return session.client(
        service,
        region_name=region,
        config=Config(
            connect_timeout=5,
            read_timeout=12,
            retries={
                "mode": "standard",
                "total_max_attempts": 1 if service in ("sts", "cloudtrail") else 4,
            },
        ),
    )


def fetch(api, start, end, limit=200, name=None, source=None):
    batch, token, _ = fetch_pages(api, start, end, limit, name, source)
    return batch, token is None


def fetch_pages(
    api,
    start,
    end,
    limit,
    name=None,
    source=None,
    token=None,
    page_size=None,
    stop=None,
):
    args = dict(StartTime=start, EndTime=end)
    page_size = page_size or min(limit, 50)
    if token:
        args["NextToken"] = token
    if name or source:
        args["LookupAttributes"] = [
            dict(
                AttributeKey="EventName" if name else "EventSource",
                AttributeValue=name or source,
            )
        ]
    batch = []
    skipped = 0
    while True:
        page = request_with_retry(api.lookup_events, stop, **args, MaxResults=page_size)
        rows = page.get("Events", [])
        for row in rows:
            try:
                event = parse(row)
            except (ValueError, TypeError, OverflowError):
                skipped += 1
                continue
            if not source or event["source"] == source:
                batch.append(event)
        limit -= len(rows)
        token = page.get("NextToken")
        if not token:
            return batch, None, skipped
        if token == args.get("NextToken"):
            raise ValueError("CloudTrail repeated a pagination token")
        if limit <= 0 or not rows or (stop and stop.wait(0.55)):
            return batch, token, skipped
        args["NextToken"] = token
        if stop is None:
            time.sleep(0.55)


@contextmanager
def writer():
    # Coordinate CLI and API processes without holding a SQLite write lock during AWS requests.
    if not lock.acquire(False):
        yield False
        return
    try:
        if engine.dialect.name == "postgresql":
            with engine.connect() as c:
                yield c.scalar(text("select pg_try_advisory_xact_lock(26072402)"))
        elif engine.url.database in (None, "", ":memory:"):
            yield True
        else:
            lease = FileLock(
                str(Path(engine.url.database).resolve()) + ".collector.lock"
            )
            try:
                lease.acquire(timeout=0)
            except Timeout:
                yield False
            else:
                try:
                    yield True
                finally:
                    lease.release()
    finally:
        lock.release()


def record_result(c, result, operator):
    from audit_log import append

    previous = (
        c.scalar(
            select(jobs.c.data)
            .where(jobs.c.scope == scope, jobs.c.region == result["region"])
            .order_by(jobs.c.id.desc())
            .limit(1)
        )
        or {}
    )
    count = previous.get("consecutiveFailures", 0)
    timestamp = previous.get("lastRecovery")
    status = result["status"]
    if status in GOOD_RESULTS:
        timestamp = clock() if count else timestamp
        count = 0
    elif status not in ("Stopped", "Superseded"):
        count += 1
    result.update(consecutiveFailures=count, lastRecovery=timestamp)
    add(c, jobs, scope=scope, time=clock(), region=result["region"], data=result)
    append(
        c,
        operator,
        "CloudTrail collection",
        scope=scope,
        region=result["region"],
        status=status,
        count=result["count"],
    )


def sync(
    start=None,
    end=None,
    limit=None,
    name=None,
    source=None,
    stop=None,
    operator="collector",
):
    if scope != 2:
        raise ValueError("Live mode required")
    limit = int(os.getenv("CLOUDTRAIL_LIMIT", "200")) if limit is None else limit
    if not 1 <= limit <= 10000:
        raise ValueError("CloudTrail limit must be 1–10000")
    incremental = not any((start, end, name, source))
    results = []
    with writer() as acquired:
        if not acquired:
            return [{"status": "Busy"}]
        for region in regions:
            if stop and stop.is_set():
                break
            result = dict(region=region, count=0, incremental=incremental)
            cursor = None
            key = None
            try:
                session = open_session()
                account = mask(
                    request_with_retry(
                        client(session, "sts", region).get_caller_identity, stop
                    )["Account"]
                )
                key = account + "/" + region
                cursor_query = select(collection_cursors.c.data).where(
                    collection_cursors.c.scope == scope,
                    collection_cursors.c.region == key,
                )
                checkpoint_query = select(checkpoints.c.time).where(
                    checkpoints.c.scope == scope, checkpoints.c.region == key
                )
                with engine.connect() as c:
                    last = c.scalar(checkpoint_query)
                    if incremental:
                        cursor = c.scalar(cursor_query)
                until = stamp(end) if end else now()
                floor = now() - timedelta(days=90) + timedelta(minutes=1)
                since = (
                    stamp(start)
                    if start
                    else stamp(last)
                    - timedelta(
                        minutes=int(os.getenv("CLOUDTRAIL_OVERLAP_MINUTES", 15))
                    )
                    if last
                    else until
                    - timedelta(hours=int(os.getenv("CLOUDTRAIL_INITIAL_HOURS", 24)))
                )
                if cursor and stamp(cursor["start"]) >= floor:
                    since, until = stamp(cursor["start"]), stamp(cursor["end"])
                    token = cursor["token"]
                    page_size = cursor["pageSize"]
                else:
                    token = None
                    page_size = min(limit, 50)
                    since = max(since, floor)
                if since >= until:
                    raise ValueError()
                batch, next_token, skipped = fetch_pages(
                    client(session, "cloudtrail", region),
                    since,
                    until,
                    limit,
                    name,
                    source,
                    token,
                    page_size,
                    stop,
                )
                for e in batch:
                    e["account"] = e["account"] or account
                    e["region"] = e["region"] or region
                with engine.begin() as c:
                    lock_scope(c)
                    if incremental and (
                        c.scalar(cursor_query),
                        c.scalar(checkpoint_query),
                    ) != (cursor, last):
                        results.append(dict(result, status="Superseded"))
                        continue
                    result.update(
                        count=ingest(c, batch, acquired=True),
                        status=(
                            "Partial"
                            if skipped or (token and cursor["skipped"])
                            else "Synced"
                        )
                        if not next_token
                        else "Capped",
                        skipped=skipped
                        + ((cursor or {}).get("skipped", 0) if token else 0),
                        windowEnd=until.isoformat(),
                    )
                    if incremental:
                        c.execute(
                            collection_cursors.delete().where(
                                collection_cursors.c.scope == scope,
                                collection_cursors.c.region == key,
                            )
                        )
                        if next_token:
                            add(
                                c,
                                collection_cursors,
                                scope=scope,
                                region=key,
                                data=dict(
                                    start=since.isoformat(),
                                    end=until.isoformat(),
                                    token=next_token,
                                    skipped=result["skipped"],
                                    pageSize=page_size,
                                ),
                            )
                        elif last:
                            c.execute(
                                update(checkpoints)
                                .where(
                                    checkpoints.c.region == key,
                                    checkpoints.c.scope == scope,
                                )
                                .values(time=until.isoformat())
                            )
                        else:
                            add(
                                c,
                                checkpoints,
                                scope=scope,
                                region=key,
                                time=until.isoformat(),
                            )
                    record_result(c, result, operator)
            except Exception as exc:
                code = "Stopped" if isinstance(exc, StopCollection) else error_code(exc)
                result.update(status=code, count=0)
                with engine.begin() as c:
                    lock_scope(c)
                    if key and cursor and code == "InvalidNextTokenException":
                        if c.scalar(cursor_query) == cursor:
                            c.execute(
                                collection_cursors.delete().where(
                                    collection_cursors.c.scope == scope,
                                    collection_cursors.c.region == key,
                                )
                            )
                    record_result(c, result, operator)
            results.append(result)
    return results


def poll(stop):
    failures = 0
    while not stop.is_set():
        try:
            results = sync(stop=stop)
            failed = any(
                r["status"] not in GOOD_RESULTS | {"Busy", "Stopped", "Superseded"}
                for r in results
            )
        except Exception as exc:
            failed = True
            logging.error("CloudTrail poll unavailable (%s)", error_code(exc))
        failures = min(failures + 1, 5) if failed else 0
        interval = poll_interval()
        delay = (
            interval
            if not failures
            else random.uniform(interval, interval + min(900, 10 * 2**failures))
        )
        stop.wait(delay)


if __name__ == "__main__":
    import argparse
    import signal

    p = argparse.ArgumentParser()
    for k in ("start", "end", "name", "source"):
        p.add_argument("--" + k)
    p.add_argument("--limit", type=int)
    p.add_argument("--poll", action="store_true")
    args = vars(p.parse_args())
    poll = args.pop("poll")
    initialize()
    stop = threading.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: stop.set())
    while not stop.is_set():
        print(sync(**args, stop=stop))
        if not poll:
            break
        stop.wait(poll_interval())
