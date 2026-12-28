from fastapi import FastAPI, Request, Response, HTTPException, Depends, Query
from fastapi.responses import JSONResponse, RedirectResponse, StreamingResponse
from fastapi.exceptions import RequestValidationError
from starlette.middleware.trustedhost import TrustedHostMiddleware
from contextlib import asynccontextmanager
from pydantic import BaseModel, Field
from typing import Literal
from collections import defaultdict, deque
import time, secrets, hashlib, json, threading
from urllib.parse import urlsplit
from datetime import datetime, UTC
from sqlalchemy import func
from sqlalchemy.exc import SQLAlchemyError
from argon2.exceptions import VerificationError
from store import *
from collector import sync, regions, poll, poll_interval, lock as collector_lock
from reporting import kinds
import posture
import queries
import federation
import attack
import audit_checkpoint
import operations
import phase4_api
import ai_api
from report_stream import FORMATS, stream
from audit_log import append as append_audit, verify as verify_audit

auto_poll = mode == "live" and os.getenv("CLOUDTRAIL_AUTO_POLL") == "1"
origins = {"http://127.0.0.1:5173", "http://localhost:5173", "http://127.0.0.1:8000"}
custom_origin = os.getenv("APP_ORIGIN")
secure_cookies = bool(custom_origin) or os.getenv("SESSION_COOKIE_SECURE") == "1"
allowed_hosts = {"127.0.0.1", "localhost", "testserver"}
if custom_origin:
    origin = urlsplit(custom_origin)
    if (
        origin.scheme != "https"
        or not origin.hostname
        or origin.path
        or origin.query
        or origin.fragment
        or origin.username
    ):
        raise ValueError("APP_ORIGIN must be an HTTPS origin")
    origins.add(custom_origin)
    allowed_hosts.add(origin.hostname)


@asynccontextmanager
async def lifetime(app):
    stop = threading.Event()
    worker = None
    app.state.stop_collection = stop
    app.state.local_ai = ai_api.Manager(ai_log)
    maintenance = threading.Thread(
        target=operations.run, args=(stop,), daemon=True, name="siem-maintenance"
    )
    maintenance.start()
    if auto_poll:
        worker = threading.Thread(
            target=poll, args=(stop,), daemon=True, name="cloudtrail-poll"
        )
        worker.start()
    try:
        yield
    finally:
        stop.set()
        import asyncio

        await app.state.local_ai.shutdown()
        await asyncio.gather(
            *(
                asyncio.to_thread(thread.join, 20)
                for thread in (worker, maintenance)
                if thread
            )
        )


app = FastAPI(title="CloudWatchtower", lifespan=lifetime)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=sorted(allowed_hosts))
dummy = hasher.hash(secrets.token_urlsafe())
hits = defaultdict(deque)
mutex = threading.Lock()
last_prune = 0.0


@app.middleware("http")
async def guard(req: Request, next):
    response = await guarded_response(req, next)
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if req.url.path.startswith("/api/"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
        )
    if req.url.scheme == "https" or custom_origin:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


async def guarded_response(req, next):
    global last_prune
    if req.method not in ("GET", "HEAD"):
        origin = req.headers.get("origin")
        if (
            req.headers.get("x-tower") != "1"
            or (origin is not None and origin not in origins)
            or req.headers.get("sec-fetch-site") == "cross-site"
        ):
            return JSONResponse({"detail": "Origin denied"}, 403)
        length = req.headers.get("content-length", "")
        if (
            not (length.isascii() and length.isdecimal() and len(length) <= 5)
            or int(length) > 16384
        ):
            return JSONResponse({"detail": "Body limit"}, 413)
    login = req.url.path.rstrip("/") in (
        "/api/login",
        "/api/oidc/start",
        "/api/oidc/callback",
    )
    current = time.monotonic()
    with mutex:
        if current - last_prune >= 60:
            for key in list(hits):
                if not hits[key] or hits[key][-1] <= current - 60:
                    del hits[key]
            last_prune = current
        bucket = hits[req.client.host if req.client else "local", login]
        while bucket and bucket[0] <= current - 60:
            bucket.popleft()
        if len(bucket) >= (10 if login else 600):
            return JSONResponse(
                {"detail": "Try later"}, 429, headers={"Retry-After": "60"}
            )
        bucket.append(current)
    try:
        return await next(req)
    except Exception as ex:
        logging.error(json.dumps(dict(error=type(ex).__name__)))
        return JSONResponse({"detail": "Service unavailable"}, 500)


@app.exception_handler(RequestValidationError)
async def invalid(req, exc):
    return JSONResponse({"detail": "Check input"}, 422)


def db():
    with engine.begin() as c:
        yield c


def digest(s):
    return hashlib.sha256((mode + s).encode()).hexdigest()


def auth(req: Request, c=Depends(db)):
    u = c.execute(
        select(users)
        .join(sessions)
        .where(
            sessions.c.digest == digest(req.cookies.get("tower", "")),
            sessions.c.expires > clock(),
            users.c.active.is_(True),
        )
    ).first()
    if not u or u.role not in ("viewer", "analyst", "admin"):
        raise HTTPException(401, "Sign in required")
    return u


def allow(u, admin=False):
    if u.role == "viewer" or admin and u.role != "admin":
        raise HTTPException(403, "Insufficient permissions")


def log(c, u, action, **details):
    append_audit(c, u.username, action, actorId=u.id, scope=scope, **details)


def ai_log(c, job, action, **details):
    append_audit(c, job.username, action, actorId=job.owner, scope=job.scope, **details)


class Login(BaseModel):
    username: str = Field(min_length=2, max_length=32, pattern=r"^[a-zA-Z0-9_-]+$")
    password: str = Field(max_length=128)


@app.post("/api/login")
def login(body: Login, req: Request, response: Response, c=Depends(db)):
    u = c.execute(select(users).where(users.c.username == body.username)).first()
    try:
        verified = hasher.verify(
            u.password if u and u.password else dummy, body.password
        )
    except VerificationError:
        verified = False
    if not verified or not u or not u.password or not u.active:
        append_audit(c, "anonymous", "Sign in failed", reason="invalid_credentials")
        return JSONResponse({"detail": "Invalid login"}, 401)
    issue_session(c, req, response, u)
    log(c, u, "Sign in")
    return {"role": u.role}


def issue_session(c, req, response, u, expires_at=None):
    expiration = now() + timedelta(hours=8)
    if expires_at is not None:
        expiration = min(expiration, expires_at)
    expired = sessions.c.expires <= clock()
    previous = req.cookies.get("tower")
    if previous:
        expired = expired | (sessions.c.digest == digest(previous))
    c.execute(sessions.delete().where(expired))
    key = secrets.token_urlsafe(40)
    add(
        c,
        sessions,
        owner=u.id,
        digest=digest(key),
        expires=expiration.isoformat(),
    )
    response.set_cookie(
        "tower",
        key,
        httponly=True,
        secure=secure_cookies,
        samesite="strict",
        max_age=int((expiration - now()).total_seconds()),
    )


@app.post("/api/logout")
def logout(req: Request, response: Response, u=Depends(auth), c=Depends(db)):
    c.execute(
        sessions.delete().where(sessions.c.digest == digest(req.cookies["tower"]))
    )
    response.delete_cookie(
        "tower", httponly=True, secure=secure_cookies, samesite="strict"
    )
    log(c, u, "Sign out")
    return {}


@app.get("/api/health")
def health():
    try:
        with engine.connect() as c:
            return {"ok": c.scalar(select(1)) == 1}
    except SQLAlchemyError:
        return JSONResponse({"ok": False}, 503)


@app.get("/api/auth/options")
def auth_options():
    return {"oidc": federation.provider() is not None}


@app.post("/api/oidc/start")
def oidc_start(response: Response):
    config = federation.provider()
    if not config:
        raise HTTPException(404, "Federated sign-in unavailable")
    try:
        url, browser = federation.begin(config)
    except Exception:
        with engine.begin() as c:
            append_audit(
                c,
                "anonymous",
                "Federated sign in failed",
                reason="provider_unavailable",
            )
        raise HTTPException(502, "Identity provider unavailable") from None
    response.set_cookie(
        federation.COOKIE,
        browser,
        httponly=True,
        secure=secure_cookies,
        samesite="lax",
        path="/api/oidc",
        max_age=federation.FLOW_AGE,
    )
    return {"url": url}


@app.get("/api/oidc/callback")
def oidc_callback(
    req: Request,
    state: str = Query("", max_length=128),
    code: str = Query("", max_length=4096),
    iss: str = Query("", max_length=2048),
):
    config = federation.provider()
    if not config:
        raise HTTPException(404, "Federated sign-in unavailable")
    response = RedirectResponse(config.origin + "/#/", status_code=303)
    try:
        flow = federation.consume(config, req.cookies.get(federation.COOKIE), state)
        if not code or (iss and iss != config.issuer):
            raise ValueError("Provider declined sign-in")
        claims = federation.exchange(config, flow, code)
        with engine.begin() as c:
            u = federation.principal(c, config, claims)
            if u is None:
                raise ValueError("User inactive")
            issue_session(
                c, req, response, u, datetime.fromtimestamp(claims["exp"], UTC)
            )
            log(c, u, "Federated sign in")
    except Exception:
        with engine.begin() as c:
            append_audit(
                c,
                "anonymous",
                "Federated sign in failed",
                reason="transaction_rejected",
            )
        response = RedirectResponse(
            config.origin + "/?signin=failed#/", status_code=303
        )
    response.delete_cookie(
        federation.COOKIE,
        path="/api/oidc",
        secure=secure_cookies,
        httponly=True,
        samesite="lax",
    )
    return response


class LocalUser(Login):
    password: str = Field(min_length=14, max_length=128)
    role: Literal["viewer", "analyst", "admin"] = "viewer"


class UserUpdate(BaseModel):
    role: Literal["viewer", "analyst", "admin"] | None = None
    active: bool | None = None


@app.get("/api/users")
def list_users(u=Depends(auth), c=Depends(db)):
    allow(u, True)
    local = users.c.password.is_not(None).label("local")
    return [
        dict(row._mapping)
        for row in c.execute(
            select(
                users.c.id, users.c.username, users.c.role, users.c.active, local
            ).order_by(users.c.username)
        )
    ]


@app.post("/api/users")
def add_user(body: LocalUser, u=Depends(auth), c=Depends(db)):
    from sqlalchemy.exc import IntegrityError

    allow(u, True)
    try:
        identifier = add(
            c,
            users,
            username=body.username,
            password=hasher.hash(body.password),
            role=body.role,
        )
    except IntegrityError:
        raise HTTPException(409, "User already exists") from None
    log(c, u, "Created local user", target=identifier, role=body.role)
    return {"id": identifier}


@app.patch("/api/users/{id}")
def edit_user(id: int, body: UserUpdate, u=Depends(auth), c=Depends(db)):
    allow(u, True)
    if c.dialect.name == "postgresql":
        c.exec_driver_sql("SELECT pg_advisory_xact_lock(26072403)")
    else:
        lock_scope(c)
    target = c.execute(select(users).where(users.c.id == id)).first()
    if not target:
        raise HTTPException(404, "User missing")
    if body.role is not None and not target.password:
        raise HTTPException(422, "Federated roles follow provider group mapping")
    role = body.role or target.role
    active = target.active if body.active is None else body.active
    if (
        target.password
        and target.active
        and target.role == "admin"
        and (not active or role != "admin")
    ):
        remaining = c.scalar(
            select(func.count())
            .select_from(users)
            .where(
                users.c.id != id,
                users.c.password.is_not(None),
                users.c.active.is_(True),
                users.c.role == "admin",
            )
        )
        if not remaining:
            raise HTTPException(409, "Keep an active local administrator")
    c.execute(users.update().where(users.c.id == id).values(role=role, active=active))
    c.execute(sessions.delete().where(sessions.c.owner == id))
    log(
        c,
        u,
        "Updated user permissions",
        target=id,
        fromRole=target.role,
        role=role,
        enabled=active,
    )
    return {}


@app.get("/api/audit/integrity")
def integrity(u=Depends(auth), c=Depends(db)):
    allow(u, True)
    return verify_audit(c, scope)


def snapshot(c, include_audit=True):
    # Compatibility endpoint for external Phase 2 consumers.
    result = {
        name: queries.read(
            c, name, queries.base(name, scope).order_by(table.c.id.desc())
        )
        for name, table in queries.TABLES.items()
        if name != "audit" or include_audit
    }
    result["events"].sort(key=lambda row: row["time"], reverse=True)
    queries.case_history(c, scope, result["incidents"])
    return result


@app.get("/api/status")
@app.get("/api/aws/status")
@app.get("/api/settings")
def status(u=Depends(auth), c=Depends(db)):
    recent = queries.base("sync-history", scope).order_by(jobs.c.id.desc())
    latest = queries.read(c, "sync-history", recent.limit(1))
    successful = jobs.c.data["status"].as_string().in_(("Synced", "Synthetic"))
    success = c.scalar(recent.with_only_columns(jobs.c.time).where(successful).limit(1))
    regional = []
    if mode == "live":
        for region in regions:
            within = recent.where(jobs.c.region == region)
            newest = queries.read(c, "sync-history", within.limit(1))
            regional.append(
                dict(
                    region=region,
                    latest=newest[0] if newest else None,
                    lastSuccess=c.scalar(
                        within.with_only_columns(jobs.c.time).where(successful).limit(1)
                    ),
                )
            )
    return dict(
        mode=mode,
        regions=regions,
        interval=poll_interval(),
        autoPoll=auto_poll,
        collecting=collector_lock.locked(),
        regional=regional,
        retentionDays=int(os.getenv("RETENTION_DAYS", 30)),
        version="0.4",
        role=u.role,
        user=u.username,
        owners=[dict(id=r.id, name=r.username) for r in c.execute(select(users))],
        latest=latest,
        lastSuccess=success,
        alertLevel=os.getenv("ALERT_LEVEL", "High"),
        reports=kinds,
    )


@app.get("/api/system/health")
def system_health(u=Depends(auth), c=Depends(db)):
    settings = status(u, c)
    good = ("Synced", "Synthetic", "Capped", "Partial", "Stopped", "Superseded")
    job_status = jobs.c.data["status"].as_string()
    stats = c.execute(
        queries.scope_query(
            jobs,
            scope,
            func.count(),
            func.count().filter(job_status.not_in(good)),
            func.coalesce(func.sum(jobs.c.data["count"].as_integer()), 0),
        )
    ).one()
    event_time = c.scalar(queries.scope_query(events, scope, func.max(events.c.time)))
    configured = c.execute(
        queries.scope_query(
            ruleset,
            scope,
            func.count(),
            func.count().filter(ruleset.c.data["enabled"].as_boolean().is_(True)),
        )
    ).one()
    regional = settings["regional"]
    for row in regional:
        recent = row["latest"] or {}
        row["state"] = (
            "Unknown"
            if not recent
            else "Healthy"
            if recent["status"] == "Synced"
            else "Degraded"
            if recent["status"] in good
            else "Unavailable"
        )
        row["consecutiveFailures"] = recent.get("consecutiveFailures", 0)
        row["lastRecovery"] = recent.get("lastRecovery")
    states = {row["state"] for row in regional}
    aws = (
        "Unknown"
        if not states or states == {"Unknown"}
        else "Healthy"
        if states == {"Healthy"}
        else "Unavailable"
        if states == {"Unavailable"}
        else "Degraded"
    )
    elapsed = (
        max(0, int((now() - stamp(settings["lastSuccess"])).total_seconds()))
        if settings["lastSuccess"]
        else None
    )
    stale_after = max(900, 3 * settings["interval"])
    fresh = (
        "Unknown"
        if elapsed is None
        else "Healthy"
        if elapsed <= stale_after
        else "Degraded"
    )
    assessment = posture.latest(c)
    services = {}
    for check in assessment["checks"]:
        services.setdefault(check["name"], set()).add(check["status"])
    return dict(
        mode=mode,
        database="Healthy",
        aws=aws,
        regional=regional,
        collector={
            "state": ("Degraded" if auto_poll and fresh == "Degraded" else aws),
            "running": settings["collecting"],
            "automatic": auto_poll,
            "attempts": stats[0],
            "failed": stats[1],
            "processed": stats[2],
        },
        lastSuccess=settings["lastSuccess"],
        latestEvent=event_time,
        freshness=fresh,
        detection={
            "state": "Healthy"
            if configured[0] and configured[1] == configured[0]
            else "Degraded"
            if configured[1]
            else "Unavailable",
            "enabled": configured[1],
            "total": configured[0],
        },
        audit_integrity=audit_checkpoint.health(c),
        coverage=assessment["counts"],
        services=[
            dict(name=name, status=", ".join(sorted(result)))
            for name, result in services.items()
        ],
    )


@app.get("/api/wazuh/health")
def wazuh(u=Depends(auth)):
    from integrations import wazuh_health

    return dict(status=wazuh_health())


@app.post("/api/detections/{id}/test")
def trial(id: int, u=Depends(auth), c=Depends(db)):
    r = one(c, "detections", id)
    batch = []
    proof = []
    for row in fixtures():
        e = parse(row, True)
        if int(r["code"]) in matches(e, batch):
            proof.append(e["eventId"])
        batch.append(e)
    return dict(source="Synthetic demo only", hits=proof)


@app.get("/api/aws/sync-history")
def history(u=Depends(auth), c=Depends(db)):
    return queries.read(
        c,
        "sync-history",
        queries.base("sync-history", scope).order_by(jobs.c.id.desc()),
    )


@app.post("/api/aws/sync")
def collect(req: Request, u=Depends(auth), c=Depends(db)):
    allow(u, True)
    if scope != 2:
        raise HTTPException(409, "Demo is isolated")
    result = sync(
        stop=getattr(req.app.state, "stop_collection", None), operator=u.username
    )
    log(c, u, "Requested AWS sync")
    return result


@app.get("/api/posture")
def security_posture(u=Depends(auth), c=Depends(db)):
    return posture.latest(c)


@app.post("/api/aws/posture")
def scan_posture(u=Depends(auth), c=Depends(db)):
    allow(u, True)
    if mode != "live":
        raise HTTPException(409, "Demo is isolated")
    result = posture.scan()
    log(c, u, "Posture scan " + result["status"])
    return result


@app.get("/api/dashboard/{chart}")
def dashboard(
    chart: Literal[
        "summary",
        "timeline",
        "services",
        "severity",
        "workspace",
        "overview",
        "options",
    ],
    hours: int = Query(168, ge=1, le=720),
    region: str = Query("", max_length=64),
    source: str = Query("", max_length=160),
    u=Depends(auth),
    c=Depends(db),
):
    if chart == "overview":
        return overview(hours, region, source, u, c)
    if chart == "options":
        return queries.options(c, scope)
    if chart == "workspace":
        return dict(
            snapshot(c, include_audit=u.role == "admin"), posture=posture.latest(c)
        )
    if chart == "summary":
        return {
            name: c.scalar(queries.scope_query(table, scope, func.count()))
            for name, table in queries.TABLES.items()
            if name != "audit" or u.role == "admin"
        }
    table, expression = {
        "severity": (findings, queries.text_value(findings, "severity")),
        "timeline": (event_dimensions, func.substr(event_dimensions.c.time, 1, 13)),
        "services": (event_dimensions, queries.source_value(event_dimensions)),
    }[chart]
    return {
        row["name"]: row["value"]
        for row in queries.grouped(c, scope, table, expression)
    }


def overview(hours, region, source, u, c):
    result = queries.dashboard(c, scope, queries.Filter(hours, region, source))
    p = posture.latest(c)
    result["posture"] = {k: p[k] for k in ("score", "time", "coverage", "counts")}
    result["posture"]["inventoryCount"] = len(p["inventory"])
    return result


def one(c, kind, id):
    x = queries.one(c, scope, kind, id)
    if not x:
        raise HTTPException(404, "Record missing")
    return x


class Change(BaseModel):
    status: str | None = Field(None, max_length=32)
    owner: int | None = Field(None, gt=0)
    enabled: bool | None = None
    severity: Literal["Informational", "Low", "Medium", "High", "Critical"] | None = (
        None
    )
    text: str = Field(default="", max_length=1000)


class Case(BaseModel):
    finding: int = Field(gt=0)
    owner: int = Field(gt=0)
    title: str = Field(min_length=2, max_length=120)


def owner(c, id):
    if not c.scalar(select(users.c.id).where(users.c.id == id)):
        raise HTTPException(422, "Unknown owner")
    return id


@app.post("/api/incidents")
def create(body: Case, u=Depends(auth), c=Depends(db)):
    allow(u)
    one(c, "findings", body.finding)
    title = body.title.strip()
    if len(title) < 2:
        raise HTTPException(422, "Enter a case title")
    id = add(
        c,
        incidents,
        finding=body.finding,
        owner=owner(c, body.owner),
        status="Open",
        time=clock(),
        data=dict(title=title),
    )
    log(c, u, f"Opened case {id}", incident=id, toStatus="Open", toOwner=body.owner)
    c.commit()
    return {"id": id}


@app.post("/api/incidents/{id}/notes")
def note(id: int, body: Change, u=Depends(auth), c=Depends(db)):
    allow(u)
    one(c, "incidents", id)
    if not body.text.strip():
        raise HTTPException(422, "Empty note")
    note_id = add(
        c,
        notes,
        incident=id,
        owner=u.id,
        time=clock(),
        data=dict(text=body.text.strip()),
    )
    log(c, u, f"Added note to case {id}", incident=id, note=note_id)
    c.commit()
    return {}


@app.post("/api/reports/generate")
def generate(
    kind: str,
    fmt: Literal["csv", "pdf", "json"],
    incident: int | None = None,
    u=Depends(auth),
    c=Depends(db),
):
    if kind not in kinds:
        raise HTTPException(422, "Unknown report")
    if incident is not None:
        if kind != "Incident":
            raise HTTPException(422, "Choose Incident")
        one(c, "incidents", incident)
    record(c, reports, kind=kind, format=fmt, incident=incident)
    log(c, u, "Export " + kind, format=fmt, incident=incident)
    c.commit()

    def content():
        with engine.connect() as connection:
            yield from stream(connection, scope, kind, fmt, incident)

    return StreamingResponse(
        content(),
        media_type=FORMATS[fmt],
        headers={
            "Content-Disposition": f"attachment; filename=tower-{mode}-{kind}.{fmt}"
        },
    )


phase4_api.attach(app, auth, db, allow, log)
ai_api.attach(app, auth, ai_log)

Kind = Literal[
    "events", "findings", "incidents", "detections", "reports", "notifications", "audit"
]


@app.get("/api/{kind}")
def listing(
    kind: Kind,
    q: str = Query("", max_length=200),
    offset: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=250),
    sort: str = Query("id", max_length=32),
    desc: bool = True,
    hours: int | None = Query(None, ge=1, le=720),
    region: str = Query("", max_length=64),
    source: str = Query("", max_length=160),
    value: str = Query("", max_length=160),
    u=Depends(auth),
    c=Depends(db),
):
    if kind == "audit":
        allow(u, True)
    return queries.page(
        c,
        scope,
        kind,
        queries.Filter(hours, region, source),
        q=q,
        value=value,
        sort=sort,
        desc=desc,
        offset=offset,
        limit=limit,
    )


@app.get("/api/{kind}/{id}")
def detail(kind: Kind, id: int, links: bool = False, u=Depends(auth), c=Depends(db)):
    if kind == "audit":
        allow(u, True)
    row = one(c, kind, id)
    if kind == "detections":
        row["mappings"] = attack.mappings("detections", row["code"])
    elif kind == "findings":
        row["mappings"] = attack.mappings("detections", row.get("code"))

    if links and kind in ("events", "findings", "incidents", "detections"):
        row["links"] = queries.evidence(c, scope, kind, row)
    return row


@app.patch("/api/{kind}/{id}")
def change(
    kind: Literal["findings", "incidents", "detections"],
    id: int,
    body: Change,
    u=Depends(auth),
    c=Depends(db),
):
    allow(u, kind == "detections")
    lock_scope(c)
    r = one(c, kind, id)
    if kind == "detections":
        t = ruleset
        data = c.scalar(select(t.c.data).where(t.c.id == id))
        if body.enabled is not None:
            data["enabled"] = body.enabled
        if body.severity in levels:
            data["severity"] = body.severity
        fields = dict(data=data)
    else:
        t = incidents if kind == "incidents" else findings
        valid = (
            ["Open", "Investigating", "Resolved", "False Positive", "Reopened"]
            if t == incidents
            else [
                "New",
                "Investigating",
                "Confirmed",
                "Benign",
                "False positive",
                "Resolved",
            ]
        )
        status = (
            "Resolved" if t == incidents and body.status == "Closed" else body.status
        )
        if (status or r["status"]) not in valid:
            raise HTTPException(422, "Invalid status")
        fields = dict(status=status or r["status"])
        if body.owner is not None and t == incidents:
            fields["owner"] = owner(c, body.owner)
        if body.text and t == findings:
            fields["data"] = dict(
                c.scalar(select(t.c.data).where(t.c.id == id)), note=body.text
            )
    c.execute(update(t).where(t.c.id == id).values(**fields))
    if kind == "incidents":
        log(
            c,
            u,
            f"Updated case {id}",
            incident=id,
            fromStatus=r["status"],
            toStatus=fields["status"],
            fromOwner=r["owner"],
            toOwner=fields.get("owner", r["owner"]),
        )
    elif kind == "detections":
        log(
            c,
            u,
            f"Updated rule {id}",
            enabled=data["enabled"],
            severity=data["severity"],
        )
    else:
        log(
            c,
            u,
            f"Updated finding {id}",
            fromStatus=r["status"],
            toStatus=fields["status"],
        )
    return {}
