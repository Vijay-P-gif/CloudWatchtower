import os, secrets, tempfile, pathlib, pytest, json
from unittest.mock import Mock
from botocore.exceptions import (
    ClientError,
    ProfileNotFound,
    NoCredentialsError,
    EndpointConnectionError,
)
from fastapi.testclient import TestClient
from alembic.config import Config
from alembic import command
from sqlalchemy import inspect

tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
os.environ.update(
    MODE="demo",
    DATABASE_URL=os.getenv("TEST_DATABASE_URL") or "sqlite:///" + tmp.name + "/test.db",
    AUDIT_KEY_FILE=tmp.name + "/test-audit.key",
    AUDIT_CHECKPOINT_DIR=tmp.name + "/checkpoints",
    AUDIT_CHECKPOINT_KEY_FILE=tmp.name + "/checkpoint.key",
    REPORT_EXPORT_DIR=tmp.name + "/exports",
    CLOUDTRAIL_RETRY_ATTEMPTS="1",
)
import main as m
import collector as co
from events import *

alembic = Config(str(pathlib.Path(__file__).with_name("alembic.ini")))
if inspect(m.engine).get_table_names():
    raise RuntimeError("Backend tests require a fresh empty test database")
command.upgrade(alembic, "001")
with m.engine.begin() as c:
    m.add(c, m.connections, id=1, mode="demo")
    m.add(c, m.connections, id=2, mode="live")
command.upgrade(alembic, "002")
with m.engine.begin() as c:
    old_event = m.add(
        c,
        m.events,
        scope=2,
        key="old-event",
        time="2025-01-01T00:00:00+00:00",
        data={"source": "iam.amazonaws.com", "region": "ap-south-1"},
    )
    from sqlalchemy import text as sql

    c.execute(
        sql("INSERT INTO audit (scope, time, data) VALUES (1, :time, :payload)"),
        {
            "time": "2025-01-01T00:00:00+00:00",
            "payload": '{"user":"legacy","action":"Opened case 999"}',
        },
    )
command.upgrade(alembic, "003")
with m.engine.begin() as c:
    from audit_log import append

    append(c, "migration-test", "Signed phase three fixture")
    m.record(
        c, m.audit, user="migration-test", action="Unsigned historical notification"
    )
command.upgrade(alembic, "head")
with m.engine.begin() as c:
    projected = c.execute(
        m.select(m.event_dimensions).where(m.event_dimensions.c.id == old_event)
    ).one()
    assert projected.source == "iam.amazonaws.com" and projected.region == "ap-south-1"
    assert c.scalar(m.select(m.audit.c.incident).where(m.audit.c.seal.is_(None))) == 999
    c.execute(m.events.delete().where(m.events.c.id == old_event))
    assert (
        c.scalar(
            m.select(m.event_dimensions.c.id).where(
                m.event_dimensions.c.id == old_event
            )
        )
        is None
    )
m.initialize()
payload = list(fixtures())


def test_parser():
    e = parse(payload[0])
    assert e["mfa"] is None and e["actor"] != "lab-0" and e["ist"].endswith("+05:30")
    assert (
        parse(dict(eventID="i", eventTime="2025-01-01", userIdentity=None))["outcome"]
        == "Unknown outcome"
    )
    for bad in ("{", None, {}, {"CloudTrailEvent": "[]"}):
        with pytest.raises(ValueError):
            parse(bad)
    assert stamp("2026-01-01T05:30:00+05:30") == stamp("2026-01-01T00:00:00Z")


def test_pages():
    api = Mock()
    api.lookup_events.side_effect = [
        dict(Events=payload[:1], NextToken="next"),
        dict(Events=payload[1:2]),
    ]
    batch, complete = co.fetch(api, now() - timedelta(days=1), now(), 2)
    assert (
        complete
        and len(batch) == 2
        and api.lookup_events.call_args.kwargs["NextToken"] == "next"
    )


def test_dedup():
    with m.engine.begin() as c:
        assert m.ingest(c, [parse(payload[0], True)]) == 0
        s = m.snapshot(c)
        assert len(s["events"]) == 251
        assert {3, 11, 12, 23, 27, 29, 31, 32, 33} <= {f["code"] for f in s["findings"]}
        assert (
            next(f for f in s["findings"] if f["code"] == 29)["severity"]
            == "Informational"
        )


@pytest.mark.parametrize("r", rules)
def test_rule(r):
    i = r["id"]
    e = parse(payload[244], True)
    e.update(
        name=r["operations"][0],
        source=r["category"] + ".amazonaws.com",
        identity="Root",
        region="other",
        admin=True,
        disabled=True,
        sensitive=True,
    )
    if i in (11, 12, 27, 34):
        e.update(error="AccessDenied", outcome="Recorded failure")
    if i == 34:
        e.update(source="signin.amazonaws.com", name="ConsoleLogin")
    if i == 35:
        e.update(login="Success", mfa=False)
    if i == 29:
        e.update(error="SubscriptionRequiredException")
    if i in (31, 32, 33):
        e.update(name="AttachUserPolicy", source="iam.amazonaws.com")
    prior = [
        dict(
            e,
            name="StopLogging"
            if i == 32
            else "ConsoleLogin"
            if i == 34
            else "CreateUser",
            source="cloudtrail.amazonaws.com" if i == 32 else e["source"],
            eventId=str(j),
        )
        for j in range({12: 2, 27: 3, 30: 19, 34: 2}.get(i, 1))
    ]
    assert i in matches(e, prior)
    if i == 31:
        e.update(outcome="Recorded failure")
        assert i not in matches(e, prior)


@pytest.mark.parametrize(
    "error",
    [
        ProfileNotFound(profile="lab"),
        NoCredentialsError(),
        EndpointConnectionError(endpoint_url="local"),
    ]
    + [
        ClientError({"Error": {"Code": k}}, "LookupEvents")
        for k in ("ExpiredToken", "AccessDenied", "SubscriptionRequiredException")
    ],
)
def test_errors(error, monkeypatch):
    monkeypatch.setattr(co, "scope", 2)
    monkeypatch.setattr(co.boto3, "Session", Mock(side_effect=error))
    assert co.sync()[0]["status"] in (
        "ProfileNotFound",
        "NoCredentialsError",
        "EndpointConnectionError",
        "ExpiredToken",
        "AccessDenied",
        "SubscriptionRequiredException",
    )


def test_api():
    client = TestClient(m.app)
    assert client.get("/api/events").status_code == 401
    assert client.post("/api/login", json={}).status_code == 403
    client.headers.update({"X-Tower": "1"})
    for role in ("viewer", "analyst"):
        password = secrets.token_urlsafe()
        m.create_user(role, password, role)
        assert client.post(
            "/api/login", json=dict(username=role, password=password)
        ).is_success
        body = dict(title="Review", owner=1, finding=1)
        res = client.post("/api/incidents", json=body)
        if role == "viewer":
            assert res.status_code == 403
        else:
            assert res.json()["id"] == 1
    assert client.post(
        "/api/incidents/1/notes", json={"text": "Review complete"}
    ).is_success
    assert client.patch("/api/incidents/1", json={"status": "Closed"}).is_success
    incident = client.get("/api/incidents/1").json()
    assert incident["status"] == "Resolved"
    assert incident["notes"][0]["user"] == "analyst"
    assert incident["history"][-1]["fromStatus"] == "Open"
    for status in ("Reopened", "Investigating", "False Positive"):
        assert client.patch(
            "/api/incidents/1", json={"status": status, "owner": 2}
        ).is_success
    incident = client.get("/api/incidents/1").json()
    assert (
        incident["owner"] == 2
        and incident["history"][-1]["toStatus"] == "False Positive"
    )
    assert client.patch("/api/detections/1", json={"enabled": False}).status_code == 403
    assert client.get("/api/events?limit=999").status_code == 422
    assert client.post("/api/aws/sync", json={}).status_code == 403
    assert client.post("/api/aws/posture", json={}).status_code == 403
    score = client.get("/api/posture").json()
    assert score["score"] == 50 and score["coverage"] == 86
    assert score["counts"]["Unknown"] == 1
    assert client.post(
        "/api/reports/generate?kind=Incident&incident=1&fmt=json", json={}
    ).json()
    for kind in m.kinds:
        for fmt in ("json", "csv", "pdf"):
            res = client.post(
                "/api/reports/generate", params=dict(kind=kind, fmt=fmt), json={}
            )
            assert res.is_success and (
                res.content.startswith(b"%PDF")
                if fmt == "pdf"
                else b"DEMO" in res.content
            )
            if fmt == "csv":
                assert (
                    b"Executive summary" in res.content
                    and b"Security posture" in res.content
                )
    assert client.post("/api/logout", json={}).is_success
    assert client.get("/api/events").status_code == 401


def test_documents():
    from pypdf import PdfReader
    from io import BytesIO
    from reporting import export

    e = dict(parse(payload[0], True), name="=formula", id=1)
    args = ([e], [], [], rules)
    assert b"'=formula" in export("Daily", "csv", *args)
    pdf = PdfReader(BytesIO(export("Daily", "pdf", *args)))
    assert "CloudWatchtower" in pdf.pages[0].extract_text()


def test_integrations():
    import integrations as ig, io, gzip
    from pathlib import Path

    raw = json.loads(
        (Path(__file__).parent.parent / "sample-logs/synthetic/wazuh.json").read_text()
    )
    assert ig.wazuh_event(raw)["outcome"] == "Recorded failure"
    api = Mock()
    api.get_object.return_value = {
        "Body": io.BytesIO(
            gzip.compress(json.dumps({"Records": [raw["aws"]]}).encode())
        )
    }
    assert ig.s3_events(api, "lab", "AWSLogs/x.json.gz")[0]["eventId"] == "lab-wazuh"
    with pytest.raises(ValueError):
        ig.send("off", "Medium")


def test_models():
    import botocore.session

    session = botocore.session.get_session()
    for r in rules:
        service = r["category"]
        if service in ("signin", "*"):
            continue
        model = session.get_service_model(
            "cloudwatch" if service == "monitoring" else service
        )
        for op in r["operations"]:
            cloudtrail_alias = {
                "DeleteBucketPublicAccessBlock",
                "PutBucketPublicAccessBlock",
                "DeleteAccountPublicAccessBlock",
                "PutAccountPublicAccessBlock",
            }
            if op[0].isupper() and op not in cloudtrail_alias:
                assert op in model.operation_names


def test_scopes(monkeypatch):
    import store

    monkeypatch.setattr(store, "scope", 2)
    monkeypatch.setattr(store, "mode", "live")
    monkeypatch.setattr(m, "scope", 2)
    store.initialize()
    with m.engine.begin() as c:
        assert not m.snapshot(c)["events"]
        assert m.posture.latest(c)["score"] is None
        assert not m.posture.latest(c)["inventory"]


def test_capped():
    api = Mock()
    api.lookup_events.return_value = dict(Events=payload[:1], NextToken="more")
    assert not co.fetch(api, now() - timedelta(hours=1), now(), 1)[1]


def test_mock_sync(monkeypatch):
    import store

    for module in (store, co, m):
        monkeypatch.setattr(module, "scope", 2)
    monkeypatch.setattr(store, "mode", "live")
    store.initialize()
    monkeypatch.setattr(co.boto3, "Session", Mock())
    api = Mock()
    api.get_caller_identity.return_value = {"Account": "lab"}
    api.lookup_events.return_value = {"Events": payload[:2]}
    monkeypatch.setattr(co, "client", lambda *args: api)
    assert co.sync()[0]["count"] == 2
    assert co.sync()[0]["count"] == 0
    with m.engine.connect() as c:
        assert len(m.snapshot(c)["events"]) == 2
        assert c.scalar(m.select(m.checkpoints.c.time))
    with m.engine.begin() as c:
        c.execute(m.events.delete().where(m.events.c.scope == 2))
        c.execute(m.checkpoints.delete().where(m.checkpoints.c.scope == 2))


def test_durable_collection_and_late_evidence(monkeypatch):
    import store

    for module in (store, co, m):
        monkeypatch.setattr(module, "scope", 2)
    monkeypatch.setattr(store, "mode", "live")
    monkeypatch.setattr(co, "regions", ["ap-south-1"])
    store.initialize()
    api = Mock()
    api.get_caller_identity.return_value = {"Account": "pagination-test"}
    start = now() - timedelta(minutes=2)
    attempts = [
        dict(
            eventID=f"page-{i}",
            eventTime=(start + timedelta(seconds=i)).isoformat(),
            eventName="ConsoleLogin",
            eventSource="signin.amazonaws.com",
            sourceIPAddress="192.0.2.1",
            responseElements={"ConsoleLogin": "Failure"},
        )
        for i in range(3)
    ]
    api.lookup_events.side_effect = [
        {"Events": [attempts[2]], "NextToken": "resume-1"},
        {"Events": [attempts[1]], "NextToken": "resume-2"},
        {"Events": [attempts[0]]},
    ]
    monkeypatch.setattr(co, "open_session", Mock())
    monkeypatch.setattr(co, "client", lambda *args: api)
    for expected in ("Capped", "Capped", "Synced"):
        assert co.sync(limit=1)[0]["status"] == expected
    calls = [request.kwargs for request in api.lookup_events.call_args_list]
    assert {r["StartTime"] for r in calls} == {calls[0]["StartTime"]}
    assert {r["EndTime"] for r in calls} == {calls[0]["EndTime"]}
    assert [r.get("NextToken") for r in calls] == [None, "resume-1", "resume-2"]
    with m.engine.begin() as c:
        s = m.snapshot(c)
        alert = next(f for f in s["findings"] if f["code"] == 34)
        assert alert["evidence"] == ["page-0", "page-1", "page-2"]
        assert c.scalar(m.select(m.collection_cursors.c.id)) is None
        assert (
            c.scalar(m.select(m.checkpoints.c.time)) == calls[0]["EndTime"].isoformat()
        )


def test_console_login_uses_explicit_mfa_and_private_identity():
    row = dict(
        eventID="mfa-test",
        eventTime=now().isoformat(),
        eventName="ConsoleLogin",
        eventSource="signin.amazonaws.com",
        sourceIPAddress="192.0.2.1",
        userIdentity={"type": "IAMUser", "userName": "SensitiveName"},
        responseElements={"ConsoleLogin": "Success"},
    )
    assert 35 not in matches(parse(row), [])
    for value, expected in (("Yes", False), ("No", True)):
        event = parse(dict(row, additionalEventData={"MFAUsed": value}))
        assert (35 in matches(event, [])) is expected
        assert "192.0.2.1" not in str(event) and "SensitiveName" not in str(event)


def test_posture_monitors_all_controls_and_keeps_failures_unknown(monkeypatch):
    from posture import inventory_checks, summarize
    import posture

    def denied(operation):
        return ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "SensitiveName"}}, operation
        )

    apis = {
        name: Mock() for name in ("s3", "s3control", "iam", "ec2", "rds", "cloudtrail")
    }
    monkeypatch.setattr(posture, "client", lambda session, name, region: apis[name])
    apis["s3"].get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        }
    }
    apis["s3"].get_bucket_policy_status.return_value = {
        "PolicyStatus": {"IsPublic": True}
    }
    apis["s3"].get_bucket_acl.return_value = {"Grants": []}
    apis["s3control"].get_public_access_block.return_value = {}
    apis["cloudtrail"].describe_trails.return_value = {
        "trailList": [{"TrailARN": "trail-private"}]
    }
    apis["cloudtrail"].get_trail_status.side_effect = denied("GetTrailStatus")
    responses = {
        "list_buckets": [
            {"Buckets": [{"Name": "bucket-private", "BucketRegion": "ap-south-1"}]}
        ],
        "list_users": [
            {"Users": [{"Arn": "user-private", "UserName": "SensitiveName"}]}
        ],
        "list_mfa_devices": [{"MFADevices": []}],
        "list_access_keys": [
            {
                "AccessKeyMetadata": [
                    {
                        "Status": "Active",
                        "CreateDate": now() - timedelta(days=120),
                        "AccessKeyId": "private-key",
                    }
                ]
            }
        ],
        "describe_security_groups": [
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-private",
                        "IpPermissions": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 3000,
                                "ToPort": 4000,
                                "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                            }
                        ],
                    }
                ]
            }
        ],
        "describe_volumes": [
            {"Volumes": [{"VolumeId": "vol-private", "Encrypted": True}]}
        ],
        "describe_db_instances": [
            {
                "DBInstances": [
                    {"DBInstanceArn": "db-private", "PubliclyAccessible": True}
                ]
            }
        ],
    }
    for api in apis.values():
        api.get_paginator.side_effect = lambda name: Mock(
            paginate=Mock(return_value=responses[name])
        )
    result = summarize(list(inventory_checks(None, "123456789012", ["ap-south-1"])))
    assert {r["code"]: r["status"] for r in result["checks"]} == {
        "S3-PUBLIC": "Fail",
        "IAM-MFA": "Fail",
        "IAM-KEY-AGE": "Fail",
        "SG-REMOTE": "Fail",
        "EBS-ENCRYPTION": "Pass",
        "RDS-PUBLIC": "Fail",
        "TRAIL-LOGGING": "Unknown",
    }
    assert (
        result["score"] == 17
        and result["coverage"] == 86
        and len(result["inventory"]) == 7
    )
    assert "SensitiveName" not in str(result) and "bucket-private" not in str(result)
    pab = result["checks"][0]["stateObservation"]
    assert pab["status"] == "observed"
    assert pab["bucket_id"] != "bucket-private"
    assert len(pab["properties"]) == 4
    assert apis["s3"].get_public_access_block.call_args.kwargs["ExpectedBucketOwner"] == "123456789012"
    apis["s3control"].get_public_access_block.side_effect = denied(
        "GetPublicAccessBlock"
    )
    assert (
        next(inventory_checks(None, "123456789012", ["ap-south-1"]))["status"]
        == "Unknown"
    )


def test_login_rate_limit_origin_and_cookie_permissions():
    client = TestClient(m.app, base_url="http://localhost")
    client.headers.update({"x-tower": "1"})
    with m.mutex:
        m.hits.clear()
    password = secrets.token_urlsafe()
    m.create_user("session_admin", password)
    body = {"username": "session_admin", "password": password}
    assert (
        client.post(
            "/api/login", json=body, headers={"Origin": "https://untrusted.example"}
        ).status_code
        == 403
    )
    response = client.post("/api/login", json=body)
    cookie = response.headers["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie
    previous = client.cookies["tower"]
    assert client.post("/api/login", json=body).is_success
    assert client.cookies["tower"] != previous
    old = TestClient(m.app, cookies={"tower": previous})
    assert old.get("/api/posture").status_code == 401
    for _ in range(8):
        assert (
            client.post("/api/login", json=dict(body, password="wrong")).status_code
            == 401
        )
    assert client.post("/api/login", json=body).status_code == 429
    with m.mutex:
        m.hits.clear()


def signed_client(username, role):
    with m.mutex:
        m.hits.clear()
    password = secrets.token_urlsafe()
    m.create_user(username, password, role)
    client = TestClient(m.app, headers={"X-Tower": "1"})
    assert client.post(
        "/api/login", json=dict(username=username, password=password)
    ).is_success
    return client


def test_paged_reads_and_role_boundaries(monkeypatch):
    viewer = signed_client("phase3-viewer", "viewer")
    analyst = signed_client("phase3-analyst", "analyst")
    admin = signed_client("phase3-admin", "admin")
    monkeypatch.setattr(
        m, "snapshot", Mock(side_effect=AssertionError("Snapshot loaded"))
    )
    first = viewer.get("/api/events", params={"sort": "time", "limit": 12}).json()
    second = viewer.get(
        "/api/events", params={"sort": "time", "limit": 12, "offset": 12}
    ).json()
    assert first["total"] == 251 == second["total"]
    assert set(r["id"] for r in first["items"]).isdisjoint(
        r["id"] for r in second["items"]
    )
    assert viewer.get("/api/events", params={"q": "%"}).json()["total"] == 0
    overview = viewer.get("/api/dashboard/overview?region=ap-south-1")
    assert overview.json()["metrics"]["events"] == 251
    assert sum(row["value"] for row in overview.json()["charts"]["timeline"]) == 251
    assert viewer.get("/api/system/health").json()["database"] == "Healthy"
    assert viewer.get("/api/audit").status_code == 403
    assert analyst.get("/api/audit/integrity").status_code == 403
    assert admin.get("/api/audit/integrity").json()["valid"]
    assert analyst.get("/api/users").status_code == 403
    assert viewer.post("/api/reports/generate?kind=Daily&fmt=csv", json={}).is_success
    password = secrets.token_urlsafe()
    new_user = admin.post(
        "/api/users",
        json=dict(username="phase3-managed", password=password, role="viewer"),
    )
    assert new_user.status_code == 200
    identifier = new_user.json()["id"]
    managed = TestClient(m.app, headers={"X-Tower": "1"})
    assert managed.post(
        "/api/login", json=dict(username="phase3-managed", password=password)
    ).is_success
    assert (
        analyst.patch(f"/api/users/{identifier}", json={"role": "analyst"}).status_code
        == 403
    )
    assert admin.patch(f"/api/users/{identifier}", json={"role": "analyst"}).is_success
    assert managed.get("/api/settings").status_code == 401
    assert (
        managed.post(
            "/api/login", json=dict(username="phase3-managed", password=password)
        ).json()["role"]
        == "analyst"
    )
    assert admin.patch(f"/api/users/{identifier}", json={"active": False}).is_success
    assert (
        managed.post(
            "/api/login", json=dict(username="phase3-managed", password=password)
        ).status_code
        == 401
    )
    event_id = first["items"][0]["id"]
    assert admin.get(f"/api/events/{event_id}?links=true").is_success
    assert admin.get("/api/findings/1?links=true").json()["links"]["events"]


def test_audit_append_only_chain_and_anchor():
    from audit_log import append, verify
    from sqlalchemy.exc import DBAPIError

    with m.engine.begin() as c:
        identifier = append(
            c,
            "test-runner",
            "Audit integrity check",
            reason="test",
            secret="never stored",
        )
        checked = verify(c, 1)
        assert checked["valid"] and checked["signed"] > 0
        anchor = checked["head"]
        row = c.execute(m.select(m.audit).where(m.audit.c.id == identifier)).one()
        assert "secret" not in row.data
        with pytest.raises(DBAPIError), c.begin_nested():
            c.execute(
                m.audit.update().where(m.audit.c.id == identifier).values(data={})
            )
        with pytest.raises(DBAPIError), c.begin_nested():
            c.execute(m.audit.delete().where(m.audit.c.id == identifier))
        append(c, "test-runner", "Another check")
        assert verify(c, 1, anchor)["valid"]
        assert not verify(c, 1, "f" * 64)["valid"]
        savepoint = c.begin_nested()
        if c.dialect.name == "postgresql":
            c.exec_driver_sql(
                "ALTER TABLE audit DISABLE TRIGGER cloudwatchtower_audit_append_only"
            )
        else:
            c.exec_driver_sql("DROP TRIGGER cloudwatchtower_audit_no_update")
        c.execute(
            m.audit.update()
            .where(m.audit.c.id == identifier)
            .values(data={"action": "Modified"})
        )
        result = verify(c, 1)
        assert not result["valid"] and result["invalidId"] == identifier
        savepoint.rollback()
        assert verify(c, 1, anchor)["valid"]


@pytest.fixture(scope="module")
def mock_signing_keys():
    from joserfc.jwk import RSAKey

    return [RSAKey.generate_key(2048, {"kid": "mock"}, private=True) for _ in range(2)]


@pytest.mark.parametrize(
    "scenario",
    (
        "success",
        "analyst",
        "wrong-state",
        "wrong-nonce",
        "wrong-issuer",
        "wrong-audience",
        "wrong-signature",
        "expired",
    ),
)
def test_oidc_mock_provider(monkeypatch, mock_signing_keys, scenario):
    import base64
    from urllib.parse import parse_qs, urlsplit
    import httpx
    from joserfc import jwt
    import federation

    with m.mutex:
        m.hits.clear()
    p = federation.Provider(
        "https://mock-idp.example",
        "tower-test",
        "http://127.0.0.1:5173",
        analyst_group="soc",
    )
    assert repr(p).find("secret") == -1
    monkeypatch.setattr(federation, "provider", lambda: p)
    actual = federation.OAuth2Client
    browser_flow = {}
    token_calls = []
    valid_key, unrelated_key = mock_signing_keys

    def respond(request):
        assert request.url.host == "mock-idp.example"
        assert "authorization" not in request.headers
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            return httpx.Response(
                200,
                json=dict(
                    issuer=p.issuer,
                    authorization_endpoint=p.issuer + "/authorize",
                    token_endpoint=p.issuer + "/token",
                    jwks_uri=p.issuer + "/keys",
                    id_token_signing_alg_values_supported=["RS256"],
                    code_challenge_methods_supported=["S256"],
                ),
            )
        if path == "/keys":
            return httpx.Response(
                200, json={"keys": [valid_key.as_dict(private=False)]}
            )
        assert path == "/token"
        form = parse_qs(request.content.decode())
        assert form["code"] == ["mock-code"] and form["redirect_uri"] == [p.callback]
        digest = hashlib.sha256(form["code_verifier"][0].encode()).digest()
        assert (
            base64.urlsafe_b64encode(digest).decode().rstrip("=")
            == browser_flow["code_challenge"][0]
        )
        token_calls.append(True)
        current = int(now().timestamp())
        claims = dict(
            iss=p.issuer if scenario != "wrong-issuer" else "https://another.example",
            sub="demo-" + scenario,
            aud=p.client_id if scenario != "wrong-audience" else "other-client",
            iat=current - 120,
            exp=current + 120 if scenario != "expired" else current - 90,
            nonce=browser_flow["nonce"][0] if scenario != "wrong-nonce" else "wrong",
            groups=["soc"] if scenario == "analyst" else [],
        )
        id_token = jwt.encode(
            {"alg": "RS256", "kid": "mock"},
            claims,
            unrelated_key if scenario == "wrong-signature" else valid_key,
        )
        return httpx.Response(
            200,
            json=dict(
                access_token="mock-token", token_type="Bearer", id_token=id_token
            ),
        )

    monkeypatch.setattr(
        federation,
        "OAuth2Client",
        lambda *a, **kw: actual(*a, **kw, transport=httpx.MockTransport(respond)),
    )
    client = TestClient(m.app, base_url=p.origin, headers={"X-Tower": "1"})
    assert client.get("/api/auth/options").json()["oidc"]
    started = client.post("/api/oidc/start", json={})
    browser_flow.update(parse_qs(urlsplit(started.json()["url"]).query))
    assert browser_flow["code_challenge_method"] == ["S256"]
    state = browser_flow["state"][0]
    params = dict(
        code="mock-code", state=state if scenario != "wrong-state" else "wrong"
    )
    callback = client.get("/api/oidc/callback", params=params, follow_redirects=False)
    assert callback.status_code == 303
    if scenario in ("success", "analyst"):
        auth = client.get("/api/settings")
        assert auth.json()["role"] == ("analyst" if scenario == "analyst" else "viewer")
        assert "mock-token" not in str(client.cookies)
        assert client.post("/api/logout", json={}).is_success
    else:
        assert "?signin=failed" in callback.headers["location"]
        assert client.get("/api/settings").status_code == 401
    consumed = client.get("/api/oidc/callback", params=params, follow_redirects=False)
    assert "?signin=failed" in consumed.headers["location"]
    assert len(token_calls) == int(scenario != "wrong-state")


def test_collection_retry_resume_and_recovery(monkeypatch):
    import threading
    import store

    for module in (store, m, co):
        monkeypatch.setattr(module, "scope", 2)
    monkeypatch.setenv("CLOUDTRAIL_RETRY_ATTEMPTS", "3")
    monkeypatch.setattr(co, "regions", ["ap-south-1"])
    reactions = []
    monkeypatch.setattr(co, "pause", lambda delay, stop: reactions.append(delay))
    api = Mock()
    api.get_caller_identity.return_value = {"Account": "phase3-recovery"}
    monkeypatch.setattr(co, "client", lambda *args: api)
    monkeypatch.setattr(co, "open_session", Mock())
    throttle = ClientError({"Error": {"Code": "ThrottlingException"}}, "LookupEvents")
    denied = ClientError({"Error": {"Code": "AccessDenied"}}, "LookupEvents")
    stop = threading.Event()
    record = dict(payload[0], eventID="phase3-recovery-event")
    first = [throttle, throttle]

    def first_pass(**_):
        if first:
            raise first.pop()
        stop.set()
        return {"Events": [record], "NextToken": "resume-phase3"}

    api.lookup_events.side_effect = first_pass
    capped = co.sync(stop=stop, limit=1)[0]
    assert capped["status"] == "Capped" and capped["count"] == 1 and len(reactions) == 2
    assert all(0 <= delay <= upper for delay, upper in zip(reactions, [0.6, 1.2]))
    monkeypatch.setattr(co, "lock", threading.Lock())
    api.lookup_events.side_effect = denied
    assert co.sync(limit=1)[0]["consecutiveFailures"] == 1
    assert co.sync(limit=1)[0]["consecutiveFailures"] == 2
    api.lookup_events.side_effect = None
    api.lookup_events.return_value = {"Events": [record]}
    recovered = co.sync(limit=1)[0]
    assert api.lookup_events.call_args.kwargs["NextToken"] == "resume-phase3"
    assert (
        recovered["status"] == "Synced"
        and recovered["count"] == 0
        and recovered["lastRecovery"]
    )
    for _ in range(15):
        result = co.sync(limit=1)[0]
        assert (
            result["status"] == "Synced"
            and result["count"] == 0
            and not result["consecutiveFailures"]
        )
    with co.writer() as acquired:
        assert acquired and co.sync()[0]["status"] == "Busy"


def test_notify(monkeypatch):
    import notify
    from retention import estimate

    assert estimate() == 0
    monkeypatch.setenv("ENABLE_DELIVERY", "smtp")
    mock = Mock(side_effect=[OSError(), None])
    monkeypatch.setattr(notify, "send", mock)
    monkeypatch.setattr(notify.time, "sleep", lambda n: None)
    assert notify.deliver(1, "smtp") == "Sent"
    assert notify.deliver(1, "smtp") == "Unavailable"
    assert mock.call_count == 2
