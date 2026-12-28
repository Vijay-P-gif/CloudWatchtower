from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from threading import Event

import pytest
from pypdf import PdfReader
from sqlalchemy import func, select

from test_app import m, signed_client
import audit_checkpoint
import correlation
import export_jobs
import store
from events import now, parse, timedelta
from schema import audit, correlation_evidence, correlations, event_dimensions, events


def event(
    name,
    *,
    actor="case-operator",
    region="ap-south-1",
    error=None,
    account="123456789012",
    source=None,
    params=None,
    response=None,
    credential=None,
    root=False,
    second=0,
    label="e",
):
    source = source or "iam.amazonaws.com"
    return parse(
        dict(
            eventID=f"{label}-{second}-{name}",
            eventName=name,
            eventSource=source,
            eventTime=(
                now() - timedelta(minutes=2) + timedelta(seconds=second)
            ).isoformat(),
            awsRegion=region,
            recipientAccountId=account,
            userIdentity={
                "type": "Root" if root else "IAMUser",
                "userName": actor,
                "accessKeyId": credential,
            },
            sourceIPAddress="192.0.2.23",
            requestParameters=params or {},
            responseElements=response or {},
            errorCode=error,
        ),
        True,
    )


ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
KEY_ALIAS_TEST = "AKIA" + "A" * 16


@pytest.mark.parametrize(
    "code",
    [
        "login-recovery",
        "identity-grant",
        "key-activity",
        "group-alert",
        "logging-privilege",
        "repeated-denial",
        "multi-region",
        "resource-alerts",
    ],
)
def test_siem_scenarios_out_of_order_and_deduplicated(code, monkeypatch):
    monkeypatch.setenv("EXPECTED_REGIONS", "ap-south-1")
    table = {
        "login-recovery": [
            event(
                "ConsoleLogin",
                source="signin.amazonaws.com",
                response={"ConsoleLogin": "Failure"},
                second=i,
            )
            for i in range(3)
        ]
        + [
            event(
                "ConsoleLogin",
                source="signin.amazonaws.com",
                response={"ConsoleLogin": "Success"},
                second=3,
            )
        ],
        "identity-grant": [
            event("CreateUser", params={"userName": "temp-account"}),
            event(
                "AttachUserPolicy",
                params={"userName": "temp-account", "policyArn": ADMIN},
                second=1,
            ),
        ],
        "key-activity": [
            event(
                "CreateAccessKey",
                response={"accessKey": {"accessKeyId": KEY_ALIAS_TEST}},
            ),
            event(
                "ListBuckets",
                source="s3.amazonaws.com",
                credential=KEY_ALIAS_TEST,
                region="us-east-1",
                second=1,
            ),
        ],
        "group-alert": [
            event(
                "CreateSecurityGroup",
                source="ec2.amazonaws.com",
                params={"groupId": "sg-test"},
            ),
            event(
                "ModifySecurityGroupRules",
                source="ec2.amazonaws.com",
                params={"groupId": "sg-test"},
                second=1,
            ),
        ],
        "logging-privilege": [
            event("StopLogging", source="cloudtrail.amazonaws.com"),
            event("CreateAccessKey", second=1),
        ],
        "repeated-denial": [
            event("ListUsers", error="AccessDenied", second=i) for i in range(3)
        ],
        "multi-region": [
            event("ListUsers"),
            event("ListRoles", region="us-east-1", second=1),
        ],
        "resource-alerts": [
            event(
                "ListUsers", root=True, params={"userName": "review-target"}, second=i
            )
            for i in range(2)
        ],
    }
    batch = table[code]
    with store.engine.connect() as c:
        transaction = c.begin()
        try:
            account = batch[0]["account"]
            query = select(correlations).where(
                correlations.c.scope == store.scope,
                correlations.c.account == account,
                correlations.c.rule == code,
            )
            assert store.ingest(c, [batch[-1]]) == 1
            assert not c.execute(query).all()
            assert store.ingest(c, batch[:-1]) == len(batch) - 1
            row = c.execute(query).one()
            detail = correlation.details(c, store.scope, row)
            assert row.status == "Open" and row.first < row.last
            assert detail["event_count"] == len(batch)
            assert [e["eventId"] for e in detail["evidence"]] == [
                e["eventId"] for e in batch
            ]
            assert KEY_ALIAS_TEST not in str(detail) and "credential" not in str(
                detail["evidence"]
            )
            assert store.ingest(c, batch) == 0
            ids = list(
                c.scalars(
                    select(correlation_evidence.c.event).where(
                        correlation_evidence.c.correlation == row.id
                    )
                )
            )
            correlation.process(c, store.scope, ids)
            assert c.execute(query).one().id == row.id
        finally:
            transaction.rollback()


def test_correlation_account_isolation_and_rule_disable():
    with store.engine.connect() as c:
        transaction = c.begin()
        try:
            start = event("CreateUser", params={"userName": "same-name"})
            unrelated = event(
                "AttachUserPolicy",
                account="123456789013",
                second=5,
                params={"userName": "same-name", "policyArn": ADMIN},
            )
            later = event(
                "AttachUserPolicy",
                params={"userName": "same-name", "policyArn": ADMIN},
                second=6,
            )
            store.ingest(c, [start, unrelated])
            sql = (
                select(func.count())
                .select_from(correlations)
                .where(
                    correlations.c.account.in_(
                        [start["account"], unrelated["account"]]
                    ),
                    correlations.c.rule == "identity-grant",
                )
            )
            assert c.scalar(sql) == 0
            correlation.save_rule(c, store.scope, "identity-grant", {"enabled": False})
            store.ingest(c, [later])
            assert c.scalar(sql) == 0
        finally:
            transaction.rollback()


def test_search_filters_history_timeline_and_case_deduplication():
    admin = signed_client("phase4admin", "admin")
    viewer = signed_client("phase4viewer", "viewer")
    analyst = signed_client("phase4analyst", "analyst")
    with store.engine.begin() as c:
        batch = [
            event(
                "CreateUser",
                params={"userName": "phase4-case-target"},
                label="linked",
                second=10,
            ),
            event(
                "AttachUserPolicy",
                params={"userName": "phase4-case-target", "policyArn": ADMIN},
                label="linked",
                second=11,
            ),
        ]
        store.ingest(c, batch)
        seed = c.scalar(
            select(event_dimensions.c.id).where(
                event_dimensions.c.event_ref == batch[0]["eventId"]
            )
        )
        correlation_id = c.scalar(
            select(correlations.c.id).where(
                correlations.c.account == batch[0]["account"],
                correlations.c.rule == "identity-grant",
                correlations.c.subject == "User:phase4-case-target",
            )
        )
        owner = c.scalar(
            select(m.users.c.id).where(m.users.c.username == "phase4analyst")
        )
    filters = {
        "account": batch[0]["account"],
        "source": "iam.amazonaws.com",
        "actor": "case-operator",
        "resource": "phase4-case-target",
    }
    first = viewer.post(
        "/api/siem/search", json={"filters": filters, "limit": 1}
    ).json()
    assert first["items"][0]["name"] == "AttachUserPolicy"
    assert (
        first["share"] == {"source": "iam.amazonaws.com"} and first["elapsed_ms"] >= 0
    )
    second = viewer.post(
        "/api/siem/search",
        json={"filters": filters, "limit": 1, "cursor": first["next_cursor"]},
    ).json()
    assert second["items"][0]["id"] == seed and second["next_cursor"] is None
    assert (
        viewer.post(
            "/api/siem/search", json={"filters": {"name": "anything' OR 1=1"}}
        ).status_code
        == 422
    )
    assert (
        viewer.post(
            "/api/siem/search", json={"filters": {"actor": KEY_ALIAS_TEST}}
        ).status_code
        == 422
    )
    assert (
        viewer.post(
            "/api/siem/search", json={"filters": {}, "cursor": first["next_cursor"]}
        ).status_code
        == 422
    )
    saved = viewer.post(
        "/api/siem/searches",
        json={"name": "Private fixture search", "filters": filters},
    ).json()["id"]
    assert viewer.get("/api/siem/searches").json()["saved"][0]["id"] == saved
    assert analyst.get("/api/siem/searches").json() == {"history": [], "saved": []}
    assert (
        admin.request("DELETE", f"/api/siem/searches/{saved}", json={}).status_code
        == 404
    )
    assert (
        viewer.post(
            f"/api/siem/timeline/{seed}/notes", json={"text": "note"}
        ).status_code
        == 403
    )
    assert (
        analyst.post(
            f"/api/siem/timeline/{seed}/notes", json={"text": "Review password=example"}
        ).status_code
        == 201
    )
    timeline = analyst.post(
        f"/api/siem/timeline/{seed}", json={"pivot": "resource"}
    ).json()
    assert len(timeline["items"]) == 2 and "example" not in timeline["notes"][0]["text"]
    assert timeline["items"][0]["id"] == seed
    endpoint = f"/api/siem/correlations/{correlation_id}/incident"
    body = {"title": "Check the test IAM change", "owner": owner}
    assert viewer.post(endpoint, json=body).status_code == 403
    assert (
        viewer.patch(
            "/api/siem/correlations/rules/identity-grant", json={"enabled": False}
        ).status_code
        == 403
    )

    def open_case(_):
        return analyst.post(endpoint, json=body).json()

    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(open_case, range(2)))
    assert replies[0]["id"] == replies[1]["id"]
    assert sum(not row["existing"] for row in replies) == 1
    assert viewer.post(
        "/api/siem/search", json={"filters": filters | {"incident_status": "Open"}}
    ).json()["items"]
    detail = analyst.get(f"/api/siem/correlations/{correlation_id}").json()
    assert (
        detail["incident"] == replies[0]["id"]
        and detail["mappings"][0]["id"] == "T1136.003"
    )
    assert analyst.patch(
        f"/api/siem/correlations/{correlation_id}", json={"status": "False Positive"}
    ).is_success


def test_background_exports_and_download_boundaries(monkeypatch):
    viewer = signed_client("phase4export", "viewer")
    other = signed_client("phase4other", "analyst")
    for fmt in ("csv", "pdf"):
        identifier = viewer.post(
            "/api/exports", json={"kind": "Weekly", "format": fmt}
        ).json()["id"]
        assert other.get(f"/api/exports/{identifier}/download").status_code == 404
        assert (
            other.post(f"/api/exports/{identifier}/cancel", json={}).status_code == 404
        )
        assert export_jobs.run_one(Event())
        response = viewer.get(f"/api/exports/{identifier}/download")
        assert response.is_success
        assert viewer.get(f"/api/exports/{identifier}").json()["status"] == "Completed"
        if fmt == "pdf":
            pdf = PdfReader(BytesIO(response.content))
            assert (
                len(pdf.pages) > 2
                and "Executive summary" in pdf.pages[0].extract_text()
            )
        else:
            assert b'"Evidence"' in response.content
    identifier = viewer.post(
        "/api/exports", json={"kind": "Daily", "format": "csv"}
    ).json()["id"]
    assert viewer.post(f"/api/exports/{identifier}/cancel", json={}).is_success
    assert viewer.get(f"/api/exports/{identifier}").json()["status"] == "Cancelled"
    assert not export_jobs.run_one(Event())
    running = viewer.post(
        "/api/exports", json={"kind": "Daily", "format": "csv"}
    ).json()["id"]

    def interrupt(_c, _scope, _kind, _fmt, _incident, *, progress, **options):
        progress(0)
        assert viewer.post(f"/api/exports/{running}/cancel", json={}).is_success
        progress(1)
        yield b"unreachable"

    monkeypatch.setattr(export_jobs, "stream", interrupt)
    assert export_jobs.run_one(Event())
    assert viewer.get(f"/api/exports/{running}").json()["status"] == "Cancelled"
    assert viewer.get(f"/api/exports/{running}/download").status_code == 404
    from report_stream import serialize

    output = b"".join(
        serialize(iter([["=test", "\tunsafe", "\uff20name", "plain"]]), "csv", "test")
    ).decode()
    assert output.startswith('"\'=test","\'\tunsafe","\'\uff20name","plain"')


def test_independent_audit_checkpoints_detect_missing_or_corrupt():
    admin = signed_client("phase4audit", "admin")
    analyst = signed_client("phase4restricted", "analyst")
    assert analyst.get("/api/integrity/checkpoints").status_code == 403
    first = admin.post("/api/integrity/checkpoints", json={}).json()
    assert first["state"] == "Healthy"
    assert first["sequence"] == 1
    from audit_log import append

    with store.engine.begin() as c:
        append(c, "test-runner", "Independent checkpoint fixture")
    second = audit_checkpoint.check(create=True)
    assert second["sequence"] == 2
    path = sorted(audit_checkpoint.directory().glob("*.json"))[-1]
    original = path.read_bytes()
    path.unlink()
    assert audit_checkpoint.check()["message"] == "Missing independent checkpoint"
    path.write_bytes(original.replace(b'"previous": "', b'"previous": "0', 1))
    assert audit_checkpoint.check()["state"] == "Degraded"
    path.write_bytes(original)
    assert audit_checkpoint.check()["state"] == "Healthy"
    assert (
        admin.get("/api/integrity/checkpoints").json()["history"][1]["state"]
        == "Degraded"
    )
