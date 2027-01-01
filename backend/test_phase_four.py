from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from threading import Event
from uuid import uuid4

import pytest
from pypdf import PdfReader
from sqlalchemy import func, select
from fastapi.testclient import TestClient

from test_app import m, signed_client
import audit_checkpoint
import correlation
import export_jobs
import store
from events import now, parse, timedelta
from schema import (
    audit,
    correlation_evidence,
    correlations,
    event_dimensions,
    events,
    findings,
    posture_runs,
    ruleset,
)
from db_test_support import preserve_sqlite_database


@pytest.fixture(autouse=True)
def restore_shared_database_after_phase_four():
    with preserve_sqlite_database(m.engine):
        yield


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


def seed_api_correlation(code, records, subject, *, scope=None, linked=None):
    scope = store.scope if scope is None else scope
    linked = list(range(len(records))) if linked is None else linked
    with store.engine.begin() as c:
        event_ids = []
        unique = uuid4().hex
        for ordinal, record in enumerate(records):
            event_ids.append(
                store.add(
                    c,
                    events,
                    scope=scope,
                    key=f"phase62-api/{unique}/{ordinal}",
                    time=record.get("time") or now().isoformat(),
                    data=record,
                )
            )
        anchor = records[0]
        identifier = store.add(
            c,
            correlations,
            scope=scope,
            account=anchor["account"],
            rule=code,
            subject=subject,
            first=min(record.get("time") or now().isoformat() for record in records),
            last=max(record.get("time") or now().isoformat() for record in records),
            status="Open",
            data={"severity": "High"},
        )
        c.execute(
            correlation_evidence.insert(),
            [
                {"correlation": identifier, "event": event_ids[ordinal]}
                for ordinal in linked
            ],
        )
    return identifier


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


def test_correlation_detail_adds_coverage_and_preserves_existing_fields():
    label = "phase62-" + uuid4().hex
    records = [
        event("CreateUser", params={"userName": label}, label=label, second=0),
        event(
            "AttachUserPolicy",
            params={"userName": label, "policyArn": ADMIN},
            label=label,
            second=1,
        ),
    ]
    identifier = seed_api_correlation(
        "identity-grant", records, "User:" + label
    )
    client = signed_client("phase62-" + uuid4().hex[:20], "viewer")
    response = client.get(f"/api/siem/correlations/{identifier}")
    assert response.status_code == 200
    detail = response.json()
    assert {
        "id", "rule", "name", "account", "status", "first", "last", "severity",
        "explanation", "investigate", "mappings", "evidence", "alerts", "incident",
        "event_count", "identities", "resources",
    } <= detail.keys()
    coverage = detail["evidence_coverage"]
    assert coverage["contract_version"] == "correlation-evidence-v1"
    assert coverage["rule"] == "identity-grant"
    assert coverage["assessment_status"] == "complete"
    assert coverage["cross_event_assessment"] == {
        "version": "cross-event-v1",
        "status": "unassessed",
        "reason": "no_safe_cross_event_contract",
        "contract_version": None,
        "evaluated_pairs": 0,
    }
    assert coverage["conflicts"] == []
    assert "deferred" in coverage["conflict_limitation"]
    assert coverage["coverage_counts"]["observed"] == 2
    assert coverage["percentage"]["value"] == 100.0
    assert [ref["event_id"] for ref in coverage["requirements"][0]["source_references"]] == [
        records[0]["eventId"]
    ]
    assert detail["event_count"] == 2 and len(detail["evidence"]) == 2
    assert TestClient(m.app).get(f"/api/siem/correlations/{identifier}").status_code == 401


def test_correlation_coverage_uses_scoped_linked_findings():
    label = "phase62-finding-" + uuid4().hex
    records = [
        event("CreateSecurityGroup", source="ec2.amazonaws.com", params={"groupId": "sg-phase62"}, label=label),
        event("AuthorizeSecurityGroupIngress", source="ec2.amazonaws.com", params={"groupId": "sg-phase62"}, label=label, second=1),
    ]
    identifier = seed_api_correlation("group-alert", records, "sg-phase62")
    with store.engine.begin() as c:
        event_row = c.scalar(
            select(events.c.id).where(events.c.data["eventId"].as_string() == records[1]["eventId"])
        )
        rule_id = c.scalar(
            select(ruleset.c.id).where(
                ruleset.c.scope == store.scope, ruleset.c.code == "1"
            )
        )
        finding_id = store.add(
            c,
            findings,
            event=event_row,
            rule=rule_id,
            status="New",
            data={"severity": "High", "name": "Phase 6.2 fixture"},
        )
    client = signed_client("phase62-" + uuid4().hex[:20], "viewer")
    detail = client.get(f"/api/siem/correlations/{identifier}").json()
    requirement = next(
        item for item in detail["evidence_coverage"]["requirements"]
        if item["id"] == "GA-RELATED-FINDING"
    )
    assert requirement["status"] == "observed"
    assert requirement["source_references"][0]["finding_id"] == finding_id
    assert any(alert["id"] == finding_id for alert in detail["alerts"])


def test_unsupported_correlation_rule_returns_detail_without_invented_coverage():
    record = event("ListUsers", label="phase62-unsupported")
    identifier = seed_api_correlation(
        "unregistered-rule", [record], "case-operator"
    )
    client = signed_client("phase62-" + uuid4().hex[:20], "viewer")
    response = client.get(f"/api/siem/correlations/{identifier}")
    assert response.status_code == 200
    detail = response.json()
    assert detail["rule"] == "unregistered-rule"
    assert detail["evidence_coverage"]["assessment_status"] == "unsupported"
    assert detail["evidence_coverage"]["cross_event_assessment"]["reason"] == (
        "unsupported_correlation_rule_contract"
    )
    assert detail["evidence_coverage"]["requirements"] == []
    assert detail["evidence_coverage"]["percentage"] is None


def test_correlation_detail_filters_active_scope_and_account_evidence():
    label = "phase62-scope-" + uuid4().hex
    params = {
        "bucketName": "masked-bucket",
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": False,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": True,
        },
    }
    same_account = event("PutBucketPublicAccessBlock", source="s3.amazonaws.com", params=params, label=label)
    other_account = event("PutBucketPublicAccessBlock", source="s3.amazonaws.com", account="999999999999", params=params, label=label)
    identifier = seed_api_correlation(
        "login-recovery", [same_account, other_account], "actor:case-operator"
    )
    with store.engine.begin() as c:
        store.add(
            c,
            posture_runs,
            scope=store.scope,
            time=now().isoformat(),
            data={
                "checks": [
                    {
                        "id": 3,
                        "stateObservation": {
                            "contract_id": "aws.s3.bucket-public-access-block-observation",
                            "contract_version": 1,
                            "source_operation": "s3:GetPublicAccessBlock",
                            "account_id": same_account["account"],
                            "bucket_id": same_account["resource"],
                            "home_region": same_account["region"],
                            "endpoint_region": same_account["region"],
                            "observed_at": now().isoformat(),
                            "status": "observed",
                            "properties": [
                                {
                                    "property_id": prop["property_id"],
                                    "value_type": "boolean",
                                    "presence_state": "present",
                                    "normalized_value": prop["normalized_value"],
                                }
                                for prop in same_account["typedEvidence"]
                            ],
                        },
                    }
                ]
            },
        )
    client = signed_client("phase62-" + uuid4().hex[:20], "viewer")
    detail = client.get(f"/api/siem/correlations/{identifier}").json()
    assert detail["event_count"] == 1
    assert [row["eventId"] for row in detail["evidence"]] == [same_account["eventId"]]
    coverage = detail["evidence_coverage"]
    assert coverage["assessment_status"] == "partial"
    assert coverage["cross_event_assessment"]["status"] == "unassessed"
    assert len(coverage["typed_property_evidence"]) == 4
    typed = coverage["typed_property_evidence"][0]
    assert typed["account_id"] == same_account["account"]
    assert typed["evidence_reference"]["event_id"] == same_account["eventId"]
    assert typed["evidence_reference"]["event_row_id"] == detail["evidence"][0]["id"]
    assert len(coverage["state_observation_assessments"]) == 1
    state = coverage["state_observation_assessments"][0]
    assert state["result_observation"] == "observed"
    assert {item["status"] for item in state["comparisons"]} == {"matches"}
    assert state["causal_relationship"] == "not_established"
    assert state["observation"]["evidence_reference"]["posture_check_id"] == 3
    assert coverage["unavailable_reasons"] == ["account_scoped_evidence_mismatch"]
    assert all(
        reference["event_id"] == same_account["eventId"]
        for requirement in coverage["requirements"]
        for reference in requirement["source_references"]
    )

    live = event("ListUsers", account="222222222222", label=label + "-live")
    other_scope_id = seed_api_correlation(
        "identity-grant", [live], "User:live-only", scope=2
    )
    assert client.get(f"/api/siem/correlations/{other_scope_id}").status_code == 404


def test_multi_region_coverage_uses_authoritative_correlation_subject():
    label = "phase62-regions-" + uuid4().hex
    records = [
        event("ListUsers", actor="subject-actor", region="ap-south-1", label=label, second=0),
        event("ListRoles", actor="subject-actor", region="us-east-1", label=label, second=1),
        event("ListGroups", actor="other-actor", region="eu-west-1", label=label, second=2),
    ]
    identifier = seed_api_correlation("multi-region", records, "subject-actor")
    client = signed_client("phase62-" + uuid4().hex[:20], "viewer")
    detail = client.get(f"/api/siem/correlations/{identifier}").json()
    item = next(
        req for req in detail["evidence_coverage"]["requirements"]
        if req["id"] == "MR-DISTINCT-REGIONS"
    )
    assert item["status"] == "observed"
    assert [ref["event_id"] for ref in item["source_references"]] == [
        records[0]["eventId"], records[1]["eventId"]
    ]
    assert detail["evidence_coverage"]["assessment_status"] == "partial"
    assert detail["evidence_coverage"]["percentage"] is None


def test_correlation_evidence_uses_501_row_sentinel_and_missing_refs_are_unavailable():
    label = "phase62-cap-" + uuid4().hex
    records = [
        event("ConsoleLogin", source="signin.amazonaws.com", response={"ConsoleLogin": "Failure"}, label=label, second=i)
        for i in range(501)
    ]
    identifier = seed_api_correlation("login-recovery", records, "actor:case-operator")
    client = signed_client("phase62-" + uuid4().hex[:20], "viewer")
    detail = client.get(f"/api/siem/correlations/{identifier}").json()
    coverage = detail["evidence_coverage"]
    assert len(detail["evidence"]) == 500
    assert detail["event_count"] == 501
    assert coverage["processing_limits"]["rows_received"] == 501
    assert coverage["processing_limits"]["truncated"] is True
    assert coverage["assessment_status"] == "partial"
    assert coverage["unavailable_reasons"] == ["assessment_processing_limit_reached"]
    assert coverage["percentage"] is None

    missing = event("ConsoleLogin", source="signin.amazonaws.com", response={"ConsoleLogin": "Failure"}, label=label + "-missing")
    missing.pop("eventId")
    missing.pop("time")
    missing_id = seed_api_correlation("login-recovery", [missing], "actor:case-operator")
    missing_detail = client.get(f"/api/siem/correlations/{missing_id}").json()
    assert missing_detail["evidence_coverage"]["unavailable_reasons"] == [
        "source_reference_missing"
    ]
    assert all(
        reference["event_id"] and reference["event_time"]
        for requirement in missing_detail["evidence_coverage"]["requirements"]
        for reference in requirement["source_references"]
    )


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


def test_independent_audit_checkpoints_detect_missing_or_corrupt(monkeypatch, tmp_path):
    monkeypatch.setenv("AUDIT_CHECKPOINT_DIR", str(tmp_path / "audit-checkpoints"))
    monkeypatch.setenv("AUDIT_CHECKPOINT_KEY_FILE", str(tmp_path / "checkpoint.key"))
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
