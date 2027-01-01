import json
from uuid import uuid4

import pytest
from sqlalchemy import select

from db_test_support import preserve_sqlite_database
import evidence_coverage
from test_app import m
from events import (
    S3_PAB_PROPERTIES,
    _bucket_public_access_property,
    parse,
)
from schema import events
import store


@pytest.fixture(autouse=True)
def restore_shared_database():
    with preserve_sqlite_database(m.engine):
        yield


def cloudtrail(parameters, *, event_time="2026-12-30T10:00:00Z", event_id="pab-1"):
    return {
        "CloudTrailEvent": json.dumps(
            {
                "eventID": event_id,
                "eventTime": event_time,
                "eventSource": "s3.amazonaws.com",
                "eventName": "PutBucketPublicAccessBlock",
                "awsRegion": "ap-south-1",
                "recipientAccountId": "123456789012",
                "userIdentity": {"accountId": "123456789012", "userName": "operator"},
                "requestParameters": parameters,
                "responseElements": None,
            }
        )
    }


def extracted(record):
    return {item["property_id"].rsplit(".", 1)[-1]: item for item in record["typedEvidence"]}


def test_boolean_properties_preserve_true_false_null_and_absence():
    parsed = parse(
        cloudtrail(
            {
                "bucketName": "lab-bucket",
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": None,
                },
            }
        ),
        demo=True,
    )
    properties = extracted(parsed)
    assert properties["block_public_acls"]["presence_state"] == "present"
    assert properties["block_public_acls"]["normalized_value"] is True
    assert properties["ignore_public_acls"]["presence_state"] == "present"
    assert properties["ignore_public_acls"]["normalized_value"] is False
    assert properties["block_public_policy"]["presence_state"] == "present_null"
    assert properties["block_public_policy"]["normalized_value"] is None
    assert properties["restrict_public_buckets"]["presence_state"] == "absent"
    assert "normalized_value" not in properties["restrict_public_buckets"]


@pytest.mark.parametrize(
    "parameters,reason",
    [
        (None, "request_parameters_not_object"),
        ("opaque", "request_parameters_not_object"),
        ({"bucketName": "lab-bucket", "publicAccessBlock": ""}, "configuration_values_not_recorded"),
        ({"bucketName": "lab-bucket"}, "configuration_container_absent"),
        ({"bucketName": "lab-bucket", "PublicAccessBlockConfiguration": None}, "configuration_container_null"),
        ({"bucketName": "lab-bucket", "PublicAccessBlockConfiguration": []}, "configuration_container_not_object"),
        (
            {"bucketName": "lab-bucket", "PublicAccessBlockConfiguration": {"BlockPublicAcls": 1}},
            "property_value_not_boolean",
        ),
    ],
)
def test_unreadable_or_invalid_configuration_is_unavailable(parameters, reason):
    parsed = parse(cloudtrail(parameters), demo=True)
    properties = extracted(parsed)
    assert len(properties) == 4
    assert properties["block_public_acls"]["presence_state"] == "unavailable"
    assert properties["block_public_acls"]["unavailable_reason"] == reason
    assert "normalized_value" not in properties["block_public_acls"]


def test_unsupported_property_is_not_read_or_retained():
    event = {
        "eventSource": "s3.amazonaws.com",
        "eventName": "PutBucketPublicAccessBlock",
        "requestParameters": {
            "bucketName": "lab-bucket",
            "PublicAccessBlockConfiguration": {"UnexpectedSecretField": "never-retain"},
        },
    }
    record = _bucket_public_access_property(
        event,
        "UnexpectedSecretField",
        event_id="pab-unsupported",
        event_time="2026-12-30T10:00:00+00:00",
        account_id="account-alias",
        subject_id="bucket-alias",
    )
    assert record["presence_state"] == "unsupported"
    assert record["property_id"] == "UnexpectedSecretField"
    assert "normalized_value" not in record
    assert "never-retain" not in json.dumps(record)


def test_provenance_contains_only_safe_ids_timestamp_and_account_alias():
    parsed = parse(cloudtrail({"bucketName": "lab-bucket", "PublicAccessBlockConfiguration": {"BlockPublicPolicy": True}}), demo=False)
    record = extracted(parsed)["block_public_policy"]
    assert record["contract_id"] == "aws.s3.bucket-public-access-block"
    assert record["contract_version"] == 1
    assert record["event_source"] == "s3.amazonaws.com"
    assert record["event_name"] == "PutBucketPublicAccessBlock"
    assert record["subject_type"] == "s3_bucket"
    assert record["subject_id"] != "lab-bucket"
    assert record["property_id"] == S3_PAB_PROPERTIES["BlockPublicPolicy"]
    assert record["evidence_kind"] == "request_parameter"
    assert record["evidence_reference"] == {
        "event_id": "pab-1",
        "event_time": "2026-12-30T10:00:00+00:00",
        "account_id": parsed["account"],
    }
    assert record["evidence_reference"]["account_id"] != "123456789012"
    assert "responseElements" not in json.dumps(record)


def test_detail_serializer_marks_mismatched_provenance_unavailable():
    parsed = parse(
        cloudtrail(
            {"bucketName": "lab-bucket", "PublicAccessBlockConfiguration": {"BlockPublicAcls": True}},
        ),
        demo=True,
    )
    record = extracted(parsed)["block_public_acls"]
    serialized = evidence_coverage.serialize_typed_property(
        record,
        event_row_id=42,
        event_id="different-event",
        event_time=parsed["time"],
        account_id=parsed["account"],
        event_source=parsed["source"],
        event_name=parsed["name"],
        resource=parsed["resource"],
    )
    assert serialized["presence_state"] == "unavailable"
    assert serialized["unavailable_reason"] == "evidence_reference_mismatch"
    assert "normalized_value" not in serialized


def test_detail_serializer_rejects_a_value_attached_to_present_null():
    parsed = parse(
        cloudtrail(
            {"bucketName": "lab-bucket", "PublicAccessBlockConfiguration": {"BlockPublicAcls": None}},
        ),
        demo=True,
    )
    record = extracted(parsed)["block_public_acls"]
    record["normalized_value"] = True
    serialized = evidence_coverage.serialize_typed_property(
        record,
        event_row_id=42,
        event_id=parsed["eventId"],
        event_time=parsed["time"],
        account_id=parsed["account"],
        event_source=parsed["source"],
        event_name=parsed["name"],
        resource=parsed["resource"],
    )
    assert serialized["presence_state"] == "unavailable"
    assert serialized["unavailable_reason"] == "normalized_value_invalid"


def test_timestamp_failures_reject_event_without_fabricated_provenance():
    with pytest.raises(ValueError):
        parse(cloudtrail({"bucketName": "lab-bucket"}, event_time=None), demo=True)
    with pytest.raises(ValueError):
        parse(cloudtrail({"bucketName": "lab-bucket"}, event_time="not-a-time"), demo=True)


def test_missing_subject_or_account_keeps_properties_unavailable():
    missing_subject = cloudtrail(
        {"PublicAccessBlockConfiguration": {"BlockPublicAcls": True}}
    )
    subject_records = extracted(parse(missing_subject, demo=True))
    assert subject_records["block_public_acls"]["presence_state"] == "unavailable"
    assert subject_records["block_public_acls"]["unavailable_reason"] == "subject_identity_missing"

    missing_account = json.loads(
        cloudtrail(
            {"bucketName": "lab-bucket", "PublicAccessBlockConfiguration": {"BlockPublicAcls": True}}
        )["CloudTrailEvent"]
    )
    missing_account.pop("recipientAccountId")
    missing_account["userIdentity"].pop("accountId")
    account_records = extracted(
        parse({"CloudTrailEvent": json.dumps(missing_account)}, demo=True)
    )
    assert account_records["block_public_acls"]["presence_state"] == "unavailable"
    assert account_records["block_public_acls"]["unavailable_reason"] == "account_identifier_missing"


def test_extraction_is_deterministic_and_other_operations_are_unchanged():
    event = cloudtrail(
        {"bucketName": "lab-bucket", "PublicAccessBlockConfiguration": {"IgnorePublicAcls": True}},
        event_id="pab-deterministic",
    )
    assert parse(event, demo=True) == parse(event, demo=True)
    other = json.loads(event["CloudTrailEvent"])
    other["eventName"] = "GetBucketPublicAccessBlock"
    parsed_other = parse({"CloudTrailEvent": json.dumps(other)}, demo=True)
    assert "typedEvidence" not in parsed_other


def test_duplicate_events_keep_one_identical_typed_evidence_record():
    event = cloudtrail(
        {"bucketName": "lab-bucket", "PublicAccessBlockConfiguration": {"BlockPublicAcls": True}},
        event_id="pab-duplicate",
    )
    first = parse(event, demo=True)
    duplicate = parse(event, demo=True)
    assert first["typedEvidence"] == duplicate["typedEvidence"]
    assert len(first["typedEvidence"]) == 4


def test_duplicate_ingestion_keeps_one_stored_provenance_set():
    event_id = "pab-ingest-" + uuid4().hex
    record = parse(
        cloudtrail(
            {"bucketName": "lab-bucket", "PublicAccessBlockConfiguration": {"BlockPublicPolicy": False}},
            event_id=event_id,
        ),
        demo=True,
    )
    with store.engine.begin() as connection:
        assert store.ingest(connection, [record]) == 1
        assert store.ingest(connection, [parse(cloudtrail(
            {"bucketName": "lab-bucket", "PublicAccessBlockConfiguration": {"BlockPublicPolicy": False}},
            event_id=event_id,
        ), demo=True)]) == 0
        stored = connection.execute(
            select(events.c.data).where(events.c.data["eventId"].as_string() == event_id)
        ).scalar_one()
    assert len(stored["typedEvidence"]) == 4
