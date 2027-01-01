from unittest.mock import Mock

from botocore.exceptions import ClientError

from test_app import m  # initialize the isolated test database before importing store users
import posture


def test_observation_captures_only_allowlisted_boolean_values(monkeypatch):
    monkeypatch.setattr(posture, "now", lambda: __import__("datetime").datetime(2026, 12, 31, tzinfo=__import__("datetime").timezone.utc))
    s3 = Mock()
    s3.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": None,
            "RestrictPublicBuckets": "yes",
            "UnexpectedSecretField": "must-not-be-stored",
        },
        "ResponseMetadata": {"RequestId": "request-id-not-retained"},
    }
    result, configuration = posture.bucket_state_observation(
        s3, "private-bucket", "123456789012", "ap-south-1", "ap-south-1"
    )
    assert result["status"] == "observed"
    assert result["account_id"] != "123456789012"
    assert result["bucket_id"] != "private-bucket"
    assert result["properties"][0]["normalized_value"] is True
    assert result["properties"][1]["normalized_value"] is False
    assert result["properties"][2]["presence_state"] == "present_null"
    assert result["properties"][3]["presence_state"] == "unavailable"
    assert "must-not-be-stored" not in str(result)
    assert "request-id-not-retained" not in str(result)
    assert configuration["UnexpectedSecretField"] == "must-not-be-stored"
    s3.get_public_access_block.assert_called_once_with(
        Bucket="private-bucket", ExpectedBucketOwner="123456789012"
    )


def test_absent_bucket_configuration_is_not_four_false_values():
    s3 = Mock()
    s3.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration"}},
        "GetPublicAccessBlock",
    )
    result, config = posture.bucket_state_observation(
        s3, "private-bucket", "123456789012", "ap-south-1", "ap-south-1"
    )
    assert result["status"] == "configuration_absent"
    assert result["properties"] == []
    assert config == {}


def test_parsing_failure_and_missing_properties_remain_unavailable():
    s3 = Mock()
    s3.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": None}
    malformed, config = posture.bucket_state_observation(
        s3, "private-bucket", "123456789012", "ap-south-1", "ap-south-1"
    )
    assert malformed["status"] == "unavailable"
    assert config is None

    s3.get_public_access_block.return_value = {"PublicAccessBlockConfiguration": {}}
    missing, _ = posture.bucket_state_observation(
        s3, "private-bucket", "123456789012", "ap-south-1", "ap-south-1"
    )
    assert missing["status"] == "observed"
    assert {item["presence_state"] for item in missing["properties"]} == {"unavailable"}


def test_api_errors_are_unavailable_except_explicit_configuration_absence():
    s3 = Mock()
    s3.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied"}}, "GetPublicAccessBlock"
    )
    result, config = posture.bucket_state_observation(
        s3, "private-bucket", "123456789012", "ap-south-1", "ap-south-1"
    )
    assert result["status"] == "unavailable"
    assert result["unavailable_reason"] == "AccessDenied"
    assert config is None
