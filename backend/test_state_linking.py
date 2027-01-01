from datetime import datetime, timedelta, timezone

import pytest

import state_linking


def request_rows(*, account="acct-a", bucket="bucket-a", region="ap-south-1", when=None, value=True):
    when = when or datetime.now(timezone.utc)
    return [
        {
            "contract_id": "aws.s3.bucket-public-access-block",
            "contract_version": 1,
            "event_source": "s3.amazonaws.com",
            "event_name": "PutBucketPublicAccessBlock",
            "account_id": account,
            "subject_id": bucket,
            "event_region": region,
            "request_result": "unconfirmed",
            "evidence_reference": {
                "event_row_id": 8,
                "event_id": "event-8",
                "event_time": when.isoformat(),
            },
            "property_id": prop,
            "value_type": "boolean",
            "presence_state": "present",
            "normalized_value": value,
        }
        for prop in sorted(state_linking.PROPERTY_IDS)
    ]


def observation(*, account="acct-a", bucket="bucket-a", home="ap-south-1", endpoint="ap-south-1", when=None, value=True, status="observed"):
    when = when or datetime.now(timezone.utc) + timedelta(minutes=1)
    return {
        "contract_id": state_linking.CONTRACT_ID,
        "contract_version": 1,
        "source_operation": "s3:GetPublicAccessBlock",
        "account_id": account,
        "bucket_id": bucket,
        "home_region": home,
        "endpoint_region": endpoint,
        "observed_at": when.isoformat(),
        "evidence_reference": {
            "posture_run_id": 12,
            "posture_check_id": 4,
            "posture_run_time": when.isoformat(),
        },
        "status": status,
        "properties": [
            {
                "property_id": prop,
                "value_type": "boolean",
                "presence_state": "present",
                "normalized_value": value,
            }
            for prop in sorted(state_linking.PROPERTY_IDS)
        ],
    }


def test_exact_fresh_snapshot_compares_typed_values_without_causality():
    requests = request_rows()
    result = state_linking.assess_request_observation(
        requests, [observation(when=datetime.fromisoformat(requests[0]["evidence_reference"]["event_time"]) + timedelta(minutes=1))]
    )
    assert result["result_observation"] == "observed"
    assert {item["status"] for item in result["comparisons"]} == {"matches"}
    assert result["causal_relationship"] == "not_established"
    assert result["request_result"] == "unconfirmed"
    assert result["observation"]["evidence_reference"]["posture_run_id"] == 12


@pytest.mark.parametrize(
    "kwargs",
    [
        {"account": "acct-b"},
        {"bucket": "bucket-b"},
        {"home": "us-east-1", "endpoint": "us-east-1"},
        {"endpoint": "us-east-1"},
    ],
)
def test_mismatched_account_bucket_or_region_does_not_link(kwargs):
    requests = request_rows()
    when = datetime.fromisoformat(requests[0]["evidence_reference"]["event_time"])
    result = state_linking.assess_request_observation(
        requests, [observation(when=when + timedelta(minutes=1), **kwargs)]
    )
    assert result["result_observation"] == "not_observed_in_available_scans"
    assert result["comparisons"] == []


def test_stale_and_ambiguous_observations_fail_closed():
    requests = request_rows()
    when = datetime.fromisoformat(requests[0]["evidence_reference"]["event_time"])
    stale = state_linking.assess_request_observation(
        requests, [observation(when=when + timedelta(minutes=16))]
    )
    ambiguous = state_linking.assess_request_observation(
        requests,
        [observation(when=when + timedelta(minutes=1)), observation(when=when + timedelta(minutes=2))],
    )
    assert stale["result_observation"] == "stale"
    assert ambiguous["result_observation"] == "ambiguous"


def test_presence_states_and_bad_values_are_not_coerced():
    requests = request_rows(value=True)
    requests[0]["presence_state"] = "present_null"
    requests[0]["normalized_value"] = None
    requests[1]["normalized_value"] = 1
    when = datetime.fromisoformat(requests[0]["evidence_reference"]["event_time"])
    result = state_linking.assess_request_observation(
        requests, [observation(when=when + timedelta(minutes=1), value=False)]
    )
    assert result["result_observation"] == "observed"
    assert result["comparisons"][0]["status"] == "unassessed"
    assert result["comparisons"][1]["status"] == "unassessed"
    assert result["comparisons"][2]["status"] == "differs"


@pytest.mark.parametrize("status", ["configuration_absent", "unavailable"])
def test_non_observed_configuration_is_not_converted_to_false(status):
    requests = request_rows()
    when = datetime.fromisoformat(requests[0]["evidence_reference"]["event_time"])
    result = state_linking.assess_request_observation(
        requests, [observation(when=when + timedelta(minutes=1), status=status)]
    )
    assert result["result_observation"] == status
    assert result["comparisons"] == []


def test_invalid_identity_timestamp_and_limited_history_are_unassessed():
    requests = request_rows()
    requests[0]["evidence_reference"]["event_time"] = "not-a-time"
    assert state_linking.assess_request_observation(requests, [])["result_observation"] == "unassessed"
    requests = request_rows()
    when = datetime.fromisoformat(requests[0]["evidence_reference"]["event_time"])
    result = state_linking.assess_request_observation(
        requests, [observation(when=when + timedelta(minutes=1))], history_limited=True
    )
    assert result["result_observation"] == "unavailable"
    assert result["reason"] == "observation_history_limit_reached"


def test_missing_observation_evidence_reference_is_unavailable():
    requests = request_rows()
    when = datetime.fromisoformat(requests[0]["evidence_reference"]["event_time"])
    item = observation(when=when + timedelta(minutes=1))
    item.pop("evidence_reference")
    result = state_linking.assess_request_observation(requests, [item])
    assert result["result_observation"] == "unavailable"
    assert result["reason"] == "observation_reference_invalid"


def test_missing_and_duplicate_request_properties_do_not_link():
    requests = request_rows()
    result = state_linking.assess_request_observation(requests[:-1], [observation()])
    assert result["result_observation"] == "unassessed"
    requests.append(dict(requests[0]))
    result = state_linking.assess_request_observation(requests, [observation()])
    assert result["result_observation"] == "unassessed"
