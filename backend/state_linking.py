"""Fail-closed linking of S3 bucket request facts to independent posture reads."""

from datetime import datetime, timezone
from typing import Any, Iterable, Mapping


CONTRACT_ID = "aws.s3.bucket-public-access-block-observation"
CONTRACT_VERSION = 1
FRESHNESS_SECONDS = 15 * 60
PROPERTY_IDS = frozenset(
    {
        "s3.bucket_public_access_block.block_public_acls",
        "s3.bucket_public_access_block.ignore_public_acls",
        "s3.bucket_public_access_block.block_public_policy",
        "s3.bucket_public_access_block.restrict_public_buckets",
    }
)


def _time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _base(requests: list[Mapping[str, Any]], result: str, reason: str | None = None):
    first = requests[0] if requests else {}
    reference = first.get("evidence_reference")
    reference = reference if isinstance(reference, Mapping) else {}
    output = {
        "contract_id": CONTRACT_ID,
        "contract_version": CONTRACT_VERSION,
        "request_observed": bool(requests),
        "request_result": first.get("request_result", "unconfirmed"),
        "request_reference": {
            "event_row_id": reference.get("event_row_id"),
            "event_id": reference.get("event_id"),
            "event_time": reference.get("event_time"),
        },
        "result_observation": result,
        "causal_relationship": "not_established",
        "comparisons": [],
    }
    if reason:
        output["reason"] = reason
    return output


def assess_request_observation(
    requests: Iterable[Mapping[str, Any]],
    observations: Iterable[Mapping[str, Any]],
    *,
    history_limited: bool = False,
) -> dict[str, Any]:
    """Compare one request's typed values with at most one exact fresh snapshot.

    Identity and temporal checks are exact. Multiple eligible reads are ambiguous;
    no read is selected by nearest timestamp. This reports difference only, never
    causality or request success.
    """
    request_rows = [item for item in requests if isinstance(item, Mapping)]
    if not request_rows:
        return _base([], "unassessed", "request_evidence_missing")

    first = request_rows[0]
    reference = first.get("evidence_reference")
    reference = reference if isinstance(reference, Mapping) else {}
    request_time = _time(reference.get("event_time"))
    account_id = first.get("account_id")
    bucket_id = first.get("subject_id")
    region = first.get("event_region")
    if not all(isinstance(value, str) and value for value in (account_id, bucket_id, region)):
        return _base(request_rows, "unassessed", "request_identity_incomplete")
    if request_time is None:
        return _base(request_rows, "unassessed", "request_timestamp_invalid")

    request_by_property = {}
    for item in request_rows:
        property_id = item.get("property_id")
        item_ref = item.get("evidence_reference")
        if (
            item.get("contract_id") != "aws.s3.bucket-public-access-block"
            or item.get("contract_version") != 1
            or item.get("event_source") != "s3.amazonaws.com"
            or item.get("event_name") != "PutBucketPublicAccessBlock"
            or property_id not in PROPERTY_IDS
            or not isinstance(item_ref, Mapping)
            or item_ref.get("event_id") != reference.get("event_id")
            or item_ref.get("event_time") != reference.get("event_time")
            or item.get("account_id") != account_id
            or item.get("subject_id") != bucket_id
            or item.get("event_region") != region
            or property_id in request_by_property
        ):
            return _base(request_rows, "unassessed", "request_provenance_ambiguous")
        request_by_property[property_id] = item
    if set(request_by_property) != PROPERTY_IDS:
        return _base(request_rows, "unassessed", "request_properties_incomplete")

    exact_identity = []
    for observation in observations:
        if not isinstance(observation, Mapping):
            continue
        if observation.get("contract_id") != CONTRACT_ID or observation.get("contract_version") != CONTRACT_VERSION:
            continue
        if observation.get("source_operation") != "s3:GetPublicAccessBlock":
            continue
        if (
            observation.get("account_id") != account_id
            or observation.get("bucket_id") != bucket_id
            or observation.get("home_region") != region
            or observation.get("endpoint_region") != region
        ):
            continue
        observed_at = _time(observation.get("observed_at"))
        if observed_at is None or observed_at <= request_time:
            continue
        exact_identity.append((observation, observed_at))

    if history_limited:
        return _base(request_rows, "unavailable", "observation_history_limit_reached")

    fresh = [
        (observation, observed_at)
        for observation, observed_at in exact_identity
        if (observed_at - request_time).total_seconds() <= FRESHNESS_SECONDS
    ]
    if len(fresh) > 1:
        return _base(request_rows, "ambiguous", "multiple_fresh_observations")
    if not fresh:
        if exact_identity:
            return _base(request_rows, "stale", "observation_outside_freshness_window")
        return _base(request_rows, "not_observed_in_available_scans")

    observation, _ = fresh[0]
    observation_reference = observation.get("evidence_reference")
    if (
        not isinstance(observation_reference, Mapping)
        or type(observation_reference.get("posture_run_id")) is not int
        or type(observation_reference.get("posture_check_id")) is not int
        or _time(observation_reference.get("posture_run_time")) is None
    ):
        return _base(request_rows, "unavailable", "observation_reference_invalid")
    if observation.get("status") not in ("observed", "configuration_absent", "unavailable"):
        return _base(request_rows, "unavailable", "observation_status_invalid")
    output = _base(request_rows, observation.get("status", "unavailable"))
    output["observation"] = {
        "source_operation": observation.get("source_operation"),
        "observed_at": observation.get("observed_at"),
        "home_region": observation.get("home_region"),
        "endpoint_region": observation.get("endpoint_region"),
        "status": observation.get("status"),
        "evidence_reference": observation.get("evidence_reference"),
    }
    if observation.get("status") != "observed":
        output["reason"] = observation.get(
            "unavailable_reason", "configuration_observation_unavailable"
        )
        return output

    observed_properties = observation.get("properties")
    if not isinstance(observed_properties, list):
        output["result_observation"] = "unavailable"
        output["reason"] = "observation_properties_invalid"
        return output
    observed_by_property = {}
    duplicate_observed_properties = set()
    for item in observed_properties:
        if not isinstance(item, Mapping) or not isinstance(item.get("property_id"), str):
            continue
        property_id = item["property_id"]
        if property_id in observed_by_property:
            duplicate_observed_properties.add(property_id)
        observed_by_property[property_id] = item
    for property_id in sorted(PROPERTY_IDS):
        request_item = request_by_property[property_id]
        observed_item = observed_by_property.get(property_id)
        comparison = {
            "property_id": property_id,
            "request_presence_state": request_item.get("presence_state"),
            "observation_presence_state": (
                observed_item.get("presence_state") if observed_item else "unavailable"
            ),
        }
        if property_id in duplicate_observed_properties:
            comparison.update(status="unassessed", reason="observation_property_ambiguous")
        elif (
            request_item.get("presence_state") != "present"
            or request_item.get("value_type") != "boolean"
            or type(request_item.get("normalized_value")) is not bool
        ):
            comparison.update(status="unassessed", reason="request_property_not_boolean")
        elif (
            not isinstance(observed_item, Mapping)
            or observed_item.get("value_type") != "boolean"
            or observed_item.get("presence_state") != "present"
            or type(observed_item.get("normalized_value")) is not bool
        ):
            comparison.update(status="unassessed", reason="observation_property_not_boolean")
        else:
            requested = request_item["normalized_value"]
            observed_value = observed_item["normalized_value"]
            comparison.update(
                status="matches" if requested is observed_value else "differs",
                requested_value=requested,
                observed_value=observed_value,
            )
        output["comparisons"].append(comparison)
    return output
