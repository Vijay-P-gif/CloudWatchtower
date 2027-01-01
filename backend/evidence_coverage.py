"""Pure, versioned evidence coverage contracts for correlation details.

The calculator operates only on already selected, persisted evidence facts. It
does not query storage, infer collection completeness, or interpret a missing API
error as a successful operation.
"""

import json
from dataclasses import dataclass
from itertools import islice
from types import MappingProxyType
from typing import Any, Iterable, Mapping


CONTRACT_VERSION = "correlation-evidence-v1"
CROSS_EVENT_ASSESSMENT_VERSION = "cross-event-v1"
MAX_ASSESSMENT_ROWS = 500
STATES = ("observed", "not_observed", "unavailable", "not_applicable")


@dataclass(frozen=True)
class Requirement:
    id: str
    description: str
    evidence_source: str
    required_fields: tuple[str, ...]
    predicate: str
    unavailable_reason: str | None = None
    not_applicable_if: str | None = None


@dataclass(frozen=True)
class EvidenceContract:
    rule: str
    version: str
    requirements: tuple[Requirement, ...]


def _requirement(identifier, description, source, fields, predicate, **kwargs):
    return Requirement(
        id=identifier,
        description=description,
        evidence_source=source,
        required_fields=tuple(fields),
        predicate=predicate,
        **kwargs,
    )


_CONTRACTS = {
    "login-recovery": EvidenceContract(
        "login-recovery",
        CONTRACT_VERSION,
        (
            _requirement(
                "LR-FAILURES",
                "Explicit failed console login records are linked to this correlation.",
                "correlation_evidence.events",
                ("source", "name", "login", "actor_or_ip"),
                "login_failure",
            ),
            _requirement(
                "LR-LOGIN-RESULT",
                "An explicit successful ConsoleLogin result is linked to this correlation.",
                "correlation_evidence.events",
                ("source", "name", "login", "actor_or_ip"),
                "login_success",
            ),
        ),
    ),
    "identity-grant": EvidenceContract(
        "identity-grant",
        CONTRACT_VERSION,
        (
            _requirement(
                "IG-IDENTITY-CREATION",
                "A linked IAM CreateUser or CreateRole event identifies the target resource.",
                "correlation_evidence.events",
                ("source", "name", "resource", "time"),
                "identity_creation",
            ),
            _requirement(
                "IG-ADMIN-POLICY-ATTACHMENT",
                "A linked IAM policy attachment has the parser's explicit AdministratorAccess marker.",
                "correlation_evidence.events",
                ("source", "name", "resource", "admin", "time"),
                "admin_policy_attachment",
            ),
        ),
    ),
    "key-activity": EvidenceContract(
        "key-activity",
        CONTRACT_VERSION,
        (
            _requirement(
                "KA-KEY-ISSUANCE-REFERENCE",
                "A CreateAccessKey record contains a normalized issued credential reference.",
                "correlation_evidence.events",
                ("source", "name", "issuedCredential"),
                "issued_key_reference",
            ),
            _requirement(
                "KA-EXPLICIT-DENIAL",
                "A linked credential-use event contains an explicit recognized authorization-denial code.",
                "correlation_evidence.events",
                ("credential", "error", "time"),
                "credential_denial",
            ),
            _requirement(
                "KA-CREDENTIAL-USE",
                "A linked event contains a normalized access credential reference.",
                "correlation_evidence.events",
                ("credential", "time"),
                "credential_use",
            ),
            _requirement(
                "KA-UNEXPECTED-REGION",
                "The historical expected-region baseline needed to assess unusual-region use is unavailable.",
                "historical_expected_region_baseline",
                ("region", "historical_expected_regions"),
                "historical_region_baseline",
                unavailable_reason="historical_region_baseline_not_persisted",
                not_applicable_if="explicit_credential_denial",
            ),
        ),
    ),
    "group-alert": EvidenceContract(
        "group-alert",
        CONTRACT_VERSION,
        (
            _requirement(
                "GA-GROUP-CHANGE",
                "A linked event names a configured EC2 security-group operation and target resource.",
                "correlation_evidence.events",
                ("source", "name", "resource", "time"),
                "security_group_change",
            ),
            _requirement(
                "GA-RELATED-FINDING",
                "A finding is linked to a correlation event for the same target resource.",
                "findings linked through correlation_evidence.events",
                ("resource", "findings"),
                "related_finding",
            ),
        ),
    ),
    "logging-privilege": EvidenceContract(
        "logging-privilege",
        CONTRACT_VERSION,
        (
            _requirement(
                "LP-LOGGING-EVENT",
                "A linked CloudTrail event names a configured logging operation.",
                "correlation_evidence.events",
                ("source", "name", "time"),
                "logging_operation",
            ),
            _requirement(
                "LP-PRIVILEGED-ACTIVITY",
                "A linked event contains a configured privileged IAM operation or explicit root identity.",
                "correlation_evidence.events",
                ("source", "name", "identity", "admin", "time"),
                "privileged_activity",
            ),
        ),
    ),
    "repeated-denial": EvidenceContract(
        "repeated-denial",
        CONTRACT_VERSION,
        (
            _requirement(
                "RD-EXPLICIT-DENIAL",
                "A linked event has an actor and one of the classifier's recognized denial codes.",
                "correlation_evidence.events",
                ("actor", "error", "time"),
                "repeated_denial",
            ),
        ),
    ),
    "multi-region": EvidenceContract(
        "multi-region",
        CONTRACT_VERSION,
        (
            _requirement(
                "MR-DISTINCT-REGIONS",
                "Linked event records for the correlation subject contain at least two distinct regions.",
                "correlation_evidence.events",
                ("actor", "region", "time"),
                "distinct_regions",
            ),
            _requirement(
                "MR-EXPECTED-REGION-BASELINE",
                "The historical expected-region baseline needed to identify an unexpected region is unavailable.",
                "historical_expected_region_baseline",
                ("region", "historical_expected_regions"),
                "historical_region_baseline",
                unavailable_reason="historical_region_baseline_not_persisted",
            ),
        ),
    ),
    "resource-alerts": EvidenceContract(
        "resource-alerts",
        CONTRACT_VERSION,
        (
            _requirement(
                "RA-HIGH-FINDING",
                "A linked event for the correlation resource has a High or Critical finding.",
                "findings linked through correlation_evidence.events",
                ("resource", "findings"),
                "high_finding",
            ),
        ),
    ),
}

CONTRACTS: Mapping[str, EvidenceContract] = MappingProxyType(_CONTRACTS)

# No current rule has a presence-aware property value and a safe temporal
# contradiction semantic. Keep this registry empty until one is reviewed.
CROSS_EVENT_CONTRACTS: Mapping[str, str] = MappingProxyType({})
TYPED_PROPERTY_CONTRACT = "aws.s3.bucket-public-access-block"
TYPED_PROPERTY_VERSION = 1
TYPED_PROPERTY_IDS = frozenset(
    {
        "s3.bucket_public_access_block.block_public_acls",
        "s3.bucket_public_access_block.ignore_public_acls",
        "s3.bucket_public_access_block.block_public_policy",
        "s3.bucket_public_access_block.restrict_public_buckets",
    }
)


def cross_event_assessment(rule: str) -> dict[str, Any]:
    """Fail closed unless a reviewed rule-specific comparison contract exists."""
    if rule not in CONTRACTS:
        return {
            "version": CROSS_EVENT_ASSESSMENT_VERSION,
            "status": "unassessed",
            "reason": "unsupported_correlation_rule_contract",
            "contract_version": None,
            "evaluated_pairs": 0,
        }
    contract_version = CROSS_EVENT_CONTRACTS.get(rule)
    if contract_version is None:
        return {
            "version": CROSS_EVENT_ASSESSMENT_VERSION,
            "status": "unassessed",
            "reason": "no_safe_cross_event_contract",
            "contract_version": None,
            "evaluated_pairs": 0,
        }
    # A future contract must add a reviewed evaluator together with its version.
    return {
        "version": CROSS_EVENT_ASSESSMENT_VERSION,
        "status": "unassessed",
        "reason": "cross_event_evaluator_not_implemented",
        "contract_version": contract_version,
        "evaluated_pairs": 0,
    }


def serialize_typed_property(
    record: Mapping[str, Any], *, event_row_id: int, event_id: str,
    event_time: str, account_id: str, event_source: str, event_name: str,
    resource: str | None, event_region: str | None = None,
    request_error: str | None = None,
) -> dict[str, Any] | None:
    """Allowlist typed provenance and bind it to the scoped stored event row."""
    if (
        not isinstance(record, Mapping)
        or record.get("contract_id") != TYPED_PROPERTY_CONTRACT
        or record.get("contract_version") != TYPED_PROPERTY_VERSION
        or not isinstance(record.get("property_id"), str)
        or record.get("property_id") not in TYPED_PROPERTY_IDS
    ):
        return None
    state = record.get("presence_state")
    if state not in ("present", "present_null", "absent", "unavailable", "unsupported"):
        state = "unavailable"
        reason = "presence_state_invalid"
    else:
        reason = record.get("unavailable_reason")
    if event_source != "s3.amazonaws.com" or event_name != "PutBucketPublicAccessBlock":
        state = "unavailable"
        reason = "event_contract_mismatch"
    reference = record.get("evidence_reference")
    reference = reference if isinstance(reference, Mapping) else {}
    if (
        reference.get("event_id") != event_id
        or reference.get("event_time") != event_time
        or reference.get("account_id") != account_id
    ):
        state = "unavailable"
        reason = "evidence_reference_mismatch"
    subject_id = record.get("subject_id")
    if not isinstance(subject_id, str) or subject_id != resource:
        state = "unavailable"
        reason = "subject_identity_mismatch"

    result = {
        "contract_id": TYPED_PROPERTY_CONTRACT,
        "contract_version": TYPED_PROPERTY_VERSION,
        "event_source": "s3.amazonaws.com",
        "event_name": "PutBucketPublicAccessBlock",
        "event_region": event_region,
        "subject_type": "s3_bucket",
        "subject_id": subject_id if isinstance(subject_id, str) else None,
        "property_id": record["property_id"],
        "value_type": "boolean",
        "presence_state": state,
        "evidence_kind": "request_parameter",
        "account_id": account_id,
        "request_result": "failed" if isinstance(request_error, str) and request_error else "unconfirmed",
        "evidence_reference": {
            "event_row_id": event_row_id,
            "event_id": event_id,
            "event_time": event_time,
        },
    }
    if state == "present" and type(record.get("normalized_value")) is bool:
        result["normalized_value"] = record["normalized_value"]
    elif state == "present":
        result["presence_state"] = "unavailable"
        reason = "normalized_value_invalid"
    elif state == "present_null":
        if "normalized_value" in record and record["normalized_value"] is not None:
            result["presence_state"] = "unavailable"
            reason = "normalized_value_invalid"
        else:
            result["normalized_value"] = None
    if result["presence_state"] == "unavailable":
        result["unavailable_reason"] = (
            reason if isinstance(reason, str) else "typed_provenance_unavailable"
        )
    elif result["presence_state"] == "unsupported":
        result["unavailable_reason"] = "property_not_in_contract"
    return result

_DENIAL_CODES = ("AccessDenied", "UnauthorizedOperation", "AuthorizationError")
_SECURITY_GROUP_CHANGES = frozenset(
    {
        "AuthorizeSecurityGroupIngress",
        "RevokeSecurityGroupIngress",
        "AuthorizeSecurityGroupEgress",
        "RevokeSecurityGroupEgress",
        "ModifySecurityGroupRules",
        "CreateSecurityGroup",
        "DeleteSecurityGroup",
    }
)
_LOGGING_CHANGES = frozenset(
    {
        "StopLogging",
        "DeleteTrail",
        "UpdateTrail",
        "PutEventSelectors",
        "StartLogging",
        "CreateTrail",
    }
)
_PRIVILEGED_ACTIONS = frozenset(
    {
        "CreateAccessKey",
        "UpdateAssumeRolePolicy",
        "PutUserPolicy",
        "PutRolePolicy",
        "CreatePolicyVersion",
    }
)


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _has_actor_or_ip(record: Mapping[str, Any]) -> bool:
    return bool(_text(record.get("actor")) or _text(record.get("ip")))


def _is_denial(record: Mapping[str, Any]) -> bool:
    error = _text(record.get("error"))
    return any(code in error for code in _DENIAL_CODES)


def _matches(predicate: str, record: Mapping[str, Any]) -> bool:
    source = _text(record.get("source"))
    name = _text(record.get("name"))
    resource = _text(record.get("resource"))
    if predicate == "login_failure":
        return source == "signin.amazonaws.com" and name == "ConsoleLogin" and record.get("login") == "Failure" and _has_actor_or_ip(record)
    if predicate == "login_success":
        return source == "signin.amazonaws.com" and name == "ConsoleLogin" and record.get("login") == "Success" and _has_actor_or_ip(record)
    if predicate == "identity_creation":
        return source == "iam.amazonaws.com" and name in {"CreateUser", "CreateRole"} and bool(resource)
    if predicate == "admin_policy_attachment":
        return source == "iam.amazonaws.com" and name in {"AttachUserPolicy", "AttachRolePolicy"} and record.get("admin") is True and bool(resource)
    if predicate == "issued_key_reference":
        return source == "iam.amazonaws.com" and name == "CreateAccessKey" and bool(_text(record.get("issuedCredential")))
    if predicate == "credential_denial":
        return bool(_text(record.get("credential"))) and _is_denial(record)
    if predicate == "credential_use":
        return bool(_text(record.get("credential")))
    if predicate == "security_group_change":
        return source == "ec2.amazonaws.com" and name in _SECURITY_GROUP_CHANGES and bool(resource)
    if predicate == "related_finding":
        return bool(resource) and any(
            isinstance(finding, Mapping) and bool(finding.get("id"))
            for finding in record.get("findings", ())
        )
    if predicate == "logging_operation":
        return source == "cloudtrail.amazonaws.com" and name in _LOGGING_CHANGES
    if predicate == "privileged_activity":
        return record.get("identity") == "Root" or (
            source == "iam.amazonaws.com"
            and (name in _PRIVILEGED_ACTIONS or record.get("admin") is True)
        )
    if predicate == "repeated_denial":
        return bool(_text(record.get("actor"))) and _is_denial(record)
    if predicate == "distinct_regions":
        return bool(_text(record.get("actor")) and _text(record.get("region")))
    return False


def _row_id(record: Mapping[str, Any]) -> Any:
    return record.get("event_row_id", record.get("id"))


def _event_id(record: Mapping[str, Any]) -> Any:
    return record.get("event_id", record.get("eventId"))


def _event_time(record: Mapping[str, Any]) -> Any:
    return record.get("event_time", record.get("time"))


def _sort_key(record: Mapping[str, Any]) -> tuple[str, str, str]:
    return (
        _text(_event_time(record)),
        _text(_event_id(record)),
        str(_row_id(record) if _row_id(record) is not None else ""),
    )


def _deduplicate(
    records: Iterable[Mapping[str, Any]],
) -> tuple[list[Mapping[str, Any]], str | None, list[dict[str, Any]]]:
    """Deduplicate identical source rows; reject contradictory copies of one row."""
    unique: dict[Any, Mapping[str, Any]] = {}
    canonical: dict[Any, str] = {}
    conflicts: list[dict[str, Any]] = []
    for record in records:
        if not isinstance(record, Mapping):
            return [], "source_record_invalid", conflicts
        identifier = _row_id(record)
        if identifier is None:
            return [], "source_reference_missing", conflicts
        try:
            encoded = json.dumps(dict(record), sort_keys=True, separators=(",", ":"), default=str)
        except (TypeError, ValueError):
            return [], "source_record_invalid", conflicts
        if identifier in unique and encoded != canonical[identifier]:
            previous = unique[identifier]
            differing_fields = sorted(
                key
                for key in set(previous) | set(record)
                if previous.get(key) != record.get(key)
            )
            conflicts.append(
                {
                    "type": "conflicting_duplicate_source_records",
                    "event_row_id": identifier,
                    "source_references": [
                        _event_reference(previous),
                        _event_reference(record),
                    ],
                    "differing_fields": differing_fields,
                }
            )
            return [], "conflicting_duplicate_source_records", conflicts
        unique[identifier] = record
        canonical[identifier] = encoded
    return sorted(unique.values(), key=_sort_key), None, conflicts


def _incomplete_candidate(predicate: str, record: Mapping[str, Any]) -> bool:
    """True when a recognizable candidate event lacks fields needed to assess it."""
    source = _text(record.get("source"))
    name = _text(record.get("name"))
    if predicate in {"login_failure", "login_success"}:
        return (
            source == "signin.amazonaws.com"
            and name == "ConsoleLogin"
            and (
                record.get("login") not in {"Failure", "Success"}
                or not _has_actor_or_ip(record)
            )
        )
    if predicate == "identity_creation":
        return source == "iam.amazonaws.com" and name in {"CreateUser", "CreateRole"} and not _text(record.get("resource"))
    if predicate == "admin_policy_attachment":
        return source == "iam.amazonaws.com" and name in {"AttachUserPolicy", "AttachRolePolicy"} and (
            not _text(record.get("resource")) or not isinstance(record.get("admin"), bool)
        )
    if predicate == "issued_key_reference":
        return source == "iam.amazonaws.com" and name == "CreateAccessKey" and not _text(record.get("issuedCredential"))
    if predicate == "credential_denial":
        return bool(_text(record.get("credential"))) and not _text(record.get("error"))
    if predicate == "security_group_change":
        return source == "ec2.amazonaws.com" and name in _SECURITY_GROUP_CHANGES and not _text(record.get("resource"))
    if predicate == "repeated_denial":
        return _is_denial(record) and not _text(record.get("actor"))
    if predicate == "distinct_regions":
        return bool(_text(record.get("actor"))) and not _text(record.get("region"))
    return False


def _event_reference(record: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "event_row_id": _row_id(record),
        "event_id": _event_id(record),
        "event_time": _event_time(record),
    }


def _references(records: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    return [_event_reference(record) for record in sorted(records, key=_sort_key)]


def _finding_references(records: Iterable[Mapping[str, Any]]) -> list[dict[str, Any]]:
    result = []
    for record in sorted(records, key=_sort_key):
        for finding in record.get("findings", ()):
            if isinstance(finding, Mapping) and finding.get("id"):
                result.append(
                    {
                        **_event_reference(record),
                        "finding_id": finding["id"],
                        "severity": finding.get("severity"),
                    }
                )
    return result


def _requirement_result(
    requirement: Requirement,
    records: list[Mapping[str, Any]],
    *,
    subject: str | None,
) -> dict[str, Any]:
    matches = [record for record in records if _matches(requirement.predicate, record)]
    if requirement.predicate == "distinct_regions":
        if not subject:
            return {
                "id": requirement.id,
                "status": "unavailable",
                "description": requirement.description,
                "evidence_source": requirement.evidence_source,
                "required_fields": list(requirement.required_fields),
                "source_references": [],
                "unavailable_reasons": ["correlation_subject_not_provided"],
            }
        matches = [record for record in matches if record.get("actor") == subject]
        regions = {
            _text(record.get("region"))
            for record in matches
            if _text(record.get("region"))
        }
        matches = matches if len(regions) >= 2 else []
    if requirement.predicate == "high_finding":
        matches = [
            record
            for record in records
            if any(
                isinstance(finding, Mapping)
                and finding.get("id")
                and finding.get("severity") in {"High", "Critical"}
                for finding in record.get("findings", ())
            )
        ]

    if not matches and any(_incomplete_candidate(requirement.predicate, record) for record in records):
        return {
            "id": requirement.id,
            "status": "unavailable",
            "description": requirement.description,
            "evidence_source": requirement.evidence_source,
            "required_fields": list(requirement.required_fields),
            "source_references": [],
            "unavailable_reasons": ["relevant_evidence_fields_incomplete"],
        }

    if requirement.predicate == "historical_region_baseline":
        if requirement.not_applicable_if == "explicit_credential_denial" and any(
            _matches("credential_denial", record) for record in records
        ):
            return {
                "id": requirement.id,
                "status": "not_applicable",
                "description": requirement.description,
                "evidence_source": requirement.evidence_source,
                "required_fields": list(requirement.required_fields),
                "source_references": [],
                "unavailable_reasons": [],
                "not_applicable_reason": "explicit_credential_denial_is_an_alternative_anomaly_basis",
            }
        return {
            "id": requirement.id,
            "status": "unavailable",
            "description": requirement.description,
            "evidence_source": requirement.evidence_source,
            "required_fields": list(requirement.required_fields),
            "source_references": [],
            "unavailable_reasons": [requirement.unavailable_reason],
        }

    refs = _finding_references(matches) if requirement.predicate in {"related_finding", "high_finding"} else _references(matches)
    return {
        "id": requirement.id,
        "status": "observed" if matches else "not_observed",
        "description": requirement.description,
        "evidence_source": requirement.evidence_source,
        "required_fields": list(requirement.required_fields),
        "source_references": refs,
        "unavailable_reasons": [],
    }


def calculate(
    rule: str,
    records: Iterable[Mapping[str, Any]],
    *,
    complete: bool,
    subject: str | None = None,
    incomplete_reason: str | None = None,
) -> dict[str, Any]:
    """Calculate deterministic coverage from at most 500 persisted evidence rows.

    The caller must set ``complete`` only when its scoped query established that
    the supplied rows are the entire linked evidence set. Passing the 501-row
    sentinel or an incomplete query makes applicable requirements unavailable.
    """
    contract = CONTRACTS.get(rule)
    if contract is None:
        return {
            "contract_version": None,
            "assessment_status": "unsupported",
            "search_basis": "linked_correlation_evidence",
            "processing_limits": {
                "maximum_rows": MAX_ASSESSMENT_ROWS,
                "rows_received": 0,
                "truncated": False,
            },
            "coverage_counts": {
                "observed": 0,
                "not_observed": 0,
                "unavailable": 0,
                "not_applicable": 0,
                "assessed_applicable": 0,
                "satisfied_applicable": 0,
            },
            "requirements": [],
            "conflicts": [],
            "cross_event_assessment": cross_event_assessment(rule),
            "conflict_limitation": "Conflict checks were not assessed because this rule has no supported evidence contract.",
            "unavailable_reasons": ["unsupported_correlation_rule_contract"],
            "percentage": None,
        }

    # Consume only the configured cap plus one sentinel, even if a caller gives
    # the pure calculator a larger or lazy iterable.
    supplied = list(islice(iter(records), MAX_ASSESSMENT_ROWS + 1))
    sentinel = len(supplied) > MAX_ASSESSMENT_ROWS
    retained = supplied[:MAX_ASSESSMENT_ROWS]
    ordered, deduplication_error, conflicts = _deduplicate(retained)
    global_reason = (
        "assessment_processing_limit_reached"
        if sentinel
        else (incomplete_reason or "evidence_set_incomplete")
        if not complete
        else deduplication_error
    )

    if global_reason:
        requirements = [
            {
                "id": requirement.id,
                "status": "unavailable",
                "description": requirement.description,
                "evidence_source": requirement.evidence_source,
                "required_fields": list(requirement.required_fields),
                "source_references": [],
                "unavailable_reasons": [global_reason],
            }
            for requirement in contract.requirements
        ]
    else:
        requirements = [
            _requirement_result(requirement, ordered, subject=subject)
            for requirement in contract.requirements
        ]

    counts = {state: sum(item["status"] == state for item in requirements) for state in STATES}
    assessed_applicable = counts["observed"] + counts["not_observed"]
    satisfied_applicable = counts["observed"]
    any_unavailable = counts["unavailable"] > 0
    percentage = None
    if assessed_applicable and not any_unavailable:
        percentage = {
            "value": round(100 * satisfied_applicable / assessed_applicable, 1),
            "numerator": satisfied_applicable,
            "denominator": assessed_applicable,
            "method": "observed_applicable_requirements / assessed_applicable_requirements",
        }

    unavailable_reasons = sorted(
        {
            reason
            for item in requirements
            for reason in item.get("unavailable_reasons", ())
            if reason
        }
    )
    return {
        "contract_version": contract.version,
        "assessment_status": "partial" if any_unavailable else "complete",
        "search_basis": "linked_correlation_evidence",
        "processing_limits": {
            "maximum_rows": MAX_ASSESSMENT_ROWS,
            "rows_received": len(supplied),
            "rows_examined": len(ordered),
            "truncated": sentinel,
        },
        "coverage_counts": {
            **counts,
            "assessed_applicable": assessed_applicable,
            "satisfied_applicable": satisfied_applicable,
        },
        "requirements": requirements,
        "conflicts": conflicts,
        "cross_event_assessment": cross_event_assessment(rule),
        "conflict_limitation": (
            "Only contradictory copies of the same persisted row identity are detected. "
            "Cross-event semantic conflict checks are deferred because current normalized "
            "fields do not support a safe contradiction semantic."
        ),
        "unavailable_reasons": unavailable_reasons,
        "percentage": percentage,
    }
