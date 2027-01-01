import pytest

import evidence_coverage as coverage


def event(row_id, **facts):
    return {
        "event_row_id": row_id,
        "event_id": f"ct-{row_id}",
        "event_time": f"2026-12-30T10:{row_id:02d}:00+00:00",
        **facts,
    }


def requirement(result, identifier):
    return next(item for item in result["requirements"] if item["id"] == identifier)


def test_contracts_are_immutable_versioned_and_cover_all_eight_rules():
    assert set(coverage.CONTRACTS) == {
        "login-recovery",
        "identity-grant",
        "key-activity",
        "group-alert",
        "logging-privilege",
        "repeated-denial",
        "multi-region",
        "resource-alerts",
    }
    all_ids = []
    for code, contract in coverage.CONTRACTS.items():
        assert contract.rule == code
        assert contract.version == "correlation-evidence-v1"
        assert isinstance(contract.requirements, tuple)
        assert all(isinstance(item.required_fields, tuple) for item in contract.requirements)
        all_ids.extend(item.id for item in contract.requirements)
    assert len(all_ids) == len(set(all_ids))
    with pytest.raises(TypeError):
        coverage.CONTRACTS["new-rule"] = coverage.CONTRACTS["login-recovery"]


def test_observed_not_observed_unavailable_and_not_applicable_states():
    login = coverage.calculate(
        "login-recovery",
        [event(1, source="signin.amazonaws.com", name="ConsoleLogin", login="Failure", actor="a")],
        complete=True,
    )
    assert requirement(login, "LR-FAILURES")["status"] == "observed"
    assert requirement(login, "LR-LOGIN-RESULT")["status"] == "not_observed"

    key = coverage.calculate(
        "key-activity",
        [event(2, credential="masked-key", error="AccessDenied")],
        complete=True,
    )
    assert requirement(key, "KA-EXPLICIT-DENIAL")["status"] == "observed"
    assert requirement(key, "KA-UNEXPECTED-REGION")["status"] == "not_applicable"

    regions = coverage.calculate(
        "multi-region",
        [event(3, actor="a", region="ap-south-1")],
        complete=True,
        subject="a",
    )
    assert requirement(regions, "MR-DISTINCT-REGIONS")["status"] == "not_observed"
    baseline = requirement(regions, "MR-EXPECTED-REGION-BASELINE")
    assert baseline["status"] == "unavailable"
    assert baseline["unavailable_reasons"] == ["historical_region_baseline_not_persisted"]


@pytest.mark.parametrize(
    "code,records",
    [
        ("login-recovery", [event(1, source="signin.amazonaws.com", name="ConsoleLogin", login="Failure", actor="a"), event(2, source="signin.amazonaws.com", name="ConsoleLogin", login="Success", actor="a")]),
        ("identity-grant", [event(3, source="iam.amazonaws.com", name="CreateUser", resource="u"), event(4, source="iam.amazonaws.com", name="AttachUserPolicy", resource="u", admin=True)]),
        ("key-activity", [event(5, source="iam.amazonaws.com", name="CreateAccessKey", issuedCredential="masked"), event(6, credential="masked", error="AccessDenied")]),
        ("group-alert", [event(7, source="ec2.amazonaws.com", name="CreateSecurityGroup", resource="sg-1"), event(8, resource="sg-1", findings=[{"id": 20, "severity": "High"}])]),
        ("logging-privilege", [event(9, source="cloudtrail.amazonaws.com", name="StopLogging"), event(10, source="iam.amazonaws.com", name="CreateAccessKey")]),
        ("repeated-denial", [event(11, actor="a", error="AccessDenied")]),
        ("multi-region", [event(12, actor="a", region="ap-south-1"), event(13, actor="a", region="us-east-1")]),
        ("resource-alerts", [event(14, resource="r", findings=[{"id": 21, "severity": "Critical"}])]),
    ],
)
def test_each_supported_contract_can_observe_its_persisted_evidence(code, records):
    result = coverage.calculate(
        code,
        records,
        complete=True,
        subject="a" if code == "multi-region" else None,
    )
    observed = [item for item in result["requirements"] if item["status"] == "observed"]
    assert observed, code
    assert result["contract_version"] == coverage.CONTRACT_VERSION
    assert result["conflicts"] == []


def test_unsupported_contract_is_explicit_and_has_no_percentage():
    result = coverage.calculate("future-rule", [], complete=True)
    assert result["assessment_status"] == "unsupported"
    assert result["contract_version"] is None
    assert result["requirements"] == []
    assert result["percentage"] is None
    assert result["conflict_limitation"] == (
        "Conflict checks were not assessed because this rule has no supported evidence contract."
    )
    assert result["cross_event_assessment"] == {
        "version": "cross-event-v1",
        "status": "unassessed",
        "reason": "unsupported_correlation_rule_contract",
        "contract_version": None,
        "evaluated_pairs": 0,
    }
    assert result["unavailable_reasons"] == ["unsupported_correlation_rule_contract"]


@pytest.mark.parametrize(
    "records",
    [
        [
            event(1, subject="user/a", property="policy", value="allow"),
            event(2, subject="user/a", property="policy", value="deny"),
        ],
        [
            event(1, subject="user/a", property="policy", value="allow"),
            event(2, subject="user/b", property="policy", value="deny"),
        ],
        [
            event(1, subject="user/a", property="policy", value="allow"),
            event(2, subject="user/a", property="trust", value="deny"),
        ],
        [
            event(1, subject="user/a", property="policy", value="allow"),
            event(2, subject="user/a", property="policy", value="allow"),
        ],
        [event(1, property="policy", value="allow")],
        [event(1, subject="user/a", value="allow")],
        [{"event_row_id": 1, "event_id": "ct-1", "subject": "user/a", "property": "policy", "value": "allow"}],
        [
            event(1, subject="user/a", property="policy", value="allow", event_time="2026-12-30T10:00:00+00:00"),
            event(2, subject="user/a", property="policy", value="deny", event_time="2026-12-30T12:00:00+00:00"),
        ],
        [
            event(1, subject="user/a", property="policy", value={"allow": True}),
            event(2, subject="user/a", property="policy", value="deny"),
        ],
    ],
)
def test_cross_event_comparisons_without_rule_contract_are_unassessed(records):
    result = coverage.calculate("identity-grant", records, complete=True)
    assert result["cross_event_assessment"] == {
        "version": "cross-event-v1",
        "status": "unassessed",
        "reason": "no_safe_cross_event_contract",
        "contract_version": None,
        "evaluated_pairs": 0,
    }
    assert result["conflicts"] == []


def test_cross_event_unassessed_result_is_deterministic():
    records = [
        event(8, subject="user/a", property="policy", value="allow"),
        event(3, subject="user/a", property="policy", value="deny"),
    ]
    forward = coverage.calculate("identity-grant", records, complete=True)
    reverse = coverage.calculate("identity-grant", list(reversed(records)), complete=True)
    assert forward["cross_event_assessment"] == reverse["cross_event_assessment"]


def test_missing_and_unknown_fields_do_not_match_requirements():
    result = coverage.calculate(
        "login-recovery",
        [
            event(1, source="signin.amazonaws.com", name="ConsoleLogin", login=None, actor="a"),
            event(2, source="signin.amazonaws.com", name="ConsoleLogin", login="Unknown", actor="a"),
            event(3, source="signin.amazonaws.com", name="ConsoleLogin", login="Success", actor="a", outcome="Unknown outcome"),
        ],
        complete=True,
    )
    assert requirement(result, "LR-FAILURES")["status"] == "unavailable"
    assert requirement(result, "LR-FAILURES")["unavailable_reasons"] == ["relevant_evidence_fields_incomplete"]
    # A valid explicit Success event is sufficient for the success requirement;
    # unrelated/unknown outcome text must not invalidate it.
    assert requirement(result, "LR-LOGIN-RESULT")["status"] == "observed"


def test_duplicate_rows_are_counted_once_and_references_are_stable():
    first = event(4, source="signin.amazonaws.com", name="ConsoleLogin", login="Failure", actor="a")
    duplicate = dict(first)
    result = coverage.calculate("login-recovery", [first, duplicate], complete=True)
    item = requirement(result, "LR-FAILURES")
    assert len(item["source_references"]) == 1
    assert item["source_references"][0] == {
        "event_row_id": 4,
        "event_id": "ct-4",
        "event_time": "2026-12-30T10:04:00+00:00",
    }
    assert result["processing_limits"]["rows_examined"] == 1


def test_requirement_and_source_reference_order_is_deterministic():
    records = [
        event(9, source="signin.amazonaws.com", name="ConsoleLogin", login="Failure", actor="a"),
        event(2, source="signin.amazonaws.com", name="ConsoleLogin", login="Failure", actor="a"),
        event(5, source="signin.amazonaws.com", name="ConsoleLogin", login="Failure", actor="a"),
    ]
    forward = coverage.calculate("login-recovery", records, complete=True)
    reverse = coverage.calculate("login-recovery", list(reversed(records)), complete=True)
    assert [item["id"] for item in forward["requirements"]] == ["LR-FAILURES", "LR-LOGIN-RESULT"]
    assert forward == reverse
    refs = requirement(forward, "LR-FAILURES")["source_references"]
    assert [ref["event_row_id"] for ref in refs] == [2, 5, 9]


def test_percentage_uses_applicable_assessed_requirements_and_excludes_not_applicable():
    result = coverage.calculate(
        "key-activity",
        [
            event(1, source="iam.amazonaws.com", name="CreateAccessKey", issuedCredential="masked"),
            event(2, credential="masked", error="AccessDenied"),
        ],
        complete=True,
    )
    assert result["coverage_counts"] == {
        "observed": 3,
        "not_observed": 0,
        "unavailable": 0,
        "not_applicable": 1,
        "assessed_applicable": 3,
        "satisfied_applicable": 3,
    }
    assert result["percentage"] == {
        "value": 100.0,
        "numerator": 3,
        "denominator": 3,
        "method": "observed_applicable_requirements / assessed_applicable_requirements",
    }


def test_percentage_is_suppressed_when_applicable_requirement_is_unavailable():
    result = coverage.calculate(
        "multi-region",
        [event(1, actor="a", region="ap-south-1"), event(2, actor="a", region="us-east-1")],
        complete=True,
        subject="a",
    )
    assert result["percentage"] is None
    assert result["assessment_status"] == "partial"


def test_empty_evidence_is_not_observed_within_complete_linked_set():
    result = coverage.calculate("login-recovery", [], complete=True)
    assert [item["status"] for item in result["requirements"]] == ["not_observed", "not_observed"]
    assert result["percentage"]["value"] == 0.0
    assert result["percentage"]["denominator"] == 2
    assert result["assessment_status"] == "complete"


def test_processing_limit_uses_501st_row_as_sentinel_and_suppresses_percentage():
    records = [event(i, source="signin.amazonaws.com", name="ConsoleLogin", login="Failure", actor="a") for i in range(501)]
    result = coverage.calculate("login-recovery", records, complete=True)
    assert result["processing_limits"] == {
        "maximum_rows": 500,
        "rows_received": 501,
        "rows_examined": 500,
        "truncated": True,
    }
    assert result["assessment_status"] == "partial"
    assert {item["status"] for item in result["requirements"]} == {"unavailable"}
    assert result["unavailable_reasons"] == ["assessment_processing_limit_reached"]
    assert result["percentage"] is None


def test_calculator_consumes_no_more_than_the_501_row_sentinel():
    consumed = []

    def rows():
        for index in range(1000):
            consumed.append(index)
            yield event(index, source="signin.amazonaws.com", name="ConsoleLogin", login="Failure", actor="a")

    result = coverage.calculate("login-recovery", rows(), complete=True)
    assert len(consumed) == 501
    assert result["processing_limits"]["rows_received"] == 501
    assert result["processing_limits"]["truncated"] is True


def test_incomplete_search_and_unaddressable_source_are_unavailable():
    incomplete = coverage.calculate("login-recovery", [], complete=False)
    assert {item["status"] for item in incomplete["requirements"]} == {"unavailable"}
    assert incomplete["unavailable_reasons"] == ["evidence_set_incomplete"]

    unaddressable = coverage.calculate(
        "login-recovery",
        [{"source": "signin.amazonaws.com", "name": "ConsoleLogin", "login": "Failure", "actor": "a"}],
        complete=True,
    )
    assert {item["status"] for item in unaddressable["requirements"]} == {"unavailable"}
    assert unaddressable["unavailable_reasons"] == ["source_reference_missing"]


def test_caller_can_report_a_specific_incomplete_search_reason():
    result = coverage.calculate(
        "login-recovery",
        [],
        complete=False,
        incomplete_reason="account_scoped_evidence_mismatch",
    )
    assert result["unavailable_reasons"] == ["account_scoped_evidence_mismatch"]
    assert {item["status"] for item in result["requirements"]} == {"unavailable"}


def test_no_recorded_api_error_never_becomes_success_evidence():
    result = coverage.calculate(
        "identity-grant",
        [
            event(
                1,
                source="iam.amazonaws.com",
                name="CreateUser",
                resource="user-a",
                outcome="No recorded API error",
            )
        ],
        complete=True,
    )
    item = requirement(result, "IG-IDENTITY-CREATION")
    assert item["status"] == "observed"
    assert "success" not in item["description"].lower()
    assert "outcome" not in item["required_fields"]
    assert requirement(result, "IG-ADMIN-POLICY-ATTACHMENT")["status"] == "not_observed"

    login = coverage.calculate(
        "login-recovery",
        [event(2, source="signin.amazonaws.com", name="ConsoleLogin", login="Success", actor="a", outcome="Unknown outcome")],
        complete=True,
    )
    assert requirement(login, "LR-LOGIN-RESULT")["status"] == "observed"


def test_conflicting_duplicate_row_ids_make_assessment_unavailable():
    first = event(30, source="signin.amazonaws.com", name="ConsoleLogin", login="Failure", actor="a")
    conflicting = event(30, source="signin.amazonaws.com", name="ConsoleLogin", login="Success", actor="a")
    result = coverage.calculate("login-recovery", [first, conflicting], complete=True)
    assert result["assessment_status"] == "partial"
    assert result["unavailable_reasons"] == ["conflicting_duplicate_source_records"]
    assert {item["status"] for item in result["requirements"]} == {"unavailable"}
    assert result["percentage"] is None
    assert result["conflicts"] == [
        {
            "type": "conflicting_duplicate_source_records",
            "event_row_id": 30,
            "source_references": [
                {
                    "event_row_id": 30,
                    "event_id": "ct-30",
                    "event_time": "2026-12-30T10:30:00+00:00",
                },
                {
                    "event_row_id": 30,
                    "event_id": "ct-30",
                    "event_time": "2026-12-30T10:30:00+00:00",
                },
            ],
            "differing_fields": ["login"],
        }
    ]


def test_identical_duplicate_rows_remain_deduplicated():
    first = event(31, source="signin.amazonaws.com", name="ConsoleLogin", login="Failure", actor="a")
    result = coverage.calculate("login-recovery", [first, dict(first)], complete=True)
    assert requirement(result, "LR-FAILURES")["status"] == "observed"
    assert result["processing_limits"]["rows_examined"] == 1


def test_multi_region_requires_authoritative_subject_even_with_one_actor():
    result = coverage.calculate(
        "multi-region",
        [event(40, actor="a", region="ap-south-1"), event(41, actor="a", region="us-east-1")],
        complete=True,
    )
    item = requirement(result, "MR-DISTINCT-REGIONS")
    assert item["status"] == "unavailable"
    assert item["unavailable_reasons"] == ["correlation_subject_not_provided"]


def test_relevant_candidate_with_missing_fields_is_unavailable_not_not_observed():
    result = coverage.calculate(
        "identity-grant",
        [event(50, source="iam.amazonaws.com", name="CreateUser")],
        complete=True,
    )
    item = requirement(result, "IG-IDENTITY-CREATION")
    assert item["status"] == "unavailable"
    assert item["unavailable_reasons"] == ["relevant_evidence_fields_incomplete"]


def test_missing_denial_error_on_credential_event_is_unavailable():
    result = coverage.calculate("key-activity", [event(51, credential="masked-key")], complete=True)
    item = requirement(result, "KA-EXPLICIT-DENIAL")
    assert item["status"] == "unavailable"
    assert item["unavailable_reasons"] == ["relevant_evidence_fields_incomplete"]
