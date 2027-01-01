# Phase 6.2 API integration report

## Continuation verification — 2026-12-31

The resumed workspace already contained the API, versioned contracts, backend tests, UI integration, and an earlier implementation report. Those changes were still uncommitted on `master`; the last commit remained `caad400`. The endpoint review confirmed authentication, integer path validation, active mode lookup, and account-scoped proof and finding queries. The existing tests covered all four states, unsupported rules, empty evidence, missing fields, access isolation, unauthorized access, and response compatibility.

This pass fixed a conflict reporting gap. Contradictory copies of one source row identity already made its assessment unavailable, but were not included in `conflicts`, and the UI did not display conflict records. The calculator now returns a conflict entry with the row reference and differing field names; the UI renders it and states that cross-event semantic checks remain unavailable. This is a defensive calculator condition: a normal database query returns one stored row per row identity, so it is not expected to arise from the current correlation detail endpoint.

Current verification from the repository root:

```text
.\.cw\Scripts\python.exe -m pytest -q backend/test_evidence_coverage.py backend/test_phase_four.py
45 passed, 2 existing deprecation warnings

.\.cw\Scripts\python.exe -m pytest -q backend
141 passed, 2 existing deprecation warnings

cd frontend; npm.cmd run build
Passed; existing large-chunk and module-level directive warnings

cd frontend; npm.cmd test -- evidence_coverage.spec.ts
3 passed
```

The Playwright coverage tests require the Vite dev server at `127.0.0.1:5173`; after starting it, all three coverage tests passed. The full backend suite was run after the conflict calculator change. The focused Playwright run was run after its fixture and conflict assertions were updated.

## Endpoint

Evidence coverage is integrated into the existing authenticated endpoint:

`GET /api/siem/correlations/{identifier}`

The route remains in `backend/phase4_api.py`. It resolves the correlation through the active `store.scope` and delegates to `correlation.details`. The details response adds `evidence_coverage`; the existing correlation, evidence, alerts, incident, event count, identity, and resource fields remain present.

Unknown correlation rule codes return the existing detail fields with a safe fallback display and an `unsupported` coverage assessment. They no longer require an entry in the in-code rule map to serialize details.

## Evidence selection and account isolation

`correlation.details` selects evidence by joining `correlation_evidence` to its correlation, event, and `event_dimensions` row. The database predicate requires:

- The selected correlation ID.
- The active mode scope on the correlation, event, and event projection.
- The account stored on the authorized correlation row on both the correlation and event projection.

No client-provided account identifier is used. Findings are selected only for event IDs returned by that scoped proof query; the existing findings query also applies the active mode scope. If linked associations do not all resolve inside the correlation's stored account and active scope, the response omits the out-of-partition rows and reports `account_scoped_evidence_mismatch` with unavailable requirement states.

The calculator receives the normalized persisted event fields, source row ID, original event ID/time, and findings linked to those selected event rows. The multi-region calculator receives `row.subject` from the authorized correlation record.

## Completeness and processing limits

The proof query retrieves at most 501 rows. The 501st row is a sentinel: if present, the calculator reports `assessment_processing_limit_reached`; it does not calculate complete coverage from the first 500 rows. Existing displayed `evidence` remains capped at 500.

The API also retrieves up to 501 linked findings for the displayed proof rows. A 501st finding marks coverage unavailable with `finding_processing_limit_reached`. This prevents finding-based requirements from being reported as not observed when the lookup itself was capped.

The response's assessment bounds use the correlation's stored first and last source event times and state `collection_completeness: "not_established"`. A complete assessment means the linked persisted evidence set was completely examined; it does not establish exhaustive AWS collection for that time range.

Other explicit unavailable reasons include:

- `source_reference_missing`
- `account_scoped_evidence_mismatch`
- `evidence_set_incomplete`
- `historical_region_baseline_not_persisted`
- `correlation_subject_not_provided`
- `relevant_evidence_fields_incomplete`
- `conflicting_duplicate_source_records`

`No recorded API error` is not interpreted as proof of successful execution. Database query exceptions continue to use the endpoint's normal error path; the integration does not turn an infrastructure failure into a coverage result.

## Response example

The endpoint adds an object with this shape (existing response fields are omitted here):

```json
{
  "evidence_coverage": {
    "contract_version": "correlation-evidence-v1",
    "assessment_status": "complete",
    "search_basis": "linked_correlation_evidence",
    "rule": "identity-grant",
    "assessment_bounds": {
      "first_event_time": "2026-12-30T10:00:00+00:00",
      "last_event_time": "2026-12-30T10:00:01+00:00",
      "search_basis": "linked_correlation_evidence",
      "mode_scope": "active_scope",
      "account_partition": "authorized_correlation_account",
      "collection_completeness": "not_established"
    },
    "processing_limits": {
      "maximum_rows": 500,
      "rows_received": 2,
      "rows_examined": 2,
      "truncated": false,
      "finding_rows_received": 0,
      "finding_rows_limit": 500,
      "findings_truncated": false
    },
    "coverage_counts": {
      "observed": 2,
      "not_observed": 0,
      "unavailable": 0,
      "not_applicable": 0,
      "assessed_applicable": 2,
      "satisfied_applicable": 2
    },
    "requirements": [
      {
        "id": "IG-IDENTITY-CREATION",
        "status": "observed",
        "source_references": [
          {
            "event_row_id": 101,
            "event_id": "ct-create-1",
            "event_time": "2026-12-30T10:00:00+00:00"
          }
        ],
        "unavailable_reasons": []
      },
      {
        "id": "IG-ADMIN-POLICY-ATTACHMENT",
        "status": "observed",
        "source_references": [
          {
            "event_row_id": 102,
            "event_id": "ct-attach-1",
            "event_time": "2026-12-30T10:00:01+00:00"
          }
        ],
        "unavailable_reasons": []
      }
    ],
    "conflicts": [],
    "conflict_limitation": "Only contradictory copies of the same persisted row identity are detected. Cross-event semantic conflict checks are deferred because current normalized fields do not support a safe contradiction semantic.",
    "unavailable_reasons": [],
    "percentage": {
      "value": 100.0,
      "numerator": 2,
      "denominator": 2,
      "method": "observed_applicable_requirements / assessed_applicable_requirements"
    }
  }
}
```

An empty `conflicts` list means no contradictory copies of a source row identity were detected by the calculator. Cross-event semantic conflict checks remain unavailable, and the limitation string is always present for supported contracts. Unsupported rules return an empty contract and no inferred coverage.

## Tests

Commands run from the repository root:

```text
.\.cw\Scripts\pytest.exe -q backend/test_evidence_coverage.py
27 passed

.\.cw\Scripts\pytest.exe -q backend/test_phase_four.py
18 passed

.\.cw\Scripts\pytest.exe -q backend/test_z_phase5.py
15 passed

.\.cw\Scripts\pytest.exe -q backend/test_app.py
68 passed

.\.cw\Scripts\pytest.exe -q backend/test_evidence_coverage.py backend/test_phase_four.py backend/test_z_phase5.py backend/test_app.py
128 passed

.\.cw\Scripts\pytest.exe -q backend/test_app.py backend/test_z_phase5.py backend/test_phase_four.py backend/test_evidence_coverage.py
128 passed
```

The Phase 4 integration tests cover supported and unsupported correlations, preservation of existing response fields, unauthenticated access, active-scope rejection, cross-account association filtering, authoritative multi-region subject handling, linked finding references, missing event references, and the 501-row sentinel. Existing Phase 4, AI grounding, and application suites pass in both combined module orders.

The test runs emit the existing Starlette/httpx and Authlib/httpx deprecation warnings. No migration or production correlation-rule change was needed.

## Known limitations and next work

- The response describes coverage of the fully selected linked proof set, not completeness of AWS collection.
- Historical expected-region baselines are not persisted, so their requirements remain unavailable.
- Cross-event semantic conflict checks are deferred because current normalized fields do not support safe contradiction semantics. Contradictory copies of a source row identity are surfaced as conflicts and make the assessment unavailable.
- Database retrieval exceptions remain endpoint errors rather than partial coverage results.
- The frontend displays detected duplicate-row conflicts and explains when cross-event semantic checks are unavailable.

## Frontend integration

### Files changed

- `frontend/src/siem.tsx` adds the Evidence Coverage section to the existing correlation detail article and renders the backend response without issuing another request. It also exposes detail loading and continues using the existing error notice for detail request failures.
- `frontend/src/style.css` adds responsive coverage count and requirement layouts, state colors, and visible borders that work with the existing dark and light themes.
- `frontend/evidence_coverage.spec.ts` adds Playwright coverage using mocked API responses for all four states, percentages, unavailable reasons, evidence links, legacy responses, loading, error handling, and the existing evidence timeline.

### API and screen behavior

The correlation list's existing detail action continues to call `GET /api/siem/correlations/{identifier}` once. The details page renders its `evidence_coverage` object alongside the existing evidence timeline. Older responses without that property show an explicit unavailable message while preserving all existing correlation fields and timeline behavior.

The section displays the contract version, assessment status, backend percentage only when the backend supplies a numeric value, the four backend counts, requirement IDs and descriptions, states, source event/finding references, and unavailable or not-applicable reasons. `not_observed` is described as no matching evidence in the linked correlation evidence set and explicitly does not establish that activity never happened. Conflict records display their type, source row, and differing fields; the limitation text identifies cross-event semantic checks as unavailable.

Coverage references with an event row ID link to the existing investigation route. State badges retain text labels as well as color, so color is not the only state cue. Loading uses a polite live status and request errors use the existing alert region.

### Frontend validation

Commands run from `frontend`:

```text
npm.cmd run build
Success: TypeScript check and Vite production build completed.

npm.cmd test -- evidence_coverage.spec.ts
3 passed

npm.cmd test
3 passed, 3 failed in the pre-existing dashboard.spec.ts tests.
```

The three new coverage tests pass in the full Playwright run too. The three existing dashboard tests stop at login setup because the required `LAB_PASS` environment variable is unset; their password field fill receives `undefined`. No dashboard assertions ran in those three cases. The Vite build reports its existing large-chunk and module-level `use client` directive warnings.

### Backend regression validation

Commands run from the repository root:

```text
.\.cw\Scripts\pytest.exe -q backend/test_evidence_coverage.py
27 passed

.\.cw\Scripts\pytest.exe -q backend/test_phase_four.py
18 passed

.\.cw\Scripts\pytest.exe -q backend/test_z_phase5.py
15 passed

.\.cw\Scripts\pytest.exe -q backend/test_app.py
68 passed

.\.cw\Scripts\pytest.exe -q backend/test_evidence_coverage.py backend/test_phase_four.py backend/test_z_phase5.py backend/test_app.py
128 passed

.\.cw\Scripts\pytest.exe -q backend/test_app.py backend/test_z_phase5.py backend/test_phase_four.py backend/test_evidence_coverage.py
128 passed
```

Each backend command emitted the existing Starlette/httpx and Authlib/httpx deprecation warnings. No backend files were changed during frontend integration.

### Remaining limitations

- Full existing Playwright dashboard regression validation needs `LAB_PASS` configured in the test environment. The new coverage-specific tests and frontend build pass without it.
- Cross-event semantic conflicts remain deferred, and historical expected-region baseline requirements remain unavailable because those baselines are not persisted.
- Coverage still describes the selected linked proof set, not exhaustive AWS collection.
