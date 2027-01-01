# Phase 6.3 Cross-Event Conflict Intelligence Architecture Review

## Decision

Do not enable semantic cross-event conflict detection for any current correlation rule. The existing stored event facts do not retain a typed, presence-aware property value that can be compared across events under a rule-specific contract. Guessing from operation names, a shared resource, or normalized booleans would create false conflict claims.

Phase 6.3 should make this state explicit in the API as `unassessed`, with a stable reason such as `no_safe_cross_event_contract`. Keep the existing defensive duplicate-row identity check separate: it detects contradictory copies of the same database row input to the pure calculator, not contradictions between two source events. A normal query over `events` returns each database row once.

## Existing data and provenance

`events` stores a database row ID and a JSON `data` object produced by `events.parse`. The parser requires a source event ID and timestamp, and normalizes selected facts such as event name/source, region, account alias, actor alias, resource alias, outcome, error code, credential aliases, login outcome, and a few booleans. It intentionally masks identity and credential values for live events.

`event_dimensions` projects indexed account, scope, time, event ID, actor, resource, source, name, and selected normalized fields. `correlation_evidence` links a correlation row to an event row and has a unique `(correlation, event)` constraint. Correlations carry scope, account, rule, subject, and first/last event times. These fields support trustworthy provenance and partitioning, but not a general property history.

Raw `requestParameters` and `responseElements` are not stored as comparable properties. For example, `events.parse` derives `admin`, `public`, and `disabled` with boolean expressions that yield `False` when the corresponding input is absent as well as when it is present and false. Those values are not presence-aware. Resource normalization selects one target string and discards the structured policy and security-group permission details needed to distinguish properties such as a particular policy ARN or ingress tuple.

## Conflict definition for any future supported contract

A semantic conflict may be emitted only when a versioned rule contract declares all comparison semantics and both records establish:

1. The same authorized account and rule-scoped correlation.
2. The same subject through an exact, documented subject key, not text similarity or a shared IP alone.
3. The same property through an exact, normalized property key.
4. Two present, type-compatible, canonical values that differ.
5. Valid source event timestamps inside the contract's comparison window.
6. Distinct provenance references to the source rows and source event IDs.

The conflict means only that two stored observations of the same declared property disagree within the declared window. It does not prove a real AWS configuration changed, which value is current, or that either event was unauthorized. CloudTrail operation intent and a missing response do not establish final state.

## Subject and property identity

Subjects must use an exact account-scoped key. Candidate forms could include an AWS resource ARN or a typed resource identifier, but only when the source event explicitly supplies it and the parser preserves its identity without ambiguity. Current `resource` is a single cleaned/masked display target selected from several unrelated request fields or the first resource reference. It is not a general canonical subject key.

Properties must be named by the contract and normalized by a typed parser that preserves field presence separately from value. The normalized representation must distinguish absent, malformed, and explicit false/null values. Compare exact values only after property-specific canonicalization. Do not compare whole JSON blobs, free text, event names, or values from different property types.

No current correlation contract provides both safe subject identity and presence-aware typed property values for a state comparison. Therefore no production rule is eligible for semantic conflict checks in this phase.

## Timestamp and window rules

Use source event timestamps only. Both timestamps must parse as timezone-aware instants; normalize them to UTC for comparison. Missing, invalid, or timezone-ambiguous values make the pair unassessed. A future rule contract must set a finite, positive maximum comparison interval. Events farther apart than that interval are not a conflict and must not be silently treated as a match. Do not use ingestion time, correlation first/last values as a substitute for per-event time, or arbitrary lookback defaults.

Current `events.time` is normalized by `events.parse`, but a contract still has to define why two observations inside a particular window are contradictory. No existing rule has such a definition.

## Provenance and account isolation

The current correlation-detail query is the only permitted input source for Phase 6.3. It selects linked events by correlation ID, active mode scope, and the authorized correlation's stored account, and selects findings only for those event IDs. A conflict response must retain both event-row IDs, source event IDs, and original source timestamps. It must not accept an account from the request or query neighboring events outside the selected correlation evidence set.

Any unresolved account/scope association mismatch, truncated evidence query, missing source ID, or missing timestamp makes semantic assessment unavailable. It must not become `not_conflicted`.

## False-positive prevention and ambiguous evidence

- Different subjects or properties are never compared.
- Equal canonical values are not a conflict.
- Missing evidence is not a conflict.
- A successful action after a failed action is not a contradiction by itself; it may be a normal retry or recovery.
- An authorize event followed by a revoke event is a sequence, not proof that two observations of final state conflict.
- A request event describes an operation, not necessarily the resulting configuration.
- A record with absent, malformed, redacted, or unsupported fields is unassessed.
- Unknown rules and rules without an explicit versioned conflict contract are unassessed.
- Duplicate evidence associations are constrained by the database uniqueness rule. Identical duplicate inputs to the pure calculator are deduplicated; contradictory copies of one database row ID make that calculation unavailable and are reported separately from cross-event conflicts.

## Performance

The current route already bounds coverage evidence at 500 rows plus a truncation sentinel. If future contracts become supportable, compare candidate rows in memory after one scoped query, group by typed subject/property keys, and avoid one query per pair or requirement. The maximum number of pairs must be bounded and surfaced as an unavailable condition if exceeded. No migration is justified for the current unassessed result.

## API and backward compatibility

Keep `GET /api/siem/correlations/{identifier}` and its existing fields. Add a backward-compatible structured cross-event assessment with `status: "unassessed"`, a stable reason, and zero evaluated pairs while no rule contract is active. Preserve the existing `conflicts` field for duplicate-row defensive records. Do not use an empty conflict array to imply a successful semantic check. Render the assessment status and reason in the existing SIEM coverage panel.

When a future reviewed contract is added, increment or version its comparison contract independently and include both event references, subject/property identifiers, canonical values safe for display, timestamps, and the rule-contract version. Never expose raw event payloads or unmasked credentials.

## Implementation boundary

This review finds no safe current rule/property pair for semantic conflict reporting. The smallest safe Phase 6.3 implementation is an explicit API/UI `unassessed` state, tests for its fail-closed behavior and preservation of Phase 6.2 duplicate-row reporting, and no event schema or database migration. A later phase can add presence-aware typed property extraction only after selecting a source operation and validating its CloudTrail request/response semantics.

## Phase 6.3 implementation and verification

The API now returns `cross_event_assessment` with assessment format version, status, reason, optional rule contract version, and evaluated-pair count. All current supported rules return `unassessed` with `no_safe_cross_event_contract`; unknown rules return `unsupported_correlation_rule_contract`. No current rule evaluates pairs. The existing `conflicts` array remains reserved for defensive contradictory copies of one source row ID.

The SIEM panel renders the cross-event status and reason separately from duplicate-row conflicts. No schema or migration changed.

Verification from the repository root:

```text
.\.cw\Scripts\python.exe -m pytest -q backend/test_evidence_coverage.py backend/test_phase_four.py
55 passed, 2 existing dependency deprecation warnings

.\.cw\Scripts\python.exe -m pytest -q backend
151 passed, 2 existing dependency deprecation warnings

cd frontend; npm.cmd run build
Passed; existing large-chunk and module-level directive warnings

cd frontend; npm.cmd test -- evidence_coverage.spec.ts
3 passed

git diff --check
Passed
```

The Playwright run used the local Vite dev server at `127.0.0.1:5173`. Tests intentionally assert that candidate contradictory values remain unassessed without a rule contract; they do not claim semantic conflicts were detected.
