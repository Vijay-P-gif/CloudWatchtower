# Phase 6.1 architecture review

## Executive summary

CloudWatchtower already has the main evidence paths needed to build evidence coverage intelligence. Normalized CloudTrail records are stored as event rows and projected into an indexed, account-aware `event_dimensions` table. Detection findings attach to events. Correlation evidence is persisted through a unique association table. Late arrivals re-run correlation over bounded event-time neighborhoods. Analysts can review paginated timelines and correlations, and the local AI workflow receives a bounded, redacted snapshot with fixed evidence references.

The principal gap is an explicit, deterministic account of what evidence a detector or correlation expected, what it observed, what it could not establish, and why. Existing correlation details count linked events, and AI snapshots report some record-count limits. Neither is a field-aware coverage model. The ATT&CK page called coverage currently reports rule-to-technique mappings, which is a different measure.

Recommended Phase 6.1 starts with a versioned evidence contract for selected correlation rules and their proof events. Compute coverage from evidence already persisted or from a bounded, account-scoped query. Keep observed, missing, unavailable and not-applicable states separate. Add contradiction indicators only where two typed observations describe the same subject and time-relevant property. Continue to use source event IDs and original event timestamps. A new migration is not justified until the required metadata or a measured query plan proves that current rows and indexes cannot support the first release.

## Existing architecture overview

The FastAPI application in `backend/main.py` mounts detection, monitoring, and Phase 4 SIEM routes. `backend/store.py` owns the SQLAlchemy engine, configured demo/live scope, record helpers, and ingestion transaction logic. `backend/schema.py` defines the shared SQLAlchemy Core tables. Alembic revisions are held in `backend/versions/initial.py`, `monitoring.py`, `phase_three.py`, and `phase_four.py`.

Normalized CloudTrail data enters through `backend/collector.py`. `fetch_pages` parses bounded AWS responses, checks pagination progress, and returns skipped-record information. `sync` takes a mode-level write lock, fetches outside the database write transaction, then calls store ingestion and updates collection cursor/checkpoint state transactionally. `backend/events.py::parse` normalizes event identity and event time, source, region, recipient account, actor, IP, resource, outcome, and selected security properties. Sensitive values are pseudonymized with `mask` for live events. `eventId` is the source reference, `time` is the normalized source event time, and `ist` is a display rendering of that instant.

On event insertion, `backend/store.py::ingest` deduplicates on scope plus account, region, and CloudTrail event ID. It reads the affected time neighborhood, runs detection, and then invokes `correlation.process` before the surrounding caller transaction commits. Finding identity is unique by event and rule. The source event is not updated to represent a later assessment.

## Relevant source files and responsibilities

| File | Current responsibility and Phase 6.1 relevance |
|---|---|
| `backend/events.py` | Parses AWS response and embedded CloudTrail payloads, normalizes timestamps and security fields, and provides deterministic event matching. Candidate source for field availability and parse-quality metadata. |
| `backend/collector.py` | Bounded CloudTrail paging, retry, resume, collection cursors, regional checkpoint status, and transactional completion. Collection status can distinguish an actual absence from incomplete/unavailable collection. |
| `backend/store.py` | Mode-scoped SQLAlchemy engine, account/event deduplication, detection, ingestion neighborhood, and transaction-coupled correlation processing. |
| `backend/schema.py` | SQLAlchemy Core definitions for events, projections, findings, correlations, correlation evidence, audit and cursor tables. |
| `backend/versions/phase_three.py` | Creates and maintains the event projection and its scope/time indexes. |
| `backend/versions/phase_four.py` | Adds account-aware projection columns, security indexes, correlation tables, unique evidence association, and correlation lookup indexes. |
| `backend/correlation.py` | Rule definitions, event classification, bounded replay evaluation, idempotent evidence association, status and detail serialization, and incident linking. |
| `backend/security_search.py` | Validated event filters, deterministic keyset pagination, bounded query construction, and sanitized event serialization. |
| `backend/phase4_api.py` | Authenticated search, replay, correlation detail and state routes, account-safe timelines, notes, exports, and rule-to-ATT&CK coverage. |
| `backend/audit_log.py` | Signed append-only audit entries and chain verification. Mutating evidence or rule-review operations should follow the existing API audit conventions. |
| `backend/ai_evidence.py` | Scope/account partitioning, linked-evidence selection, fixed `E#` references, safe observations, and explicit `Snapshot.limited`. |
| `backend/ai_advice.py` | Constrained advisory output, fixed factual wording, linked citation validation, and explicit limitation rendering. |
| `backend/ai_api.py` | Authenticated asynchronous advisory lifecycle, queue/resource limits, ownership checks, and audit of request/result/feedback. |
| `frontend/src/siem.tsx` | Evidence timeline, correlation list/detail, replay controls, search, and existing ATT&CK rule coverage page. Correlation detail is the best first home for correlation evidence status. |
| `frontend/src/ai.tsx` | Renders evidence references, cited facts, missing-information text, and limitations. Can show backend-supplied coverage and conflicts without asking the model to calculate them. |
| `frontend/src/main.tsx` | Record drawers for finding/incident workflows and navigation. A compact alert coverage summary can link to the existing timeline. |
| `backend/test_phase_four.py` | Correlation ordering, replay, deduplication, account isolation, API timeline, correlation details and audit checkpoints. |
| `backend/test_app.py` | Ingestion, durable collection and late evidence, event parsing, scope, pagination, auth, roles and audit integrity. |
| `backend/test_z_phase5.py` | AI evidence partitioning, redaction, fixed citation validation, API ownership, cancellation, queue limits, timeout, unavailable and feedback. |
| `backend/test_z_phase51.py` | Performance aggregation parity and isolation, benchmark boundaries and Windows resource measurement. |
| `scripts/benchmark_dashboard.py` | Isolated synthetic PostgreSQL/SQLite dashboard and indexed search workload, query timing and target checks. |

## Existing evidence lifecycle

1. `events.parse` requires a usable CloudTrail event ID and event timestamp. It normalizes available fields. It currently represents a missing actor, resource, IP, outcome context or other field with `None`, while an event with a name and source but no API error is represented as having no recorded API error. This phrase does not prove that the event was benign.
2. `store.ingest` inserts the normalized event once for the account/region/source ID identity and evaluates nearby events against the current detection rules. It stores findings with event, rule, status and JSON details. `event_dimensions` is maintained by database triggers from the event row.
3. `correlation.process` selects changed events by mode and account, groups the changed IDs by account, and evaluates event-time neighborhoods bounded by enabled rule windows. `evaluate` orders by projected time then event-row ID and streams rows with `yield_per=200`.
4. `correlation.persist` merges overlapping correlation intervals for a mode, account, rule and subject. It inserts only new `(correlation, event)` pairs. The unique constraint in `schema.py` protects against duplicate evidence associations.
5. `correlation.details` joins evidence associations back to source events in event-time order. It returns at most 500 events and separately computes total `event_count`. Thus callers can tell that the displayed list is truncated, though the response does not currently label the limit as a coverage status or identify missing field types.
6. The SIEM timeline derives a bounded time range and page from the selected seed event and pivots on account-local actor, resource, or IP. Event search signs cursor context and returns next-page state. Finding, incident, and notes are fetched for the selected page using mode-scoped query helpers.
7. `ai_evidence.load` first authorizes the target finding/incident in the requested scope. It selects the trigger, exact linked proof, and incident-linked correlation evidence, constrained to the anchor event's account. For an unknown anchor account it limits evidence to the anchor event. It fetches at most `maximum + 1` rows to set `Snapshot.limited`. `observation` maps allowed fields into safe, fixed-vocabulary evidence records with stable `E#` labels within that snapshot.
8. The AI schema limits possible references to those supplied records. `ai_advice.validate` requires observed facts and supporting evidence IDs to agree and rejects unknown IDs. `render` constructs factual wording from the validated observations and adds a limit when the snapshot is truncated or contains only the trigger. The model selects permitted advice codes. It does not author raw fact text.

Stored event time is retained in `events.time`, projected as `event_dimensions.time`, copied into `correlations.first/last`, and present in safe evidence serialization. Collection time is not independently retained for each event. Collection jobs and checkpoints carry operational time/state, but they cannot establish an individual event's first-seen time without a source-specific record. Do not infer collection time from a later query or current clock.

## Existing correlation and replay behavior

Event ingestion already re-evaluates nearby events when an event is late. `store.ingest` sorts new records by event time and scans only the event window needed for the current detection window. The correlation engine receives changed inserted/detected IDs. `correlation.process` then finds their account/time and expands evaluation by the maximum enabled correlation window. Large gaps split work, and query results are streamed. Correlation evidence is accumulated idempotently.

Administrators can also invoke `POST /api/siem/correlations/replay`. The strict `Replay` model bounds `hours` from 1 through 2160 and can cap results with `after` and `until`. The handler limits selected event IDs, scopes the query to the active mode, requires account identifiers, and calls the same `correlation.process` implementation. This is an interactive bounded replay, not a durable resumable job with a stored replay checkpoint. Inserting replay-discovered evidence retains a correlation's existing analyst disposition. Existing findings are not recalculated by this endpoint.

Correlation status changes and case linking use the existing audit helper. The correlation-to-case association has a unique correlation constraint, and tests cover account isolation, deduplication, late arrival, replay and idempotent case linking. Contradictory observations are not currently classified into a typed conflict record. Raw event outcomes and event order remain available for analysts to compare.

## Database and transaction analysis

The storage model is SQLAlchemy Core, shared by SQLite and PostgreSQL. Events are append-oriented, unique by `(scope, key)`, and have a narrow trigger-maintained `event_dimensions` projection. Phase 4 adds event search indexes including `(scope, account, identity|ip|resource, time, id)`, general scoped time indexes, and correlation indexes including scoped latest-event and scope/account/rule/subject time matching. `correlation_evidence` has foreign keys and a unique constraint on correlation/event.

Ingestion, finding creation, correlation processing, evidence association, and cursor advancement share caller-managed database transactions. Route dependencies similarly keep replay, evidence change, state changes and audit writes within the request transaction. The database is not intended to use a second persistence channel for evidence summaries. This is the strongest starting point for deterministic coverage calculation.

Potential database changes depend on the coverage definition:

- If coverage is derived from rule metadata plus the bounded evidence rows already loaded, no schema change is needed.
- If stable field-presence flags can be reconstructed cheaply from each normalized event, the existing projection already holds relevant fields. First measure the aggregate against the 100,000-event benchmark and current composite indexes.
- If exact first-seen time is a product requirement, it requires a documented definition and likely a new immutable observation timestamp. Do not repurpose event time, collection job time, or ingestion checkpoint time.
- If expensive coverage calculations need caching, define invalidation when evidence is appended, rule settings change, or replay extends evidence. Prefer no cache or a request-local calculation until measurement shows the need.
- If replay requires durable continuation, a new replay-job table/lease could reuse the export-job lifecycle patterns. Do not add it for bounded synchronous replay without a demonstrated operational need.

The multi-column event projection and foreign keys are portable through SQLAlchemy/Alembic. Any new query should be tested on SQLite and PostgreSQL, particularly null account behavior, JSON predicates, grouped counts, and text-to-time normalization. Canonical indexed UTC timestamps are comparable when timezone-aware ISO values are consistently serialized. Use timestamp plus stable event ID ordering for deterministic pages and replay.

## Account isolation and audit analysis

`store.scope` separates demo and live mode. Event queries constrain `event_dimensions.scope`, and correlation queries additionally constrain `correlations.scope` and `correlations.account`. Correlation evidence association stores the correlation and event foreign keys, while account isolation is enforced by the parent correlation and scoped event-selection queries rather than a duplicated account column on the association. Existing tests build same-identifier events in separate accounts and assert that correlation proof and AI snapshots do not cross the boundary.

Coverage must derive its anchor's mode and account from an authorized finding/correlation query, never accept arbitrary account IDs as sufficient authorization, and reapply scope/account constraints to every joined source. Unknown-account evidence must stay restricted to the current anchor unless an explicit, reviewed identity policy safely resolves the partition. Do not combine same-named identities from different AWS accounts.

Read-only evidence calculation need not add audit noise. If analysts change rule requirements, acknowledge conflicts, mark evidence reviewed, or start replay, preserve role checks and use `phase4_api.log`/the signed audit chain. Coverage calculation should report the ruleset version or definition version so the same evidence can be reinterpreted reproducibly after a rule update.

## Frontend integration opportunities

There are two existing meanings of coverage. `GET /api/siem/coverage` returns ATT&CK technique mapping coverage by detection/correlation rule. `GET /api/posture/latest` reports the proportion of AWS checks whose result is known (Pass or Fail) versus Unknown. Neither means that an individual alert's investigative evidence is complete. New UI terminology should state “evidence coverage” and define its basis so analysts do not conflate these concepts.

`Correlations` in `frontend/src/siem.tsx` already loads detail and shows “N of M related events” plus a paginated `Evidence` timeline. Add a compact backend-computed status and an expandable evidence checklist beside this summary. Show the definition version, expected item, observed source IDs, and one of the explicit states. A detail API extension may suffice.

For detection findings, `frontend/src/main.tsx` opens the finding drawer and already links to the investigation timeline and evidence. A compact evidence-coverage panel belongs in that drawer only if the backend has a defensible rule-specific expectation. Avoid calculating completeness from whatever records happen to be visible on the current browser page. The existing global ATT&CK coverage page can retain its present meaning.

Follow existing `ErrorNotice`, loading, empty and pagination patterns. A coverage endpoint should make the unavailable/limited state explicit, keep server limits visible, and preserve existing finding/correlation response fields so current consumers continue to work.

## AI explanation integration

The current explanation boundary is strong: `ai_evidence.load` constructs the authorized evidence snapshot and `ai_advice.render` renders validated facts from that snapshot. Extend that boundary by adding a deterministic backend-computed evidence summary and typed conflicts to `Snapshot`, after selecting evidence and before constructing the model envelope. Pass compact statuses and their source `E#` references as structured input. The backend must validate any references selected by the model against the snapshot, as it does now.

Keep missing evidence descriptions factual, for example “the selected CloudTrail records do not include a source IP.” Do not turn that into “no source IP was used.” Render contradictory outcomes as two separate observed facts with both references and timestamps. If collection or query limits prevent assessment, use an unavailable/limited state rather than saying evidence is missing. Add deterministic backend text and UI rendering for these states. AI can select a relevant question or permitted next step, but it must not invent a cause, reconcile a conflict without evidence, or manufacture absent records.

The existing “What evidence is missing?” question is a selection among allowed advice codes, not a completeness calculation. It can be grounded in a new deterministic summary without making the model responsible for defining expected evidence.

## Reusable components

- `events.parse`, `events.mask`, and `events.clean` for stable normalized values and live-identifier pseudonymization.
- `event_dimensions` for selective, indexed reads and event-time ordering.
- `store.ingest`, `correlation.process`, `correlation.evaluate`, and `correlation.persist` for transaction-coupled replay, bounded windows and idempotent proof associations.
- `correlation.details`, `safe_event`, and query helpers for safe source-linked correlation details.
- `security_search.SearchRequest`, keyset cursor construction, and `phase4_api.timeline` for bounded event pages.
- `ai_evidence.partition`, `proof_filter`, `load`, `observation`, `Snapshot.limited`, and `ai_advice.render` for account-scoped grounding and explicit limits.
- `phase4_api.Strict`, auth dependencies, role checks, `store.lock_scope`, and signed audit helper for safe APIs and mutations.
- `export_jobs` patterns if a durable long-running replay is later required.
- Existing SQLite/PostgreSQL fixture and benchmark harnesses.

## Missing capabilities and design gaps

1. **No canonical expected-evidence definition.** Correlation rule metadata has a human-readable name, threshold, window, severity, explanation and investigative recommendation. It does not declare required evidence kinds or fields. Detection rules similarly do not declare an evidence contract.
2. **No field-level completeness model.** Parsed optional fields are often `None`; currently the system does not persist why they are absent (source omission, parser limitation, collection gap, truncation, or not applicable).
3. **No per-event first-seen time.** Stored source event time is available, but delay between event and collection is not measured per event.
4. **No collection coverage join for every investigative query.** Regional jobs/checkpoints indicate collection operation and cursors, but their bounds do not directly state whether the evidence range for a specific alert was fully traversed. `ai_evidence.Snapshot.limited` means the selected snapshot hit its row or alert budget, not that AWS collection was complete.
5. **No typed contradiction model.** UI presents ordered events and current correlation proof, leaving comparison to the analyst.
6. **A 500-event detail display cap.** `correlation.details` returns a total count and first page-like list but no cursor for that proof list. Existing timeline can page event history, but it is not the same thing as paging a correlation's exact proof.
7. **Synchronous bounded replay only.** Manual replay returns aggregate counts and has request bounds. It has no durable progress record, cancellation, or replay cursor. That may be appropriate at current limits.
8. **Ambiguous score semantics.** Evidence items vary by rule and importance. A single percentage across heterogeneous events/fields can appear more certain than the data warrants.

## Proposed Phase 6.1 architecture

### Definition and scope

Start with an explicit, deterministic evidence contract per supported correlation rule, versioned in code alongside the rule. Define a small set of evidence kinds meaningful to the signal: trigger/source event, corroborating event, identity/resource link, outcome, and relevant context. Specify only fields the correlation logic actually uses or the analyst needs to verify the rule. A second release can add detection-specific contracts after rule-by-rule review.

Each requirement should carry a stable ID, description, applicable condition, and required field set. Rules can declare a requirement not applicable when a condition makes it irrelevant. Avoid counting the same source event once per repeated field. Present itemized requirement states first. If a percentage is retained, calculate weighted satisfied applicable requirements / total applicable requirements, expose the counts and definition version, and omit the percentage when the denominator is zero, coverage is unavailable, or a query limit prevents full assessment. Equal weights are defensible only for a small single-rule contract with explicit product documentation. Do not call the result confidence, trust, probability, or compromise likelihood.

Represent four primary states:

| State | Meaning |
|---|---|
| Observed | Required evidence or field is present in an authorized selected source record. Include the source event ID and event time. |
| Not observed | The required evidence was not found in the searched, fully bounded scope. This does not prove the event did not happen. |
| Unavailable | The request could not establish absence or presence because data collection, record limits, or query range were incomplete. Include the known reason and bounds. |
| Not applicable | The requirement does not apply for this rule instance. Include the deterministic condition. |

Keep missing-field reasons separately when actually known, such as source field omitted, parser did not recognize a documented variant, or query stopped at a documented cap. Do not infer reasons from null alone. `not observed` is valid only within an explicit query and collection boundary. Otherwise prefer unavailable.

### Calculation and conflict detection

Implement a pure, deterministic function that accepts the versioned rule contract, the authorized event facts, and boundary metadata. It returns item-level results and optional aggregate counts. Sort source references by normalized event time then stable event ID. Calculate from one already-bounded query result, not a query per requirement. Reuse `event_dimensions` and linked `correlation_evidence` to obtain required fields. Confirm the planner uses existing scope/account/time indexes before proposing migration changes.

Define contradiction checks as typed, pairwise comparisons, not a generic semantic score. Candidates may include records for the same account-scoped subject and property that report opposing explicit states within the rule window, such as explicit successful and failed outcomes for one operation/target. Require adequate subject identity and timestamps. Do not treat unknown outcome, absent field, separate actors, or separate targets as contradiction. Return both record IDs, both source timestamps, property, normalized values, and a stable reason code. Preserve original records.

Start conflicts as computed read results rather than persisted rows. This avoids schema, deduplication, and invalidation work. Persist analyst disposition only if a reviewed workflow requires it, with account-scoped linkage, idempotent identity, and audit records.

### API and UI

Prefer a backward-compatible extension to `GET /api/siem/correlations/{id}` for correlation evidence coverage. Return `evidence_coverage` with a definition version, status, `observed`, `not_observed`, `unavailable`, and `not_applicable` arrays, optional counts/percentage, explicit search bounds, and compact conflict records. Keep `evidence` and `event_count` fields intact. Derive authorization from the scoped correlation row and its stored account before fetching proof.

For alert evidence, first inspect whether the finding's existing rule has a reliable, specific contract. Add a sibling route or optional detail endpoint only when a user-facing display requires additional collection-bound metadata. Do not return another account's region collection status. A query-only account-wide coverage dashboard is out of scope until its scope and expected data denominator are specified.

Render the summary in the Correlations detail panel of `frontend/src/siem.tsx`, next to its existing event count and `Evidence` timeline. Add an alert summary in `frontend/src/main.tsx` if the API supplies a precise finding contract. Use labels with state definitions and links to the supporting source events. Do not repurpose the ATT&CK `Coverage` component in `siem.tsx`.

Extend `ai_evidence.Snapshot` with the same deterministic coverage summary and typed conflicts. Preserve the existing model allowlists and citation validator. Add UI sections to `frontend/src/ai.tsx` that render exact status and source references. Keep the AI API's asynchronous and bounded job lifecycle.

### Database and transactions

First release: no migration. Coverage and conflict data are derived from already persisted event facts, projections, finding/correlation links, and the same request transaction. Do not persist calculated percentages. Query limits and collection boundaries must be passed explicitly into the calculation. If per-event collection time or durable replay progress later becomes a user requirement, document the semantics and operational need before designing a migration.

Any later schema proposal must preserve SQLite/PostgreSQL parity, foreign keys, append-only CloudTrail facts, deterministic backfill, and existing transaction boundaries. Continue to stage one mode's writes with `store.lock_scope`. Migration tests should start from revisions 001 through 004 with existing events, findings, correlations, audit rows and associations.

## Proposed API changes

- Backward-compatible correlation detail response extension for deterministic coverage and conflict facts.
- Optional alert detail coverage endpoint only if the rule-specific contract and collection boundary can be established cheaply and unambiguously.
- No new mutation endpoint or route is necessary for read-only calculations.
- Keep operator replay API and current response; only add resumable jobs if benchmarked replay exceeds request or application limits.

## Proposed database changes

No schema change is recommended for the first implementation. Reuse event projection fields, source rows, correlation evidence associations, existing indexes, and collection-state metadata. Profile candidate SQL at 100,000 events. Consider a new field or index only if measured query plans and a reviewed semantic requirement justify it. Individual event first-seen timestamps and durable replay jobs are separate future proposals, not assumed fields.

## Detailed implementation stages

1. **Contract inventory.** Review each correlation rule and mark required source kinds/fields, applicability conditions, explanation, and detection path. Preserve historical behavior. Add fixtures showing the contract for representative rules, including unknown account and collection-bound cases.
2. **Pure coverage calculation.** Add a small deterministic module/function for state resolution, source-reference ordering, denominator logic, and optional percentage. Unit-test every state. Do not query or write from the pure calculation.
3. **Conflict detection.** Add typed comparison functions for explicitly comparable observations. Require same mode/account and sufficient subject/time data. Return both proof records. Add negative controls for missing, unknown and unrelated observations.
4. **Backend detail integration.** Query the correlation row, evidence, and any relevant collection boundary with bounded set-based statements in the request transaction. Extend the correlation detail response without changing current fields. Add an alert path only when supported by a defined contract.
5. **Frontend display.** Add coverage states, available range/limits, linked event references, and conflicts to correlation detail. Preserve ATT&CK coverage terminology and existing loading/error/empty states.
6. **AI summary integration.** Add deterministic coverage/conflicts to the bounded snapshot, prompt context, rendered advisory and evidence detail panel. Confirm the language model cannot assert missing records as absent activity and every fact links to validated source references.
7. **Regression and measurement.** Run parity tests on SQLite and PostgreSQL. Exercise migration compatibility only if a reviewed schema change becomes necessary. Run Edge browser tests and compare the dashboard/search benchmark before and after. Add evidence coverage query timings to an isolated repeatable harness.

## Required regression tests

- Contract satisfaction by rule, correct applicable denominator, deterministic percentage rounding, and undefined/unavailable percentage when coverage cannot be established.
- Separate observed, not-observed, unavailable, and not-applicable results. Missing values must not imply negative activity.
- Field omission, null, malformed field and documented parser variant. Unknown reason remains unknown.
- Multiple evidence rows, duplicate rows, stable source ID ordering, original timestamps, and event page/response cap.
- Contradictory explicit outcomes for the same scoped actor/resource/operation with both references retained; non-conflicts for unknown outcomes, missing identity, different subjects, resources, accounts or time windows.
- Late events before/between/after prior observations; unchanged result under repeat replay; evidence insertion and changed boundaries; preserved status and case link.
- Demo/live mode isolation and same-mode distinct-account isolation for correlation, evidence, collection state, timeline, API, and AI snapshot.
- Unknown account limited to anchor-safe evidence; restricted actor cannot query arbitrary account IDs.
- Existing signatures/audit verification for replay or any eventual analyst mutation. No audit writes on read-only coverage requests.
- SQLite/PostgreSQL migration and query parity, deterministic timestamps, null handling, indexes, and transaction rollback consistency.
- AI citations limited to selected source records, explicit unavailable/limited status, and no generated evidence claims.
- Frontend loading/error/empty states, definition details, links to evidence, visible limits, accessible state labels, and responsive rendering.
- Query count and plan checks that reject N+1 patterns, unbounded scans, and duplicate query per requirement.
- Benchmark 100,000 events for baseline dashboard/search and correlation detail/coverage with warm-up, median, P95, SQL count, process/database memory, temporary I/O, and seeded contract/event distributions.

## Performance and security risks

- A naive contract loop can create N+1 queries. Fetch one bounded evidence set and aggregate in Python or with one measured grouped query.
- A coverage count without an explicit collection range can falsely imply that evidence is complete. Report query and collection boundaries with the result.
- Full correlation proof can exceed its 500-record display cap. Reuse keyset paging or add correlation-proof pagination before calculating a claim that depends on the whole proof set.
- Broad replay can consume CPU and memory. Preserve request bounds, event-time indexes, streaming, per-scope lock and stable ordering; benchmark before adding longer windows.
- Identity aliasing or ambiguous redaction can join unrelated evidence. Require exact account partition and a documented pseudonymous identity policy.
- Generated explanations can overstate absence or resolve conflicts. Keep coverage and conflict facts deterministic and render them with source timestamps/references.
- A persisted score could become stale after late event ingestion or rule configuration changes. Initial coverage should be query-derived.
- Different timestamp serialization could change ordering across SQLite and PostgreSQL. Normalize to UTC and tie-break by stable event ID.
- Coverage and conflicts can expose sensitive identity, resource, and account metadata. Use the existing safe serializers, role checks, response limits, and no raw request parameters.
- Collection checkpoints are regional operational indicators, not proof of exhaustive account history. Avoid treating a healthy poll as proof of full event coverage.

## Acceptance criteria

1. Every supported evidence requirement has a versioned, deterministic definition and documented applicability.
2. Evidence responses distinguish observed, not observed, unavailable, and not applicable. They state the searched event and collection bounds and never imply that missing evidence proves no activity.
3. Every observed and contradictory fact includes safe source event ID and original event timestamp.
4. Calculations enforce active mode and account boundaries, including unknown-account policy, with SQLite/PostgreSQL parity.
5. Duplicate ingestion and repeated replay produce stable evidence and coverage; late arrivals update derived results without changing source events or analyst dispositions.
6. APIs preserve existing response fields and permissions. Read-only coverage does not create audit entries. Mutations, if later introduced, pass signed audit verification.
7. UI shows definitions, state meaning, limitations, conflicts, and navigation to the exact evidence in loading/error/empty and mobile layouts.
8. AI output uses only backend-selected records and validated citations. Missing data and conflicts appear as observations with explicit limits.
9. Tests verify account isolation, replay, duplicates, audit integrity, compatibility and both database engines. Query counts and plans show no per-evidence N+1 query.
10. Repeatable benchmarks report baseline and changed timings at 100,000 events. Any accepted regression is explained by measured behavior; otherwise existing target thresholds remain satisfied.

## Inspection limitations

The report reflects source inspection and the committed local baseline. It does not connect to an AWS account or inspect production CloudTrail, confirm the user's remote GitHub backup, or perform new database migrations, app changes, benchmarks, or browser runs. Collection completeness for an individual historical alert cannot be inferred from the available source timestamp alone.
