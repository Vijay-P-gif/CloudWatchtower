# Phase 6.4 Presence-Aware Typed Evidence Provenance

## Selected operation

Implement one extractor for bucket-level S3 `PutBucketPublicAccessBlock` CloudTrail events (`eventSource: s3.amazonaws.com`, `eventName: PutBucketPublicAccessBlock`). The operation has an explicit bucket subject and a documented `PublicAccessBlockConfiguration` object with four named Boolean properties: `BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, and `RestrictPublicBuckets`.

The documented API request identifies the bucket and accepts these four Boolean settings. Its successful response has an empty body. Therefore this provenance records only the values observed in the CloudTrail request parameters. It does not assert that a request succeeded, that AWS applied it, or that it is the bucket's current effective setting. Account level settings and organization policy can also affect effective behavior. See the [S3 PutPublicAccessBlock API](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutPublicAccessBlock.html) and [CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html).

The operation is selected because the request schema has a finite, explicit set of typed properties and a direct bucket identifier. Unlike `admin`, `public`, and `disabled` in the current normalized model, extraction can preserve key presence and exact Boolean values. CloudTrail records can omit or redact request details; those cases remain explicit and do not become `false` or `null`.

## Contract

| Field | Contract |
|---|---|
| Identifier | `aws.s3.bucket-public-access-block` |
| Version | `1` |
| Event source/name | Exact match: `s3.amazonaws.com` / `PutBucketPublicAccessBlock` |
| Subject | `requestParameters.bucketName`, represented as a typed S3 bucket subject. Use the existing demo-safe value or live pseudonym; do not preserve a second raw copy. |
| Properties | `s3.bucket_public_access_block.block_public_acls`, `.ignore_public_acls`, `.block_public_policy`, `.restrict_public_buckets` |
| Type | Boolean |
| Evidence kind | `request_parameter` |
| Provenance | Original CloudTrail `eventID`, normalized source `eventTime`, and the event's existing account pseudonym |
| Storage | Small normalized records inside the existing `events.data` JSON; no raw request object and no schema migration |

Extraction uses exact property names. It does not search text or coerce integers, strings, or other values to Boolean. If both documented container spellings are ever accepted, that must be an explicit contract revision; this version recognizes only `PublicAccessBlockConfiguration`. A CloudTrail marker such as `publicAccessBlock` without the configuration values is unavailable evidence, not an absent property and not a default value.

## Presence states

Presence describes the logged event payload, not the actual request or current AWS state.

| State | Meaning |
|---|---|
| `present` | The exact property key is present with a value of the declared Boolean type. Store `true` or `false`, including explicit false. |
| `present_null` | The exact property key exists and its JSON value is null. Store an explicit null state; do not collapse it into absence. |
| `absent` | A parseable configuration object exists but does not contain the exact property key. This does not prove the caller omitted it from the original API request. |
| `unavailable` | The event indicates this operation but the extractor cannot read the configuration reliably, such as an opaque CloudTrail marker, malformed container, unsupported value type, or missing provenance needed to bind the evidence. Include a stable reason. |
| `unsupported` | A caller asks the extractor for a property identifier outside this contract's allowlist. Do not read or retain its value. |

Only `present` records carry a normalized Boolean. `present_null` carries explicit null. `absent`, `unavailable`, and `unsupported` omit `normalized_value`. Unsupported or malformed input is never coerced.

If the complete CloudTrail event JSON cannot be decoded, the existing event parser rejects that event and no database row exists to hold property provenance. An event with valid top-level JSON but malformed request-parameter structure is retained under the existing event-ingestion rules with per-property `unavailable` provenance. This distinction is covered by tests.

## Provenance shape

Each stored property record contains the contract identifier/version, exact source/name, subject type and pseudonymized subject value, property identifier/type, presence state, normalized value only when present, evidence kind, account pseudonym, event ID, and normalized timestamp. Event row ID is added when a scoped detail query serializes the record; it is not available during initial parsing.

No request body, policy document, credential, access token, or arbitrary unsupported property value is copied. In live mode, the bucket subject uses the existing deterministic masking behavior. The account identifier uses the event parser's existing account pseudonym so it remains consistent with `event_dimensions` and current account scoping.

## Ingestion, storage, and API path

`events.parse` already receives the decoded CloudTrail object, normalizes the event ID/time/account, and returns a JSON-safe event dictionary. The extractor runs only for the selected exact source/name and appends its compact typed records before `store.ingest` persists that dictionary to the existing JSON `events.data` column.

The existing correlation detail route remains authenticated and resolves a correlation in the active mode scope. Its event query joins correlation evidence to the authorized correlation and event projection and requires the correlation's stored account. Typed provenance is serialized only from those already selected event rows. General event serializers continue to use their safe field allowlist; the new nested provenance is not added to broad search results.

## Security and cross-event compatibility

- Preserve demo/live mode separation and existing account partitions.
- Keep only four allowlisted Boolean properties; never persist the raw request parameter object.
- Treat the record as request evidence, not a confirmed configuration state.
- Keep `cross_event_assessment` unassessed. One operation and request provenance alone do not establish a safe contradiction semantic, successful application, or current state.
- Do not change AWS resources and do not add a database migration.
- Preserve all Phase 6.2 coverage fields and Phase 6.3 assessment semantics.

The provenance may support a future comparison only after a later review establishes successful-operation semantics, duplicate/replay identity, event ordering, account-level/organization interactions, and a finite property-specific comparison window. This phase does not make that proposal or enable comparison.

## Performance and backward compatibility

Extraction is a bounded four-property pass during normalization, with no additional database query. Storage remains in the existing JSON column. The detail API adds a list under the existing backward-compatible `evidence_coverage` object and leaves existing response fields intact. Older clients can ignore it. Event rows for all other operations retain their current shape.

## Validation plan

Unit and integration tests cover explicit true/false, explicit null, missing keys, unknown property IDs, malformed configuration containers, wrong value types, invalid event timestamps, provenance references, account pseudonyms, deterministic output, duplicate ingestion, account-isolated detail serialization, and unchanged unassessed cross-event behavior. Full backend, frontend build, relevant Playwright, and diff checks are required before completion.

## Implementation outcome

The parser stores four `typedEvidence` records only on matching parsed events. The correlation detail serializer exposes allowlisted records as `evidence_coverage.typed_property_evidence` from the existing account-scoped query. It verifies operation source/name, subject, source event ID, timestamp, and authorized account binding; mismatches become unavailable. General event search serialization does not expose this nested field.

The operation is suitable for future comparison as **request evidence provenance** because it has an explicit bucket identifier and four named Boolean settings when values are present in the CloudTrail record. It is not suitable as a standalone assertion of effective or current configuration: the API response body is empty and request intent is not sufficient state proof. Cross-event assessment remains unassessed.

Verification from the repository root:

```text
.\.cw\Scripts\python.exe -m pytest -q backend/test_typed_evidence.py
17 passed, 2 existing dependency deprecation warnings

.\.cw\Scripts\python.exe -m pytest -q backend
168 passed, 2 existing dependency deprecation warnings

cd frontend; npm.cmd run build
Passed; existing large-chunk and module-level directive warnings

cd frontend; npm.cmd test -- evidence_coverage.spec.ts
3 passed

git diff --check
Passed
```
