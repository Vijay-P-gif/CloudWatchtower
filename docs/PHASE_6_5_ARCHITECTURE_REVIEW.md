# Phase 6.5 Resulting-State Evidence and Safe Event Linking

## Findings

CloudWatchtower already has a read-only source for an independent S3 bucket-level observation: `backend/posture.py::buckets` calls S3 `GetPublicAccessBlock` for each bucket and supplies `ExpectedBucketOwner`. It discovers bucket home region from the S3 inventory. The current posture scan discards the returned four settings after combining them with account-level settings and bucket policy/ACL data to calculate an aggregate S3 public-access check. Persisted posture rows currently contain only the aggregate check, masked resource, region, and scan-level time.

The suitable resulting-state source is therefore the direct read-only S3 API response already fetched by posture. A CloudTrail `GetPublicAccessBlock` event is not used as the result source: it is a read operation and CloudTrail documents `responseElements` as null for read-only APIs. The API call response itself gives the bucket-level configuration and can be timestamped when the scan receives it.

The S3 API returns only bucket-level Public Access Block settings. It does not establish effective public access: account-level settings and organization policy also apply, and S3 uses the most restrictive combination. The posture scan may continue using those additional sources for its existing aggregate check, but the request comparison must remain limited to the four bucket-level Boolean properties.

Sources: [S3 GetPublicAccessBlock](https://docs.aws.amazon.com/AmazonS3/latest/API/API_GetPublicAccessBlock.html), [S3 PutPublicAccessBlock](https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutPublicAccessBlock.html), [CloudTrail record contents](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html).

## Evidence-link contract

Contract identifier: `aws.s3.bucket-public-access-block-observation`, version `1`.

### Request side

Use only Phase 6.4 records for `aws.s3.bucket-public-access-block` version 1. Required identity is the event's pseudonymized recipient account, pseudonymized bucket subject, exact S3 `awsRegion`, source event ID, and valid UTC event timestamp. Each property comparison requires request presence state `present` and an exact Boolean value. `absent`, `present_null`, `unavailable`, and `unsupported` are not converted to a Boolean.

The request outcome is not proof of success. An explicit CloudTrail error may be surfaced as a failed request. Missing error fields remain `unconfirmed`; they are not promoted to success. Request evidence remains visible even when no result can be linked.

### Observation side

Extend each live `S3-PUBLIC` posture check with a compact observation for the direct bucket-level `GetPublicAccessBlock` response:

- Pseudonymized STS account ID, matching the parser's account alias.
- Pseudonymized bucket name, matching the existing S3 resource alias.
- Bucket home region and actual API endpoint region.
- UTC timestamp captured immediately after the API response.
- Source `s3:GetPublicAccessBlock`, outcome, and only the four allowlisted Boolean properties.
- No AWS request ID or request/response body is retained.

An API `NoSuchPublicAccessBlockConfiguration` response is an explicit `configuration_absent` observation. It does not mean the four properties are false. Access errors, malformed responses, and missing data are `unavailable`. Account-level configuration is not substituted for bucket-level values. Demo posture scans do not fabricate observations.

### Deterministic link rules

A request and observation are eligible for comparison only when all of these are true:

1. Both came from the same active application mode scope.
2. Pseudonymized AWS account IDs match exactly.
3. Pseudonymized bucket IDs match exactly.
4. Request event region, bucket home region, and Get API endpoint region all match exactly. Unknown or `global` region values do not match.
5. Observation time is strictly later than request event time and no more than 15 minutes later.
6. Request and observation provenance fields are internally consistent and values have the declared Boolean type.

The 15-minute interval is a versioned freshness policy, not a causal window. If more than one observation satisfies the exact identity and interval rules, the result is `ambiguous`; do not select the nearest observation. A preceding observation is never used as the result. An observation beyond the freshness interval is stale.

The link identifies an independent snapshot of the same account, bucket, and region within the contract freshness bound. It never means the request caused the snapshot; another actor or event could have changed the setting between the two times.

## Typed properties and presence states

Both the request and snapshot use the same four stable property identifiers, each with type `boolean`:

| CloudTrail/S3 field | Property identifier |
| --- | --- |
| `BlockPublicAcls` | `s3.bucket_public_access_block.block_public_acls` |
| `IgnorePublicAcls` | `s3.bucket_public_access_block.ignore_public_acls` |
| `BlockPublicPolicy` | `s3.bucket_public_access_block.block_public_policy` |
| `RestrictPublicBuckets` | `s3.bucket_public_access_block.restrict_public_buckets` |

Presence meanings are explicit:

- `present`: the property exists and is an exact Boolean; `normalized_value` is `true` or `false`.
- `present_null`: the property exists with a null value; `normalized_value` is null and it cannot be compared as a Boolean.
- `absent`: the CloudTrail request omitted the property; no normalized value is added.
- `unavailable`: extraction or response parsing could not establish a usable property; a bounded reason is recorded.
- `unsupported`: the property is outside the reviewed extraction contract; it is not read or retained as an arbitrary value.

For direct S3 reads, an API-level `NoSuchPublicAccessBlockConfiguration` uses observation status `configuration_absent` and has no property records. It is distinct from both four absent properties and four false values. An observed response with a missing field records that field as `unavailable`; it is never filled from account-level settings.

## Assessment model

Keep this assessment separate from Phase 6.3 `cross_event_assessment`; this phase does not enable conflict detection.

The detail response should distinguish:

- `request_observed`: a linked Phase 6.4 request record exists.
- `request_result`: `failed` only with an explicit CloudTrail error; otherwise `unconfirmed`.
- `result_observation`: `observed`, `configuration_absent`, `not_observed_in_available_scans`, `stale`, `ambiguous`, or `unavailable`.
- Per-property `comparison`: `matches`, `differs`, or `unassessed`, only when both sides contain an exact Boolean and all link requirements hold.
- `causality`: always `not_established`.

`not_observed_in_available_scans` means only that no qualifying stored snapshot was found. It is not evidence that AWS lacks a setting or that the request failed. If the posture history query hits its row cap, report unavailable rather than not observed. A `differs` result describes unequal request and later observed values only; it does not attribute the difference to the request or claim a security incident.

## Account isolation, storage, and performance

The request is selected from the already scoped correlation evidence query. Observation rows are read only from `posture_runs` in the same active mode scope and must match the correlation's stored account alias. No client-supplied account or bucket is accepted. The scanner already supplies `ExpectedBucketOwner` from STS. An explicit owner mismatch or missing identity remains unavailable.

Store the additional compact observation fields inside the existing `posture_runs.data` JSON. No schema migration is necessary. Keep raw bucket names, raw AWS account IDs, raw API responses, credentials, and unrelated posture data out of the new observation record. Bound the posture-history lookup and use a sentinel so truncation cannot masquerade as absence. No new AWS call is required; the existing S3 read is captured rather than repeated.

The linked detail response also carries the application evidence reference `{posture_run_id, posture_check_id, posture_run_time}`. This points back to the stored posture row and the bucket check. Demo posture results contain no synthetic resulting-state observations. State evidence is added only from the live read-only S3 response. No AWS resources are modified.

## Verification

- Backend: `184 passed` across the complete backend suite.
- Frontend production build: passed.
- Playwright evidence coverage: `3 passed`.
- `git diff --check`: passed.

Tests cover Boolean, null, absent, unavailable and malformed response handling; unsupported values; account, bucket and region mismatches; timestamp parsing and freshness; duplicate or ambiguous requests and observations; limited posture history; evidence references; and the existing Phase 6.2/6.3 regression suite.

## Limitations and decision

The existing source is sufficient to record an independent bucket-level snapshot and make a strictly bounded, non-causal value comparison when identity, region, time, provenance, and both Boolean values are all present. It is not sufficient to confirm request success or causality, establish effective public access, or establish current state beyond the observation timestamp. Account-level and organization policy may change effective behavior independently. If a scan falls outside the 15-minute freshness policy, if multiple exact snapshots are eligible, or if one Boolean is not proven on both sides, the comparison remains stale, ambiguous, or unassessed.

Proceed with storing these read-only observations and exposing the conservative assessment in correlation details. Keep semantic conflict detection disabled. If exact account, bucket, region, temporal uniqueness, or property typing cannot be proven, return the stable unassessed reason and preserve the request and observation separately.
