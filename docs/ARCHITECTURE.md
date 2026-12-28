# CloudWatchtower architecture

~~~mermaid
flowchart LR
    C[Host CloudTrail collector] --> E[Normalized events]
    E --> D[Detection and correlation]
    P[Read-only posture scan] --> I[Observations and inventory]
    E --> DB[(SQLite or PostgreSQL)]
    D --> DB
    I --> DB
    DB --> A[FastAPI]
    A --> U[React SOC dashboard]
    A --> R[PDF, CSV and JSON reports]
    U --> W[Incident workflow]
    W --> DB
~~~

## Collection and detection

CloudTrail ingestion stores minimized records with event ID, time, source, region, outcome and pseudonymous identity, IP and resource identifiers. Events deduplicate by mode, account digest, event region and CloudTrail event ID. A capped incremental run commits the batch and pagination cursor together. A completed window advances the checkpoint. The next window overlaps it by 15 minutes by default. Invalid cursors are discarded and later retried from the last checkpoint. A completed window with skipped malformed records reports Partial. Explicit manual lookups have independent coverage.

A late event re-evaluates subsequent events within its correlation window. It can add evidence through new signals. Existing findings retain their recorded evidence and analyst decisions. SQLite serializes writes to the mode and checks the expected cursor at commit. PostgreSQL also coordinates collector processes using an advisory lock.

## Storage and access

Alembic revision 002 adds collection cursors and posture snapshots. Existing event, user, incident and audit tables stay in place. Legacy Closed cases display as Resolved. The scoped audit trail includes actor, time, previous and new status, and owner changes. Notes retain attribution.

Demo fixtures and live events use separate modes. Local login uses Argon2 and opaque HTTP-only, SameSite Strict session cookies with eight-hour database expiry. Only digests are stored. Mutation requests check origin and the custom request header. The API enforces viewer, analyst and administrator permissions. A configured HTTPS application origin enables Secure cookies. The local launcher excludes AWS and database variables from the frontend environment.

## Posture score

The score is the rounded percentage of Pass observations among Pass and Fail. Coverage is the rounded percentage of Pass and Fail observations among Pass, Fail and Unknown. Both exclude Not applicable. A zero denominator yields Unknown. Three Pass, three Fail and one Unknown gives a score of 50% and coverage of 86%.

The inventory deduplicates by resource type, home region and resource ID. A shadow trail can yield observations for multiple regions while appearing once in the inventory. A discovered resource can appear in inventory with an Unknown result if its configuration could not be read.

## Phase 3 reads and integrity

The dashboard requests SQL summaries and server-side record pages. Revision 003 backfills and maintains a narrow event projection to make grouping cheaper. Composite indexes support mode-scoped time windows, pagination, regional collection status and case history. The legacy workspace API remains available for compatibility. Reports read the selected event window and the latest posture assessment with separate timestamps and coverage notes.

OIDC shares the local session and role checks. A signed audit chain covers newly written events. The database rejects audit updates and deletions through ordinary SQL, and the verifier checks the chain against the host key. [Authentication and audit operations](AUTHENTICATION_AND_AUDIT.md)

## Phase 4 SIEM

Exact event search projects identifiers, regions, services and time into the indexed dimensions table. It returns a keyset page and fetches its bounded set of evidence rows by ID. The investigation timeline adds the seed event's account boundary and pivots on identity, resource or IP. Case notes and search configurations are kept separately from immutable event identifiers.

Detection still runs during ingestion. Correlation reads the affected windows in the same account and mode, records unique evidence associations, and can link a correlation to an existing incident. Administrators can replay bounded historical ranges after adjusting rule windows or thresholds.

Export jobs claim a renewable lease and stream SQL batches into a protected local directory. Periodic maintenance verifies the signed audit chain against a separate authenticated checkpoint journal. Database receipts detect missing checkpoint files, and the journal can detect a database rollback behind a verified head. [Operational settings and trust boundaries](SIEM_OPERATIONS.md)
