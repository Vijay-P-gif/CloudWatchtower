# Learning cloud security with CloudWatchtower

CloudWatchtower is a local Security Operations Center (SOC) application for learning how to monitor AWS. In demo mode it uses a synthetic dataset. In live mode it reads authorized AWS data through a host profile. Start in demo and follow one event from collection to a case and report.

## How the pieces fit

~~~mermaid
flowchart LR
    Demo[Demo fixtures] --> Normalize[Normalize events]
    AWS[AWS CloudTrail] --> Collector[Host collector]
    Collector --> Normalize
    Normalize --> Detect[Detection rules]
    Normalize --> DB[(SQLite or PostgreSQL)]
    Detect --> DB
    Posture[AWS configuration APIs] --> DB
    DB --> API[FastAPI]
    API --> UI[React SOC dashboard]
    UI --> Case[Incident decisions]
    Case --> API
    API --> Export[PDF, CSV and JSON]
    API --> Audit[Signed audit records]
    Collector --> Audit
~~~

| Folder or file | What to learn from it |
| --- | --- |
| `scripts/local.py`, `start.ps1`, `stop.ps1` | The Python launcher checks ports, migrates the database, seeds a new demo, and starts the backend and frontend. The PowerShell scripts support the separate Docker setup. |
| `scripts/benchmark.py` | Builds a disposable synthetic database and measures authenticated response times and process memory. |
| `frontend/src/main.tsx`, `system.tsx`, `style.css` | React renders charts, record pages, evidence, health and user management. CSS handles light, dark and mobile layouts. |
| `frontend/vite.config.mjs` and `dashboard.spec.ts` | Vite proxies local API requests. Playwright drives Microsoft Edge through the investigation and mobile workflows. |
| `backend/main.py` | FastAPI routes, session cookies, role checks, case actions, report downloads and the health response. |
| `backend/queries.py` | Scoped SQL queries for charts, counts, search, pagination and linked evidence. |
| `backend/collector.py` and `events.py` | Boto3 calls and restart handling, followed by parsing and the 36 detection rules. |
| `backend/posture.py` | Seven configuration checks, inventory and the score and coverage formulas. |
| `backend/schema.py`, `store.py` and `versions/` | Tables, event inserts, deduplication, alert storage, and Alembic migrations 001 through 003. |
| `backend/federation.py` and `audit_log.py` | OIDC sign-in and HMAC audit integrity. |
| `backend/reporting.py` and `document.py` | Report data, CSV protection and PDF rendering. |
| `backend/integrations.py`, `notify.py` and `retention.py` | Optional integrations, notification handling and retention estimates. |
| `backend/test_app.py` | Repeatable AWS mocks, database checks, authorization, OIDC and audit tests. |
| `infrastructure/` | Example read-only IAM policy and optional Terraform and Wazuh materials. Running the app uses an existing profile. |
| `sample-logs/`, `screenshots/` and `docs/` | Synthetic examples, verified UI captures, setup and project documentation. |

## Start the local application

~~~powershell
Set-Location 'C:\Users\Vijay P\CloudWatchtower'
$env:MODE = 'demo'
Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue
.\.cw\Scripts\python.exe scripts\local.py
~~~

The launcher uses Alembic to add any missing schema revisions. An empty demo gets synthetic CloudTrail events. On the first launch with an empty user table, the launcher prompts for a local administrator. Open http://127.0.0.1:5173. Vite forwards requests such as `/api/events?limit=12` to FastAPI on port 8000. Authentication uses an HTTP-only cookie, and data-changing requests carry an additional application header. Cloud credentials stay on the backend host.

## Follow an event from AWS to a case

1. Boto3 opens an existing named profile. CloudWatchtower calls STS to identify the account, then creates a CloudTrail client for each configured region. Expired or missing credentials appear as collection failures. Use your organization's sign-in workflow to renew access.
2. The collector passes a UTC start and end time to `lookup_events`. AWS returns a page and sometimes a next-page token. Each capped run stores the token, time window and page size. The next run can resume the same window. Completing the window advances its checkpoint.
3. `events.parse` reads the embedded CloudTrail record and extracts the event name, time, region, identity type, source, outcome and resources. In live mode it replaces sensitive identifiers with stable pseudonyms. `store.ingest` checks the unique key built from mode scope, account, AWS region and event ID before inserting.
4. Detection checks the current record and nearby events in the configured time window. Suppose IAM logs `CreateUser` and then attaches `AdministratorAccess` to that user. Rule 1 records the creation, rule 3 records the policy grant, and rule 31 can link both. Each finding preserves evidence and recommends a review.
5. An analyst opens the finding, compares the actor and time with the change ticket, creates a case, assigns an owner, and adds a note. A signal supports investigation. A case captures the human decision and its history.

The database keeps events, findings, notes and audit rows separately. A finding links to a triggering event and rule. A case links to one primary finding. The audit record links to the case ID, so the case drawer can fetch the relevant history directly. For dashboard calculations an event projection stores frequently used dimensions in a compact table. SQL can count regions or time buckets without decoding every full event record in Python. The UI fetches one page and loads linked evidence when you open a record. [Architecture](ARCHITECTURE.md)

## The 36 detection rules

The first set matches service, API operation and selected fields. The correlation rules examine other records in the same account during the configured window. Threshold rules trigger when the count reaches the configured threshold. Admins can change future severity and enablement. Keep the triggering outcome in view when deciding whether to escalate. [Detection catalog](DETECTION_RULES.md)

| Rule | What causes a finding |
| --- | --- |
| 1 | IAM `CreateUser` can indicate onboarding or an unexpected identity. |
| 2 | IAM `DeleteUser` can indicate offboarding or an unexpected deletion. |
| 3 | A user, group or role gets the AWS-managed `AdministratorAccess` policy. |
| 4 | A managed policy version changes or an inline IAM policy is added. |
| 5 | IAM `CreateRole` creates a workload or human access role. |
| 6 | IAM `UpdateAssumeRolePolicy` changes who can assume a role. |
| 7 | IAM `CreateAccessKey` creates a long-lived credential. |
| 8 | IAM deletes an access key or changes its status to inactive. |
| 9 | IAM deactivates an MFA device. |
| 10 | An event uses the AWS root identity. |
| 11 | A console sign-in records a failure. |
| 12 | The same actor reaches the configured threshold of authorization failures. |
| 13 | CloudTrail `StopLogging` is recorded. |
| 14 | CloudTrail `DeleteTrail` is recorded. |
| 15 | A trail or its event selectors change. |
| 16 | A GuardDuty detector is deleted or updated with its enable flag off. |
| 17 | CloudWatch alarms are deleted or their actions are disabled. |
| 18 | An S3 bucket policy is added or removed. |
| 19 | An S3 account or bucket public access block changes, or a bucket ACL is written. |
| 20 | An S3 bucket is deleted. |
| 21 | An S3 bucket encryption setting is added or removed. |
| 22 | EC2 changes security group ingress, egress or rules, or creates or deletes a group. |
| 23 | An ingress authorization includes a world-open rule for SSH or RDP, or all protocols. |
| 24 | EC2 records a request to launch instances. |
| 25 | EC2 records a request to terminate instances. |
| 26 | The recorded region falls outside the configured expected regions. |
| 27 | The same actor reaches the configured threshold of API failures. |
| 28 | STS assumes a role whose ARN contains admin, security or breakglass. |
| 29 | A service returns `SubscriptionRequiredException`. Review account entitlement. |
| 30 | The same actor reaches the configured management-event volume threshold. |
| 31 | A user creation is followed by an administrator policy grant for the same user. |
| 32 | A sensitive action follows a trail logging change in the same account. |
| 33 | Related IAM changes share an actor within the configured window. |
| 34 | The console failure threshold is reached for the same actor or source IP when the actor is hidden. |
| 35 | A successful console sign-in explicitly reports that MFA was unused. |
| 36 | CloudTrail starts logging or creates a trail. |

## The seven posture checks

A detection asks what happened. A posture check asks how a resource is configured when you scan it. Expand **Security Posture** to inspect the evidence. **Unknown** means a check has incomplete evidence. **Not applicable** means AWS returned no resources to evaluate.

| Check | What the scanner reads |
| --- | --- |
| S3 public access | General-purpose bucket policies and ACLs, interpreted with available bucket and account public-access blocks. |
| IAM MFA | Whether each IAM user has a registered MFA device. |
| IAM access key age | Whether an active key is at least the configured number of days old. |
| Security groups | Whether IPv4 or IPv6 ingress exposes TCP SSH or RDP to the world, including all-protocol rules. |
| EBS encryption | The volume's `Encrypted` property. |
| RDS public accessibility | The instance's `PubliclyAccessible` configuration flag. |
| CloudTrail logging | Whether visible trails report `IsLogging`. A region with no visible trail records a failed posture observation. |

The score divides Pass by Pass plus Fail. Coverage divides Pass plus Fail by Pass plus Fail plus Unknown. Three Pass, three Fail and one Unknown therefore gives 50% posture and 86% coverage. [AWS coverage and permissions](AWS_SETUP.md)

## Authentication, roles and records

The built-in sign-in path checks a local password against an Argon2 hash. Both login methods issue a random, expiring local session. The backend stores a digest and looks up the user's current permissions on each request. The administrator can manage users and rules, start AWS operations and review the audit log. The analyst can investigate alerts and edit incidents. The viewer can read monitoring data and export authorized reports. The backend enforces each permission.

~~~mermaid
sequenceDiagram
    participant B as Browser
    participant A as CloudWatchtower
    participant I as Identity provider
    B->>A: Start federated sign-in
    A-->>B: Authorization URL with PKCE challenge
    B->>I: Authenticate with the provider
    I-->>B: Return authorization code and state
    B->>A: Callback with code and state
    A->>I: Exchange code using PKCE verifier
    I-->>A: Signed ID token
    A->>A: Validate signature, issuer, audience, nonce and expiration
    A-->>B: Issue a CloudWatchtower session
~~~

OIDC is optional. `federation.py` configures one provider, uses Authlib and JOSE libraries, and identifies users by issuer plus subject. The default federated role is viewer. An explicitly configured group can map to analyst. Local administrators retain separate accounts. Logout revokes the application session while the provider manages its own sign-in session. [Authentication and audit setup](AUTHENTICATION_AND_AUDIT.md)

## Reports and tamper evidence

The reporting endpoint builds the requested event window and joins related findings and cases. It adds source, coverage, risk distribution, recommendations and the latest posture assessment. CSV renders formula-like prefixes as text. PDF turns the same report rows into a printable document. The export action is audited.

Audit rows store UTC time, actor and allowed action details. A database trigger blocks ordinary edits and deletes. Each new row has an HMAC derived from its contents and the previous row's tag. The verifier walks the chain using the signing key stored outside the database. A trusted copy of a previously verified head helps detect rollback past that point. A party controlling the key and database is inside the trust boundary. Legacy rows from before the migration are counted separately as unsigned.

## Debug an issue

| What you see | What to check |
| --- | --- |
| The browser cannot connect | Run from the project directory. Check ports 5173 and 8000 and confirm the backend health endpoint is reachable. |
| Demo events disappear from the latest view | Widen the dashboard time range. The demo seeds fixed timestamps on its first run. |
| Live mode is empty | Check System Health, the configured regions and the latest collector status. Confirm the same Windows user can use the AWS profile. |
| An AWS check is Unknown | Open the posture record. Use its status to distinguish denied permission, missing entitlement or missing evidence. |
| Federated sign-in fails | Match the issuer and callback URL exactly. Confirm S256 and the configured signing algorithm are supported. Check time synchronization. |
| The audit verifier reports an invalid row | Stop investigating with that database copy, verify which signing key it expects, and compare against a trusted backup and recorded chain head. |
| A report seems incomplete | Check the report's own date range and the collection and posture coverage notes. |

## 30 technical interview questions

1. **What is a SOC?** A team and workflow for observing security activity, investigating alerts and coordinating response.
2. **What is CloudTrail?** AWS records API and sign-in activity in events with actor, operation, time and context.
3. **What does STS do here?** GetCallerIdentity tells the collector which account is behind the selected profile.
4. **What does read-only mean?** Monitoring uses lookup, list and describe operations. Remediation is routed to the resource owner.
5. **Why paginate CloudTrail?** A lookup can return more events than a single response allows.
6. **What is a checkpoint?** A saved completed window boundary used to decide where the next collection should begin.
7. **What is a page cursor?** A saved position within a window that has further results.
8. **What makes event insertion idempotent?** Replaying an event with the same mode, account, region and event ID cannot create a duplicate.
9. **Why overlap windows?** A recent event can arrive late, so some recently completed time is queried again.
10. **Why add jitter to backoff?** Random delays reduce the chance that many callers retry simultaneously during throttling.
11. **What is pseudonymization?** Substituting a stable identifier so activities can be linked while the original value stays out of routine views.
12. **What is a finding?** A recorded signal where event fields meet a rule's condition.
13. **Why can a failed API call still matter?** It can show a denied action, invalid configuration or repeated attempts that warrant context.
14. **How does the app treat missing MFA information?** Missing evidence stays unknown. The successful sign-in rule needs an explicit indication that MFA was unused.
15. **How do posture and alert severity differ?** Posture measures configuration observations. Alert severity ranks individual detected activities for triage.
16. **Why show coverage separately from posture score?** A high score from a small amount of readable data can hide major visibility gaps.
17. **How is demo data isolated?** SQL queries and event keys include a mode scope.
18. **What does Alembic do?** Runs ordered database schema revisions while preserving supported existing data.
19. **Why keep an event projection?** Small columns make repeated SQL grouping faster than extracting the same fields from full JSON each time.
20. **What is a composite index?** An index on several columns that helps queries using them together, for example mode, time and event ID.
21. **What is an N+1 query problem?** Loading a list once and then running a separate query for each row. The case reader fetches related notes and history in batches.
22. **What is the benefit of server-side paging?** The browser receives only the requested rows and a count.
23. **Why hash passwords?** A slow password hash lets the application verify a password without storing the original value.
24. **What does OIDC add?** A standard identity layer that lets CloudWatchtower accept assertions from a configured identity provider.
25. **Why use PKCE?** The provider accepts the authorization code only with the verifier associated with the original request.
26. **How do state and nonce differ?** State binds the browser callback to its login transaction. Nonce binds the ID token to that request.
27. **Why check issuer, audience and signature?** They establish who issued the token, who it was issued for and whether it was altered.
28. **What is least privilege?** Start with the smallest role or AWS permission set that supports the task and grant extra access explicitly.
29. **What does an HMAC chain detect?** Changes to signed contents or ordering without the audit key, assuming the verifier has trusted input.
30. **Why keep a trusted copy of a chain head?** A valid earlier database copy can otherwise look complete. The head lets you check that the earlier verified record is still in the chain.

## Phase 4. From monitoring to a small SIEM

A SIEM brings security events, detection, correlation, investigation and reporting into one workflow. CloudWatchtower takes a normalized event, runs individual detection rules, and then checks whether several observations form a useful investigation lead. Search and the timeline turn that lead into evidence an analyst can review.

~~~mermaid
flowchart LR
    A[CloudTrail or demo fixtures] --> E[Scoped normalized events]
    E --> I[Compact indexed event projection]
    E --> D[Detection findings]
    I --> S[Exact event search]
    I --> C[Account-scoped correlation]
    D --> C
    S --> T[Investigation timeline]
    C --> T
    T --> N[Notes and incident links]
    E --> R[Batched report writer]
    R --> X[Authorized download]
    N --> H[Signed audit chain]
    R --> H
    H --> V[Independent checkpoint journal]
~~~

### Example correlation

These synthetic records describe IAM changes in one account. The account and resource strings are teaching identifiers.

~~~json
[
  {"eventId":"demo-01","time":"2026-12-28T10:10:00Z","account":"account-demo","region":"ap-south-1","name":"CreateUser","resource":"new-user-demo","outcome":"No recorded API error"},
  {"eventId":"demo-02","time":"2026-12-28T10:16:00Z","account":"account-demo","region":"ap-south-1","name":"AttachUserPolicy","resource":"new-user-demo","admin":true,"outcome":"No recorded API error"}
]
~~~

1. Search for the resource alias and the two events appear. Adding an AWS account filter narrows the query further.
2. The identity-grant correlation checks the configured window and finds both records with the same account and IAM resource. The result lists the distinct event IDs, available alerts and investigation guidance.
3. Open the earliest event in the investigation timeline and pivot on resource activity. Compare timestamps, evidence and related findings. Add a note recording what the identity owner or change record confirms.
4. Link the correlation to the existing incident if one already covers the evidence. If the change was approved, record a False Positive disposition. A later collection can add supporting events while keeping that disposition.

A sliding window follows the time of the current observation. When a record arrives late, the engine re-examines nearby earlier and later events. Events are deduplicated at ingestion, and evidence links prevent repeat processing from adding the same evidence twice. [SIEM operations and ATT&CK mapping sources](SIEM_OPERATIONS.md)

### Why the search is faster

A database index is a sorted lookup structure. A compound index such as mode scope, service, event time and row ID lets the database seek to a service in one mode and walk that time range in order. The query plan tells you which path the database chose. In the synthetic runs, SQLite reported a covering-index search and PostgreSQL reported an index-only backward scan for the indexed service page. A search for an arbitrary word in a legacy JSON blob can require scanning the data.

The cursor contains the last time and row ID and a fingerprint of the active filters. This provides a total order even when two events share the same timestamp. The next page continues after that pair. SQL still applies the complete scope and filter predicates, so a cursor is a reading position rather than permission to read an event.

### Why large reports use less application memory

The report writer reads rows in database batches and writes output incrementally. CSV rows can be serialized independently. PDF has references between pages and a final index of object offsets, so the writer keeps those small references while releasing completed page bodies. The configurable evidence row limit also bounds output size. Export jobs have an owner, status, lease and expiration. Cancelling a running job is cooperative at a batch boundary.

~~~mermaid
sequenceDiagram
    participant A as Analyst
    participant S as CloudWatchtower
    participant D as Database
    participant F as Private export directory
    A->>S: Queue a weekly CSV
    S->>D: Save job and audit request
    S->>D: Claim job and read next batch
    S->>F: Write bounded output increments
    S->>D: Publish completion and audit record
    A->>S: Download by authorized job ID
    S->>F: Read the completed file
    S-->>A: Stream the download
~~~

### What an audit checkpoint adds

The application verifies each signed audit record against its preceding tag. An earlier, internally consistent copy of the database can still pass that check. An independent checkpoint saves a verified head outside the database. CloudWatchtower uses a separately keyed checkpoint journal and checks it against both the database chain and its recorded receipt. If the newest known file is missing or the stored head cannot be found in the database, verification reports a problem. The first verified baseline also detects later changes to preserved unsigned legacy records. A separately administered host or retention service would provide stronger independence than two directories on one computer.

| File | Phase 4 responsibility |
| --- | --- |
| `backend/versions/phase_four.py` | Extend and backfill the existing event projection, replace maintenance trigger definitions, and create scoped workflow tables and indexes. |
| `backend/security_search.py` | Validate allowlisted filters, bind query values, paginate, redact evidence and store owner-scoped search settings. |
| `backend/correlation.py` | Evaluate event classes and account-scoped time windows, then persist related evidence and dispositions. |
| `backend/phase4_api.py` | Expose search, investigation, correlation, export and checkpoint operations through existing authentication and authorization. |
| `backend/attack.py` | Keep authoritative technique references and explain which observed rule conditions map. |
| `backend/report_stream.py` and `backend/export_jobs.py` | Build bounded result sets, serialize rows or pages and claim, cancel, publish and expire export files. |
| `backend/audit_checkpoint.py` and `backend/operations.py` | Verify the database chain against local independent receipts, record history and run periodic work. |
| `frontend/src/siem.tsx` | Search controls, timeline, dispositions, coverage, export queue and audit checkpoint interface. |

## 20 additional interview questions

31. **How does a SIEM differ from a raw log archive?** A SIEM normalizes records for search and enriches them with detection, correlation and investigation state. A raw archive supplies source evidence. You can use an archive to reproduce or check the SIEM's interpretation.
32. **Why store a compact event projection?** Frequent queries need a handful of fields from a much larger event. Keeping those columns in a compact table reduces JSON extraction and supports precise indexes. A trigger maintains consistency with the authoritative event record.
33. **Which column should come first in a composite index?** Put stable equality predicates before columns used for range or ordering when that matches the main query. CloudWatchtower commonly begins with mode scope and a dimension, then uses time and ID to order the results.
34. **How do you verify an index helped?** Inspect the plan for the exact query and compare measured workload latencies. An index named in the schema can still be ignored by the optimizer. Measure small and large datasets so a plan based on tiny fixtures does not give a false impression.
35. **When is indexed exact search a poor fit?** It is a poor fit for vague queries such as a fragment of a policy document across many fields. Exact search excels when an analyst has an event ID, actor alias, service or resource. Free-text search usually needs a different index.
36. **Why might two events with the same timestamp require different positions?** CloudTrail times can share a clock tick. Using the row ID as a secondary sort field gives a predictable order and prevents a cursor from skipping or repeating ties.
37. **How do parameterized filters prevent SQL injection?** The program chooses supported columns and operators. User input travels as a bound value. The database interprets it as data and does not treat it as part of the SQL statement.
38. **What belongs in a shareable search?** Prefer common investigation context such as the service, region, time range and severity. An internal identity alias, specific event, account or IP can still disclose context when linked to a private investigation. Keep those in a private saved search.
39. **What makes a correlation window different from a static hourly bucket?** A sliding window moves with the event being evaluated. A failure at 10:59 and a success at 11:01 can still belong together when the rule uses a 15-minute window.
40. **How should a collector handle events that arrive late?** Save them once, then revisit the time range they could affect. Later records can gain earlier context after both are present. The final match should follow event time even when insertion order differs.
41. **How does a system distinguish event deduplication from incident deduplication?** Event deduplication prevents repeated ingest of one AWS record. Incident deduplication prevents a replay or repeated case request from opening another investigation for the same correlated evidence.
42. **Why keep an account boundary even when the actor alias matches?** An alias can repeat when organizations use the same identity name in several accounts. The event source, permissions and ownership can differ. Only compare across accounts when a deliberately authorized cross-account design supports it.
43. **What makes a timeline reliable for an analyst?** Use understood timestamps, stable ordering, a clear account and time filter, and evidence links back to the source event. Keep analyst notes separate from the evidence so the chronology of facts and interpretation stays visible.
44. **Why is an ATT&CK mapping not a verdict?** The technique describes an observed action or possible method. The same action can result from approved maintenance. Assignment supports consistent triage and coverage discussions while the analyst checks intent and authorization.
45. **How does streaming CSV reduce memory use?** The writer can format and release a few rows at a time. Memory follows the batch size instead of the total number of rows. Formula-like cell prefixes still require protection during formatting.
46. **What must a paginated PDF writer retain?** It needs references to pages and object offsets for the final index. It can emit each page body immediately. A report limit bounds the number of pages and how much offset metadata can accumulate.
47. **How do renewable leases help report workers?** A claim makes one worker responsible while it continues updating its lease. When a worker dies and the lease expires, another can retry the job. Publication checks ownership of the current lease before exposing the file.
48. **What can a valid audit chain fail to reveal?** A database rolled back to an older signed prefix can retain valid local signatures. A trusted later checkpoint makes that missing suffix visible because the expected head no longer occurs in the chain.
49. **Why sign checkpoints with a separate key?** The receipt and the underlying log have different roles. Separating keys and storage helps an operator distinguish tampering with the audit database from tampering with the receipt, especially when different operators control them.
50. **How do you report a memory benchmark honestly?** Describe the dataset, endpoint, process and measurement method. Peak resident memory includes startup and database-client work in that process. It does not measure memory on a different database server. Keep export output and elapsed time alongside the peak.

## Phase 5 local AI and SOC investigation

Artificial intelligence covers systems that make predictions or decisions using programmed or learned patterns. A large language model (LLM) estimates the next token given the tokens already present. Tokens are pieces of text, and the context window is the maximum sequence a model can process for a request. Model parameters are numbers learned during training. An installed model uses those fixed values at inference time. Quantization reduces the number of bits used to represent weights, lowering storage and memory requirements.

In this project, Ollama runs as a separate local process. FastAPI sends it a small description of an already-authorized investigation. For example, a failed sign-in can be represented by the service, operation, identity type, outcome, error code and reference `E1`. The timestamp and actor alias remain in the evidence projection. The model can choose `check_sign_in` from the schema, and FastAPI renders the approved prose for that check. The React panel links `E1` back to the original investigation so an analyst can verify the observation.

~~~mermaid
flowchart LR
  A[Selected alert or incident] --> B[Authenticate and check scope]
  B --> C[Read linked records in anchor account]
  C --> D[Build local schema and typed evidence]
  D --> E[Ollama streams permitted values]
  E --> F[Validate values and evidence IDs]
  C --> G[Render recorded facts]
  F --> G
  G --> H[Show advisory and sign activity metadata]
~~~

Read [ai_evidence.py](../backend/ai_evidence.py) for the SQLAlchemy joins and projection and [ai_advice.py](../backend/ai_advice.py) for `envelope` and `validate`. Compare those functions with [ollama_local.py](../backend/ollama_local.py), where `generate` deals with the HTTP stream. Follow the queued state, cancellation and terminal audit in [ai_api.py](../backend/ai_api.py). The browser request and evidence breakdown live in [ai.tsx](../frontend/src/ai.tsx).

A hallucination is a claim without support in the available data. Schema validation rejects invented citation IDs and unexpected prose. A citation can still be unhelpful or incomplete if a model overlooks a relevant record. Prompt injection is an attempt to pass instructions through data. For example, event fields can contain text chosen by whoever made an API request. The model sees typed allowlisted fields, reference IDs and boolean flags instead of that text. Redaction protects the small display projection, and account and mode scoping determine which records can enter it.

Try a failed login case in the demo. Compare the observed outcomes, then check the interpretation for alternative explanations. Follow a reference back to its source and inspect the time and identity. Record the approval or MFA information you would need before classifying the alert. The advisory may suggest those checks, while the deterministic rule and human incident disposition remain the source of record.

Evaluate structured validity, factual accuracy, evidence coverage and relevance separately. Compare models on identical scenarios and include timeouts, provider failures, memory and interference with normal dashboard requests. [Architecture and source walkthrough](AI_ARCHITECTURE.md) · [Evaluation results](AI_EVALUATION.md)

## 20 Phase 5 interview questions

51. **What is a language model?** It estimates likely next tokens based on the preceding sequence. Repeating that prediction produces a response.
52. **How do model parameters differ from context tokens?** Parameters are learned numerical weights used for inference. Context tokens are the current input and output sequence processed by those weights.
53. **What is local inference?** A model runs on your computer or local server. CloudWatchtower sends typed evidence over loopback to Ollama, which loads the installed weights for generation.
54. **What does a context window bound?** It limits the tokens that fit in a request, including the messages and generated response. Applications size evidence and output so the trigger survives truncation.
55. **Why quantize a model?** Lower-precision weights tend to use less storage and memory. Benchmark the actual quantization for advice relevance and speed on the intended hardware.
56. **How do cold and warm model timings differ?** A cold-run model needs to load the weights and allocate inference state. A warm model can reuse resources already held in memory. CloudWatchtower requests unload after generation to reduce idle pressure.
57. **Why use structured outputs?** A defined schema gives the model a vocabulary and the application a contract. The server revalidates types, allowed values, citations and cross-field constraints.
58. **What is evidence grounding?** A factual statement points to an authorized recorded event that supports it. In this application a local citation such as `E2` maps directly to a projected event.
59. **What can still go wrong with valid citations?** A model can cite only the trigger, miss other relevant records or pick general advice. Track secondary coverage and the expected check alongside validity.
60. **What is prompt injection through logs?** An attacker-controlled field attempts to direct the model. Restricting prompts to typed fields and fixed choices removes the opportunity to act on the embedded prose.
61. **How is data minimization different from redaction?** Minimization selects fields the task requires. Redaction removes sensitive values within the remaining fields. Both reduce the evidence exposed to each component.
62. **Why use request-local evidence IDs?** Short references keep the prompt compact and hide original identifiers. The server verifies the IDs against the current authorized snapshot before rendering the records.
63. **Why scope by both mode and account?** Demo and live evidence belong to separate application scopes, and each AWS account supplies a separate evidence boundary. Matching an event ID alone may find evidence from either boundary.
64. **How does FastAPI cancel an inference?** A cancellation request checks job ownership, marks the job cancelled and cancels the coroutine waiting on Ollama. The HTTP stream closes and the job records a terminal outcome.
65. **Why combine a queue limit, concurrency and a user rate limit?** Concurrency bounds active model work. The queue caps waiting requests across users. The rate limit limits repeated submissions by one account.
66. **How should a SOC advisory handle possible business impact?** Use conditional language and tie the potential consequences to the recorded change. Confirm actual exposure or operational impact with additional evidence.
67. **What happens when the model output names an unknown reference?** Server validation rejects the entire advisory and records a rejected validation. The existing investigation remains available.
68. **What should an AI audit log retain?** Record actor, time, target, model, job, duration, validation, outcome and feedback. Keep evidence and generated content out of the metadata record.
69. **How would you compare two local models fairly?** Use the same fixtures and limits, disclose cold or warm starts, report rejected requests, and compare latency, memory, valid citations and relevant advice.
70. **Why keep the smallest acceptable model as a laptop default?** A model that fits the machine can keep interactive tasks responsive and reduce cold starts. Compare actual relevance and failure rates before moving to a larger model.

## Phase 5.1 measuring a performance regression

A performance regression is a measurable slowdown for the same work. Compare the same dataset, database version and settings, account, filters and request order. A laptop may have more cached data or less available memory from one run to the next. In CloudWatchtower, three old requests gave PostgreSQL medians between 0.71 and 6.97 seconds across runs. The controlled 100,000-event baseline used the first request, five warm-ups and 30 measured requests. Its median was 722 ms and its P95 was 1,569 ms. The first dashboard request took 1,909 ms. [Phase 5.1 measurements](PHASE_5_1_COMPLETION.md)

The **median** is the middle of the latency distribution. **P95** estimates the response time that 95% of requests finish within. With 30 samples and the nearest-rank definition, the sorted 29th sample is P95. A median can look acceptable while a subset of users experiences noticeably slower requests. Mean, minimum, maximum and standard deviation provide more context.

An **execution plan** shows how the database will find, join, aggregate and sort rows. A sequential scan reads through a table. That can be efficient when a dashboard needs almost every row. An index scan can go directly to a subset. The indexed service search retrieved only the first 51 matching index entries for a 50-record page. An index-only scan can skip reading table rows when PostgreSQL can verify visibility from its metadata. [Using EXPLAIN](https://www.postgresql.org/docs/current/using-explain.html)

In the baseline dashboard, PostgreSQL repeatedly scanned the event projection to build separate histograms. The timeline sorted 100,000 projected records and wrote temporary blocks to disk. Separate finding summaries repeated the same join. The optimization shares evidence reads across compatible aggregates, calculates related totals from the resulting counts, and leaves the small recent lists on their existing indexes.

**Connection pooling** reuses database connections. The dashboard runs its authenticated work in one request-scoped transaction, then returns the connection to the pool. A query can wait on a row lock, disk I/O, a free connection or CPU. Inspect activity during a slow request. The baseline PostgreSQL observer saw I/O waits and zero sampled blockers. A sampled wait report represents a snapshot of activity and can miss short events.

**Caching** saves previously computed results. PostgreSQL’s shared buffers and the operating system can retain data pages and make a warm request faster. CloudWatchtower computes each dashboard from the current scoped data. An application response cache would also need to account for visibility and filters, and invalidate when relevant records change. Query consolidation avoids that added state.

**Resource contention** occurs when activity shares a limited resource. Ollama’s runner holds model weights along with a context and buffers needed for generation. The stored model size is not the host memory usage. Measure time to first content, load time, inference duration and the isolated runner’s working set. Compare dashboard requests with AI disabled, enabled and idle, actively generating, and with the service unavailable.

For a local experiment, run the 10,000-event SQLite benchmark and inspect the JSON for median, P95, query count and response bytes. Run the same command again on a quiet machine using a new output filename. Use `--compare` with the first result. When investigating PostgreSQL, use `--explain` on the disposable run to check actual row counts and buffer reads. Keep machine-sensitive test targets separate from functional tests that check the contents of the dashboard.
