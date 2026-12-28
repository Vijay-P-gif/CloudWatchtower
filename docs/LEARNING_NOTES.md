# Learn by following one request
Start with a synthetic AttachUserPolicy record and open backend/events.py, store.py, main.py and frontend/src/main.tsx side by side.

## Read the parser line by line
- `def parse(row, demo=False)` defines a reusable function. Its safer default hides identifiers.
- `e = obj(row).get("CloudTrailEvent", row)` chooses the inner event when AWS wraps a record in another dictionary. A plain export uses the original input.
- `if isinstance(e, str)` asks whether the value is still JSON text.
- `e = json.loads(e)` converts that text into Python objects. Invalid JSON raises an exception.
- `if not isinstance(e, dict)` rejects arrays, null and scalar records before accessing their fields.
- `row = obj(row)` ensures outer lookup metadata can be accessed safely.
- `t = stamp(...)` tries the inner timestamp and then the outer timestamp. The helper parses ISO text, assumes UTC for naive values and converts offsets to UTC.
- `identity = obj(e.get("userIdentity"))` safely handles an absent identity. Session context can identify the role issuer and MFA claim.
- `p = obj(e.get("requestParameters"))` gives the detector access to the request. Only selected derived fields survive normalization.
- `code = clean(e.get("errorCode"))` retains a limited error label. Raw messages are withheld.
- `event_id = clean(...)` preserves the evidence link. A missing ID raises an error to prevent unreliable merging.
- `return dict(...)` constructs a new minimized record. The caller chooses when to persist it.

## Read the write path
1. `with engine.begin() as c` starts a transaction. A successful exit commits. An exception rolls back.
2. `sorted(batch, key=lambda x: x["time"])` processes the oldest UTC record first. The small anonymous function returns the ordering key.
3. `select(events.c.id)` asks SQLAlchemy for only the event ID. Conditions supply bound parameters and include the mode and scoped key.
4. `continue` skips a duplicate. A database uniqueness constraint provides another safeguard.
5. `matches(e, prior).items()` yields a rule number and the records supporting it. A previous CreateUser with the same target is meaningful for an administrator attachment.
6. `add(...)` inserts a finding. The original rule version, severity, guidance and evidence remain available even if configuration later changes.

## Why each phase exists
Use the last column as a short interview answer. The project status and test report record the actual failures and corrections for each phase.

| Phase | Business use and flow | Verify and explain |
|---|---|---|
| 1 | Audit avoids replacing working tools | Explain why the absolute CLI path mattered |
| 2 | Dependency isolation makes installs repeatable | Show the Python pins and npm lock |
| 3 | Inventory regional activity without changing AWS | Explain the cap, overlap and checkpoint |
| 4 | Consistent evidence makes different services comparable | Inspect UTC, IST, null MFA and outcome |
| 5 | Rules turn raw activity into review priorities | Follow the two-event IAM example |
| 6 | Durable SQL relations preserve investigation history | Trace finding to event and note to case |
| 7 | Authenticated APIs separate reader and operator duties | Compare viewer and analyst tests |
| 8 | Charts help prioritize analyst attention | Narrow the time range and compare counts |
| 9 | A SIEM can consolidate multiple sources | Explain why the fixture does not prove indexing |
| 10 | Infrastructure code makes a design reviewable | Inspect encryption and delivery conditions without applying |
| 11 | Reports support handover | Inspect evidence IDs and withheld notes |
| 12 | Cooldowns reduce alert fatigue | Review the inbox and mocked delivery test |
| 13 | Synthetic data permits repeatable training | Search for lab-new without changing IAM |
| 14 | Automated checks catch regressions | Run pytest and browser test independently |
| 15 | Minimized data reduces disclosure risk | Explain why a hash can still be guessable |
| 16 | Packaging makes startup predictable | Compare host and Compose boundaries |
| 17 | Documentation helps another engineer reproduce results | Follow the install and troubleshooting guides |
| 18 | Practice builds accurate technical explanations | Rehearse the scripts in PRACTICE.md |

## Common mistakes
A successful STS call only establishes an identity. It cannot guarantee S3 access. A missing error field leaves uncertainty about the business outcome. A detector match is a reason for review. It requires additional evidence before declaring an incident. The real S3 eligibility limitation and synthetic CloudShell case illustrate why operational errors need separate classification.
