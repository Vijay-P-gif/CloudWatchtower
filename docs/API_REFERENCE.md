# Local API
Open http://127.0.0.1:8000/docs for the generated schema. Paths below start with /api/. Write requests use JSON and require the X-Tower header set to 1, including login and logout. The dashboard sends it. Use an approved loopback origin. No cross-origin grants are configured. The generated docs do not add the custom header automatically.

| Method | Path | Purpose |
|---|---|---|
| GET | health | Database readiness |
| POST | login, logout | Local cookie session |
| GET | status, settings, aws/status, aws/sync-history | Last collection and configuration |
| POST | aws/sync | Live admin only |
| GET | dashboard/{chart} | summary, timeline, services, severity or workspace |
| GET | {kind}, {kind}/{id} | events, findings, incidents, detections, notifications, reports, audit |
| PATCH | {kind}/{id} | Update status, owner, note or rule configuration |
| POST | incidents | finding, title and owner |
| POST | incidents/{id}/notes | text |
| POST | detections/{id}/test | Run synthetic fixtures without ingestion |
| POST | reports/generate?kind=Incident&fmt=pdf | Download PDF, CSV or JSON |
| GET | wazuh/health | Local TCP port check only |

Lists support q, offset, limit up to 250, sort and desc. The dashboard workspace returns an unpaged snapshot. 401 requires login, 403 indicates a permission or request guard, 409 marks disabled live mode, 422 signals validation failure and 429 requests a pause.

## Phase 2 endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | posture | Latest mode-scoped checks, status counts, score, coverage and inventory |
| POST | aws/posture | Admin-only live AWS posture scan |
| GET | settings or aws/status | Mode, polling status, latest collection and per-region successful synchronization |

The dashboard workspace includes the latest posture summary. Incident detail includes attributed notes and audit history. Incident updates accept Open, Investigating, Resolved, False Positive and Reopened. Legacy clients can pass Closed as an alias for Resolved.

## Phase 3 endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| GET | dashboard/overview | Filtered SQL aggregates, chart buckets and bounded recent records |
| GET | dashboard/options | Mode-scoped source and region choices |
| GET | system/health | Connectivity, freshness, collection history and coverage summary |
| GET | auth/options | Whether OIDC is configured |
| POST | oidc/start | Creates a browser-bound OIDC sign-in transaction |
| GET | oidc/callback | Provider callback, exchange and application session |
| GET, POST | users | Administrator user list and local user creation |
| PATCH | users/{id} | Administrator role and access updates, with session revocation |
| GET | audit/integrity | Administrator verification of the mode-scoped HMAC chain |

Authenticated record pages accept hours, region, source and value where applicable, alongside the existing pagination, search and sort fields. Detail endpoints support links=true to retrieve recent linked findings and evidence. Audit records and verification require the administrator role. Case history remains available to users who can read the case.
