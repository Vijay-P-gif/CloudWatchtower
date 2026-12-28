# Phase 4 SIEM operations

## Search and investigate

Open **Event Search**. Search uses exact values from event records. In live mode an account, actor, source IP or resource appears as a stable alias. Copy the alias displayed in the record. Select more than one filter to intersect them. A rule or severity applies to a related detection, while the event row shows its highest related severity.

Results use a time and row-ID cursor. A change to the filters or sort starts a new result set. The displayed time measures the server-side query and row preparation. Saved searches and the most recent 30 submissions belong to the signed-in user and the monitoring mode. The share-link button builds a link from a subset of standard service, region, date, severity, rule, outcome and case status fields. Private account, actor, IP, event and resource identifiers stay in the private search.

Open an event from results to pivot the timeline by identity, resource or source IP within its AWS account. A record with no known account stays on its own event. Choose a time window, expand the redacted JSON, and review related detections and incidents. Analysts can add notes. Incident ownership remains available in the normal incident editor.

## Correlation and coverage

CloudWatchtower applies eight correlation scenarios after detection. Each uses account-scoped evidence and independent rule settings. Administrators can change each window, threshold and enabled state. For previously collected data, use **Replay correlation rules** for a bounded historical interval. Existing correlations remain available for review when rules are disabled. Analysts can mark a correlation False Positive or link it to an existing incident. Creating a case requires a related detection finding; if an appropriate case already exists, linking reuses it.

Credential correlation works with pseudonymous key references extracted from newly parsed AWS events. Older events may lack this evidence. Context-only scenarios such as unusual regions and repeated resource alerts deliberately leave ATT&CK mappings empty when the signals do not establish a specific behavior.

**ATT&CK Coverage** shows the number of mapped CloudWatchtower rules, individual technique IDs and the rationale. These are maintained against Enterprise ATT&CK v20.2. Detection and correlation estimates concern observed behaviors and require investigation. [MITRE release history](https://attack.mitre.org/resources/updates/) · [Cloud account creation](https://attack.mitre.org/techniques/T1136/003/) · [Additional cloud roles](https://attack.mitre.org/techniques/T1098/003/) · [Additional cloud credentials](https://attack.mitre.org/techniques/T1098/001/) · [Cloud firewall](https://attack.mitre.org/techniques/T1686/001/) · [Cloud logging](https://attack.mitre.org/techniques/T1685/002/) · [Brute force](https://attack.mitre.org/techniques/T1110/)

## Exports

Select **Queue report** under Reports for large jobs, then monitor status and rows generated. Export downloads require the same authenticated owner and monitoring mode. During generation a worker claims a renewable lease. Another worker can retry a stale job after the lease expires. Cancel a queued or running job from the report list. The application periodically removes expired published files and stale staging files. Keep `REPORT_EXPORT_DIR` private to the backend operator.

CSV and JSON are encoded incrementally. PDF emits text pages one at a time and retains only the page references and byte offsets needed to finish the document. SQL results are fetched in batches. Each report records its generation time and evidence cap. Immediate downloads use the same bounded renderer. Large queued downloads also let the browser save the file directly.

## Audit checkpoints

The audit verifier checks the existing audit HMAC chain and compares it with separately saved checkpoints. The checkpoint journal uses a different HMAC key and records the verified head, signed count, legacy baseline digest, UTC time and previous checkpoint digest. Its database receipt lets the verifier detect a missing file; the latest authenticated file lets it detect a database rollback behind that head. The admin page shows verification history. System Health shows the verification status and freshness.

Configuration is local by default. Both checkpoint files and keys should sit in directories accessible only to the application operator. Windows uses the directory's ACLs. Keep a separate, protected backup of the signing keys and journal. Historical unsigned audit records are retained, identified by the migration cutoff and covered by a verified legacy digest after the first checkpoint.

| Environment setting | Default or meaning |
| --- | --- |
| `REPORT_MAX_ROWS` | 250,000 evidence rows. Valid values are capped at 500,000. |
| `REPORT_EXPORT_DIR` | Workspace `private/exports`. |
| `REPORT_EXPIRY_HOURS` | 24 hours. |
| `AUDIT_CHECKPOINT_DIR` | Workspace `private/audit-checkpoints`. |
| `AUDIT_CHECKPOINT_INTERVAL` | 900 seconds. At least 60 seconds. |
| `AUDIT_CHECKPOINT_KEY_FILE` | `.seal.key` inside the checkpoint directory, generated when first needed. |
| `AUDIT_CHECKPOINT_HMAC_KEY` | Optional 32-byte hexadecimal key injected from a backend secret store. |

Separate directories on the same computer still share the operating system and its administrators. Someone controlling the database, the journal and both keys is inside this development trust boundary. An independently controlled collector or write-only retention service that receives verified heads would improve rollback detection. CloudWatchtower creates the local checkpoint files only.
