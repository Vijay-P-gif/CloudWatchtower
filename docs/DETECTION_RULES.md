# Detection catalog
backend/events.py defines the rules. A match asks for investigation. An unsuccessful sensitive API request is normally lowered to Low. The UI preserves the triggering outcome separately. Correlations require no recorded error on the linked change operations. Confidence requires context. MITRE mappings were left unset pending a verified mapping review.

Rules run on ingestion. Admin changes affect future evidence. The synthetic rule tester evaluates the active code against an offline batch without inserting rows. A zero means the generated batch did not exercise that condition. Use the parametrized tests for individual cases.

Defaults use a 600-second WINDOW and thresholds LIMIT_12=3, LIMIT_27=4 and LIMIT_30=20 per actor and account. Configure EXPECTED_REGIONS independently. The local inbox uses ALERT_LEVEL=High and COOLDOWN=300 seconds per rule. Sent notifications are not resent through the CLI. External delivery requires explicit environment configuration and manual invocation of notify.py with an inbox ID and channel. Inspect integrations.py before enabling. Retries can duplicate delivery after an ambiguous network failure. No external delivery was tested.

Service operation names are checked against Botocore models where applicable. Field assumptions use [CloudTrail records](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html), [CloudWatch API logging](https://docs.aws.amazon.com/AmazonCloudWatch/latest/monitoring/logging_cw_api_calls.html), [S3 logging](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html) and [CloudShell logging](https://docs.aws.amazon.com/cloudshell/latest/userguide/logging-and-monitoring.html). Service models cannot verify every emitted CloudTrail spelling or field shape. Validate against approved sanitized records before using these rules operationally.

| ID | Review | Service and event | Additional condition | Default |
|---|---|---|---|---|
| 1 | Verify onboarding approval | iam / CreateUser | CreateUser | Medium |
| 2 | Confirm offboarding and preserve history | iam / DeleteUser | DeleteUser | Medium |
| 3 | Check administrator grant against least privilege | iam / AttachUserPolicy,AttachRolePolicy,AttachGroupPolicy | AdministratorAccess | Critical |
| 4 | Compare effective permissions with baseline | iam / CreatePolicyVersion,SetDefaultPolicyVersion,PutUserPolicy,PutRolePolicy | CreatePolicyVersion,SetDefaultPolicyVersion,PutUserPolicy,PutRolePolicy | High |
| 5 | Validate intended workload | iam / CreateRole | CreateRole | Medium |
| 6 | Inspect newly trusted principals | iam / UpdateAssumeRolePolicy | UpdateAssumeRolePolicy | High |
| 7 | Check key ownership and expiry plan | iam / CreateAccessKey | CreateAccessKey | High |
| 8 | Check rotation schedule | iam / DeleteAccessKey,UpdateAccessKey | Deleted or inactive | Medium |
| 9 | Verify account recovery request | iam / DeactivateMFADevice | DeactivateMFADevice | High |
| 10 | Check emergency access authorization | * / root | root | High |
| 11 | Review login history and MFA evidence | signin / ConsoleLogin | Recorded failure | Medium |
| 12 | Review concentrated authorization failures | * / denied | Denied threshold | High |
| 13 | Verify trail delivery continuity | cloudtrail / StopLogging | StopLogging | Critical |
| 14 | Identify monitoring gaps | cloudtrail / DeleteTrail | DeleteTrail | Critical |
| 15 | Compare event coverage | cloudtrail / UpdateTrail,PutEventSelectors | UpdateTrail,PutEventSelectors | High |
| 16 | Check regional detector state | guardduty / UpdateDetector,DeleteDetector | Deleted or disabled | Critical |
| 17 | Verify alert routing | monitoring / DeleteAlarms,DisableAlarmActions | DeleteAlarms,DisableAlarmActions | High |
| 18 | Compare external grants | s3 / PutBucketPolicy,DeleteBucketPolicy | PutBucketPolicy,DeleteBucketPolicy | High |
| 19 | Inspect effective public access controls | s3 / DeleteBucketPublicAccessBlock,DeletePublicAccessBlock | DeleteBucketPublicAccessBlock,DeletePublicAccessBlock | High |
| 20 | Check deletion approval and recovery | s3 / DeleteBucket | DeleteBucket | High |
| 21 | Verify encryption requirements | s3 / PutBucketEncryption,DeleteBucketEncryption | PutBucketEncryption,DeleteBucketEncryption | Medium |
| 22 | Review ingress changes | ec2 / AuthorizeSecurityGroupIngress,RevokeSecurityGroupIngress | AuthorizeSecurityGroupIngress,RevokeSecurityGroupIngress | Medium |
| 23 | Review public SSH or RDP access | ec2 / AuthorizeSecurityGroupIngress | Public TCP 22 or 3389 or all protocols | High |
| 24 | Verify provisioning owner and cost | ec2 / RunInstances | RunInstances | Low |
| 25 | Check termination ticket and backups | ec2 / TerminateInstances | TerminateInstances | Medium |
| 26 | Confirm regional business need | * / region | Outside expected regions | Medium |
| 27 | Review repeated API errors | * / failures | Failure threshold | Medium |
| 28 | Validate sensitive role session | sts / AssumeRole | Role name contains admin, security or breakglass | High |
| 29 | Operational service error | * / eligibility | SubscriptionRequiredException | Informational |
| 30 | Compare activity with automation schedule | * / burst | Management volume threshold | Medium |
| 31 | Investigate new user followed by administrator grant | iam / grant | Same user within window | Critical |
| 32 | Check logging change before sensitive activity | * / gap | Same account within window | Critical |
| 33 | Review related identity changes | iam / identity | Same actor within window | High |

## Phase 2 additions

| ID | Review | Condition | Default |
| --- | --- | --- | --- |
| 34 | Repeated failed console sign-ins | Three failed ConsoleLogin events in the correlation window for an account and actor. For withheld actors the collector correlates by source IP. | High |
| 35 | Console sign-in without MFA | Successful ConsoleLogin explicitly records MFA as unused. Missing or unclear MFA fields leave the rule unmatched. | High |
| 36 | Trail logging change | CloudTrail StartLogging or CreateTrail. The change prompts a review of expected coverage. | Low |

The thresholds for rules 12, 27, 30 and 34 are configurable independently. WINDOW controls the shared lookback. Rule 12 recognizes AccessDenied, UnauthorizedOperation and AuthorizationError variants. Rule 19 now checks public access block changes at the S3 account and bucket levels and bucket ACL updates. Rule 22 covers ingress, egress, rule modification and security group creation or deletion. [AWS console sign-in fields](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html) · [S3 CloudTrail operation names](https://docs.aws.amazon.com/AmazonS3/latest/userguide/cloudtrail-logging-s3-info.html)

Admins can adjust default severity and enablement in Detection Rules. Existing investigation decisions and recorded alert severities are retained. Alert evidence describes observed activity for investigation. An analyst decides whether an incident is confirmed.
