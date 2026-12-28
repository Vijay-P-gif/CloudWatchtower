# Live AWS setup

Use a preauthorized AWS CLI profile and renew it through your organization's existing AWS sign-in workflow. CloudWatchtower uses STS to identify the account and keeps AWS credentials on the host.

~~~powershell
Set-Location "$env:USERPROFILE\CloudWatchtower"
$env:MODE = 'live'
$env:DATABASE_URL = 'sqlite:///live.db'
$env:AWS_PROFILE = 'cloudwatchtower'
$env:REGIONS = 'ap-south-1'
$env:EXPECTED_REGIONS = 'ap-south-1'
$env:CLOUDTRAIL_AUTO_POLL = '1'
.\.cw\Scripts\python.exe scripts\local.py
~~~

Use a distinct database for each live account. Admins can request a CloudTrail sync in **Settings** and a configuration scan in **Security Posture**. Automatic polling is disabled by default.

Start the launcher once to apply migrations before using the CLI. Use the same settings in both shells. Start in the backend directory so a relative SQLite URL resolves to the same database.

~~~powershell
Set-Location "$env:USERPROFILE\CloudWatchtower\backend"
..\.cw\Scripts\python.exe collector.py --limit 200 --poll
~~~

Omit --poll for a single pass. Optional --start and --end accept ISO UTC timestamps. When both --name and --source are set, AWS evaluates one and the collector evaluates the other. Bounded manual lookups leave the incremental cursor untouched. Run one scheduled collector per database.

## Read permissions

Replace the example account ID and regions in the policy. Narrow resource ARNs to the known buckets and trails where possible. An organization trail may require its own ARN and authorization. [IAM policy example](../infrastructure/aws-readonly-policy.json) · [CloudTrail actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_cloudtrail.html) · [S3 actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html) · [IAM actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_iam.html)

## Coverage

CloudTrail LookupEvents covers up to 90 days of regional management history. Some sign-in events appear in regions outside the configured list. Choose regions based on where the account emits events. [LookupEvents limits](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_LookupEvents.html) · [AWS sign-in event regions](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html)

Posture reads S3 general-purpose buckets, IAM users and access keys, EC2 security groups and EBS volumes, RDS instances, and CloudTrail trails. S3 checks bucket ACLs, bucket policy and available Block Public Access configuration. RDS checks the public-accessibility configuration flag. CloudTrail checks the logging status of visible trails. [S3 Block Public Access](https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html) · [CloudTrail trail status](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_GetTrailStatus.html)

**Fail** indicates an observed configuration that warrants review. **Unknown** indicates unavailable evidence. **Not applicable** means AWS successfully returned zero applicable resources.
