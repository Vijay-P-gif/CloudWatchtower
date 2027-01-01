import json, hashlib, os, re
from datetime import datetime, UTC, timedelta, timezone


def region_list(value):
    return list(dict.fromkeys(r.strip() for r in value.split(",") if r.strip()))


regions = region_list(os.getenv("REGIONS", "ap-south-1")) or ["ap-south-1"]

S3_PAB_CONTRACT_ID = "aws.s3.bucket-public-access-block"
S3_PAB_CONTRACT_VERSION = 1
S3_PAB_SOURCE = "s3.amazonaws.com"
S3_PAB_EVENT = "PutBucketPublicAccessBlock"
S3_PAB_PROPERTIES = {
    "BlockPublicAcls": "s3.bucket_public_access_block.block_public_acls",
    "IgnorePublicAcls": "s3.bucket_public_access_block.ignore_public_acls",
    "BlockPublicPolicy": "s3.bucket_public_access_block.block_public_policy",
    "RestrictPublicBuckets": "s3.bucket_public_access_block.restrict_public_buckets",
}


def now():
    return datetime.now(UTC).replace(microsecond=0)


def stamp(value):
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if not isinstance(value, datetime):
        raise ValueError("Missing time")
    return value.replace(tzinfo=value.tzinfo or UTC).astimezone(UTC)


def obj(x):
    return x if isinstance(x, dict) else {}


def items(x):
    if isinstance(x, dict):
        x = x.get("items")
    return [obj(i) for i in x] if isinstance(x, list) else []


def mask(x):
    return hashlib.sha256(str(x).encode()).hexdigest()[:16] if x else None


def clean(x):
    if not isinstance(x, str) or not re.fullmatch(r"[\w.:/@+=-]{1,160}", x):
        return None
    return re.sub(r"\d{12}|(?:AKIA|ASIA)[A-Z0-9]{16}", "masked", x)


def exposed(p):
    for rule in items(p.get("ipPermissions")) or [p]:
        public = any(
            i.get("cidrIp") == "0.0.0.0/0" or i.get("cidrIpv6") == "::/0"
            for i in [rule]
            + items(rule.get("ipRanges"))
            + items(rule.get("ipv6Ranges"))
        )
        proto = str(rule.get("ipProtocol"))
        try:
            if public and (
                proto == "-1"
                or proto in ("6", "tcp")
                and any(
                    int(rule.get("fromPort")) <= port <= int(rule.get("toPort"))
                    for port in (22, 3389)
                )
            ):
                return True
        except (ValueError, TypeError):
            pass
    return False


def _bucket_public_access_property(
    event,
    property_name,
    *,
    event_id,
    event_time,
    account_id,
    subject_id,
):
    """Return one allowlisted, typed property record without retaining raw input."""
    property_id = (
        S3_PAB_PROPERTIES.get(property_name)
        if isinstance(property_name, str)
        else None
    )
    safe_property_name = (
        property_name
        if isinstance(property_name, str)
        and re.fullmatch(r"[A-Za-z][A-Za-z0-9]{0,63}", property_name)
        else "unsupported"
    )
    base = {
        "contract_id": S3_PAB_CONTRACT_ID,
        "contract_version": S3_PAB_CONTRACT_VERSION,
        "event_source": S3_PAB_SOURCE,
        "event_name": S3_PAB_EVENT,
        "subject_type": "s3_bucket",
        "subject_id": subject_id,
        "property_id": property_id or safe_property_name,
        "value_type": "boolean" if property_id else None,
        "presence_state": "unsupported" if property_id is None else "unavailable",
        "evidence_kind": "request_parameter",
        "evidence_reference": {
            "event_id": event_id,
            "event_time": event_time,
            "account_id": account_id,
        },
    }
    if property_id is None:
        return {**base, "unavailable_reason": "property_not_in_contract"}

    params = event.get("requestParameters")
    if not isinstance(params, dict):
        return {**base, "unavailable_reason": "request_parameters_not_object"}

    if not subject_id:
        return {**base, "unavailable_reason": "subject_identity_missing"}
    if not account_id:
        return {**base, "unavailable_reason": "account_identifier_missing"}
    if not event_id or not event_time:
        return {**base, "unavailable_reason": "source_reference_missing"}

    if "PublicAccessBlockConfiguration" not in params:
        if "publicAccessBlock" in params:
            return {**base, "unavailable_reason": "configuration_values_not_recorded"}
        return {**base, "unavailable_reason": "configuration_container_absent"}

    configuration = params["PublicAccessBlockConfiguration"]
    if not isinstance(configuration, dict):
        reason = (
            "configuration_container_null"
            if configuration is None
            else "configuration_container_not_object"
        )
        return {**base, "unavailable_reason": reason}

    if property_name not in configuration:
        return {**base, "presence_state": "absent"}
    value = configuration[property_name]
    if value is None:
        return {**base, "presence_state": "present_null", "normalized_value": None}
    if type(value) is not bool:
        return {**base, "unavailable_reason": "property_value_not_boolean"}
    return {**base, "presence_state": "present", "normalized_value": value}


def bucket_public_access_provenance(
    event, *, event_id, event_time, account_id, subject_id
):
    """Extract the four versioned S3 bucket PublicAccessBlock request properties."""
    if (
        not isinstance(event, dict)
        or event.get("eventSource") != S3_PAB_SOURCE
        or event.get("eventName") != S3_PAB_EVENT
    ):
        return []
    return [
        _bucket_public_access_property(
            event,
            name,
            event_id=event_id,
            event_time=event_time,
            account_id=account_id,
            subject_id=subject_id,
        )
        for name in S3_PAB_PROPERTIES
    ]


def parse(row, demo=False):
    e = obj(row).get("CloudTrailEvent", row)
    if isinstance(e, str):
        e = json.loads(e)
    if not isinstance(e, dict):
        raise ValueError("Invalid record")
    row = obj(row)
    t = stamp(e.get("eventTime") or row.get("EventTime"))
    identity = obj(e.get("userIdentity"))
    session = obj(identity.get("sessionContext"))
    p = obj(e.get("requestParameters"))
    resp = obj(e.get("responseElements"))
    actor = (
        identity.get("arn")
        or identity.get("userName")
        or identity.get("principalId")
        or identity.get("invokedBy")
        or row.get("Username")
    )
    resources = items(e.get("resources") or row.get("Resources"))
    ref = resources[0] if resources else {}
    target = next(
        (
            p[k]
            for k in "userName roleName groupName groupId bucketName accountId roleArn trailName name policyArn detectorId".split()
            if p.get(k)
        ),
        ref.get("ARN") or ref.get("ResourceName"),
    )
    name = clean(e.get("eventName") or row.get("EventName"))
    source = clean(e.get("eventSource") or row.get("EventSource"))
    code = clean(e.get("errorCode"))
    login = resp.get("ConsoleLogin")
    mfa = {"true": True, "false": False}.get(
        str(obj(session.get("attributes")).get("mfaAuthenticated")).lower()
    )
    if name == "ConsoleLogin" and source == "signin.amazonaws.com":
        mfa = {"yes": True, "no": False}.get(
            str(obj(e.get("additionalEventData")).get("MFAUsed")).lower(), mfa
        )
        if actor and "HIDDEN_DUE_TO_SECURITY_REASONS" in str(actor):
            actor = None
    failed = e.get("errorCode") or e.get("errorMessage") or login == "Failure"

    def label(v):
        return clean(v) if demo else mask(v)

    event_id = clean(e.get("eventID") or row.get("EventId"))
    if not event_id:
        raise ValueError("Missing event ID")
    result = dict(
        eventId=event_id,
        time=t.isoformat(),
        ist=t.astimezone(timezone(timedelta(hours=5, minutes=30))).isoformat(),
        name=name,
        source=source,
        region=clean(e.get("awsRegion")),
        account=mask(e.get("recipientAccountId") or identity.get("accountId")),
        category=clean(e.get("eventCategory")),
        type=clean(e.get("eventType")),
        identity=clean(identity.get("type")),
        actor=label(actor),
        role=label(obj(session.get("sessionIssuer")).get("arn")),
        ip=label(e.get("sourceIPAddress")),
        agent=label(e.get("userAgent")),
        readOnly=str(e.get("readOnly", "unknown")).lower()
        if str(e.get("readOnly")).lower() in ("true", "false")
        else None,
        mfa=mfa,
        error=code,
        message="Withheld" if e.get("errorMessage") else None,
        resource=label(target),
        resourceType=clean(ref.get("type") or ref.get("ResourceType")),
        resources=[label(i.get("ARN") or i.get("ResourceName")) for i in resources],
        login=login if login in ("Success", "Failure") else None,
        credential=mask(identity.get("accessKeyId")),
        issuedCredential=mask(obj(resp.get("accessKey")).get("accessKeyId"))
        if name == "CreateAccessKey" and source == "iam.amazonaws.com" and not failed
        else None,
        outcome="Recorded failure"
        if failed
        else "No recorded API error"
        if name and source
        else "Unknown outcome",
        admin=bool(
            re.fullmatch(
                r"arn:[^:]+:iam::aws:policy/AdministratorAccess",
                str(p.get("policyArn", "")),
            )
        ),
        disabled=p.get("enable") is False or p.get("status") == "Inactive",
        public=exposed(p),
        sensitive=bool(
            re.search("admin|security|breakglass", str(p.get("roleArn", "")), re.I)
        ),
    )
    if source == S3_PAB_SOURCE and name == S3_PAB_EVENT:
        result["typedEvidence"] = bucket_public_access_provenance(
            e,
            event_id=event_id,
            event_time=t.isoformat(),
            account_id=result["account"],
            subject_id=(
                label(p["bucketName"])
                if isinstance(p.get("bucketName"), str) and p["bucketName"]
                else None
            ),
        )
    return result


# Service, operations, urgency, review objective
definitions = """iam CreateUser Medium Verify onboarding approval
iam DeleteUser Medium Confirm offboarding and preserve history
iam AttachUserPolicy,AttachRolePolicy,AttachGroupPolicy Critical Check administrator grant against least privilege
iam CreatePolicyVersion,SetDefaultPolicyVersion,PutUserPolicy,PutRolePolicy High Compare effective permissions with baseline
iam CreateRole Medium Validate intended workload
iam UpdateAssumeRolePolicy High Inspect newly trusted principals
iam CreateAccessKey High Check key ownership and expiry plan
iam DeleteAccessKey,UpdateAccessKey Medium Check rotation schedule
iam DeactivateMFADevice High Verify account recovery request
* root High Check emergency access authorization
signin ConsoleLogin Medium Review login history and MFA evidence
* denied High Review concentrated authorization failures
cloudtrail StopLogging Critical Verify trail delivery continuity
cloudtrail DeleteTrail Critical Identify monitoring gaps
cloudtrail UpdateTrail,PutEventSelectors High Compare event coverage
guardduty UpdateDetector,DeleteDetector Critical Check regional detector state
monitoring DeleteAlarms,DisableAlarmActions High Verify alert routing
s3 PutBucketPolicy,DeleteBucketPolicy High Compare external grants
s3 DeleteBucketPublicAccessBlock,DeleteAccountPublicAccessBlock,DeletePublicAccessBlock,PutBucketPublicAccessBlock,PutAccountPublicAccessBlock,PutPublicAccessBlock,PutBucketAcl High Inspect effective public access controls
s3 DeleteBucket High Check deletion approval and recovery
s3 PutBucketEncryption,DeleteBucketEncryption Medium Verify encryption requirements
ec2 AuthorizeSecurityGroupIngress,RevokeSecurityGroupIngress,AuthorizeSecurityGroupEgress,RevokeSecurityGroupEgress,ModifySecurityGroupRules,CreateSecurityGroup,DeleteSecurityGroup Medium Review security group changes
ec2 AuthorizeSecurityGroupIngress High Review public SSH or RDP access
ec2 RunInstances Low Verify provisioning owner and cost
ec2 TerminateInstances Medium Check termination ticket and backups
* region Medium Confirm regional business need
* failures Medium Review repeated API errors
sts AssumeRole High Validate sensitive role session
* eligibility Informational Operational service error
* burst Medium Compare activity with automation schedule
iam grant Critical Investigate new user followed by administrator grant
* gap Critical Check logging change before sensitive activity
iam identity High Review related identity changes
signin repeated-login High Review repeated failed console sign-ins
signin ConsoleLogin High Review console sign-in recorded without MFA
cloudtrail StartLogging,CreateTrail Low Verify change to trail logging"""
levels = "Informational Low Medium High Critical".split()
rules = []
for i, line in enumerate(definitions.splitlines(), 1):
    service, ops, level, title = line.split(" ", 3)
    rules.append(
        dict(
            id=i,
            name=title,
            category=service,
            operations=ops.split(","),
            severity=level,
            enabled=True,
            version=2 if i in (12, 19, 22) else 1,
            description=f"{service} / {ops}",
            confidence="Context required",
            falsePositive="Approved maintenance or automation",
            guidance="Requires account eligibility review"
            if i == 29
            else title + ". Compare actor, time and target with approved work.",
            remediation="Check service availability with account owner"
            if i == 29
            else "Verify current state. If unauthorized, escalate and coordinate rollback with owner.",
            condition={
                3: "AdministratorAccess",
                8: "Deleted or inactive",
                11: "Recorded failure",
                12: "Denied threshold",
                16: "Deleted or disabled",
                23: "Public TCP 22 or 3389 or all protocols",
                26: "Outside expected regions",
                27: "Failure threshold",
                28: "Role name contains admin, security or breakglass",
                29: "SubscriptionRequiredException",
                30: "Management volume threshold",
                31: "Same user within window",
                32: "Same account within window",
                33: "Same actor within window",
                34: "Failed console sign-in threshold by actor or source IP",
                35: "Successful ConsoleLogin with MFA explicitly recorded as unused",
            }.get(i, ops),
        )
    )


def window_seconds():
    return max(1, int(os.getenv("WINDOW", 600)))


def failed_sign_in(event):
    return (
        event["source"] == "signin.amazonaws.com"
        and event["name"] == "ConsoleLogin"
        and event["outcome"] == "Recorded failure"
    )


def matches(e, prior):
    op = e["name"]
    ids = {
        r["id"]: [e]
        for r in rules
        if e["source"] == r["category"] + ".amazonaws.com" and op in r["operations"]
    }
    for i, ok in [
        (3, e["admin"]),
        (8, op == "DeleteAccessKey" or e["disabled"]),
        (11, e["outcome"] == "Recorded failure"),
        (16, op == "DeleteDetector" or e["disabled"]),
        (23, e["public"]),
        (28, e["sensitive"]),
        (35, e["login"] == "Success" and e["mfa"] is False),
    ]:
        if not ok:
            ids.pop(i, None)
    if e["identity"] == "Root":
        ids[10] = [e]
    if e["region"] and e["region"] not in region_list(
        os.getenv("EXPECTED_REGIONS", ",".join(regions))
    ):
        ids[26] = [e]
    if e["error"] == "SubscriptionRequiredException":
        ids[29] = [e]
    current = stamp(e["time"])
    window = window_seconds()
    recent = [
        a
        for a in prior
        if a["account"] == e["account"]
        and 0 <= (current - stamp(a["time"])).total_seconds() <= window
    ]
    same = [a for a in recent if e["actor"] and a["actor"] == e["actor"]]
    for i, test, n in [
        (
            12,
            lambda a: any(
                marker in (a["error"] or "")
                for marker in (
                    "AccessDenied",
                    "UnauthorizedOperation",
                    "AuthorizationError",
                )
            ),
            3,
        ),
        (27, lambda a: a["outcome"] == "Recorded failure", 4),
        (30, lambda a: a["category"] == "Management", 20),
    ]:
        batch = [a for a in same + [e] if test(a)]
        if e["actor"] and test(e) and len(batch) == int(os.getenv(f"LIMIT_{i}", n)):
            ids[i] = batch
    if failed_sign_in(e):
        # AWS sometimes withholds invalid usernames. Only correlate those attempts by source.
        key = "actor" if e["actor"] else "ip"
        batch = [
            a
            for a in recent
            if (
                failed_sign_in(a)
                and (key == "actor" or not a["actor"])
                and a[key] == e[key]
            )
        ] + [e]
        if e[key] and len(batch) == max(2, int(os.getenv("LIMIT_34", 3))):
            ids[34] = batch

    def link(i, group, check):
        for a in reversed(group):
            if a["outcome"] == "No recorded API error" and check(a):
                ids[i] = [a, e]
                break

    if e["outcome"] == "No recorded API error":
        if 3 in ids and op == "AttachUserPolicy" and e["resource"]:
            link(
                31,
                recent,
                lambda a: (
                    a["source"] == e["source"]
                    and a["name"] == "CreateUser"
                    and a["resource"] == e["resource"]
                ),
            )
        if ids.keys() & {3, 4, 6, 9, 18, 19, 23}:
            link(
                32,
                recent,
                lambda a: (
                    a["source"] == "cloudtrail.amazonaws.com"
                    and a["name"] in ("StopLogging", "UpdateTrail", "DeleteTrail")
                ),
            )
        if ids.keys() & set(range(1, 10)):
            link(
                33,
                same,
                lambda a: a["source"] == e["source"] and a["readOnly"] == "false",
            )
    return ids


def fixtures():
    start = now() - timedelta(hours=12)
    sequence = (
        [
            ("cloudtrail", "StopLogging"),
            ("iam", "CreateUser"),
            ("iam", "AttachUserPolicy"),
            ("s3", "PutBucketPolicy"),
            ("ec2", "AuthorizeSecurityGroupIngress"),
        ]
        + [("iam", "ListUsers")] * 4
        + [("signin", "ConsoleLogin"), ("cloudshell", "CreateEnvironment")]
    )
    for i in range(251):
        service, name = (
            sequence[i - 240]
            if i >= 240
            else [
                ("ec2", "DescribeInstances"),
                ("s3", "ListBuckets"),
                ("iam", "ListRoles"),
                ("sts", "GetCallerIdentity"),
                ("signin", "ConsoleLogin"),
            ][(i * i + i // 5) % 5]
        )
        e = dict(
            eventID=f"lab-{i}",
            eventTime=(
                start
                + timedelta(seconds=i * 174 if i < 240 else 42400 + (i - 240) * 66)
            ).isoformat(),
            eventSource=service + ".amazonaws.com",
            eventName=name,
            awsRegion=regions[0],
            recipientAccountId="lab",
            eventCategory="Management",
            eventType="AwsConsoleSignIn" if service == "signin" else "AwsApiCall",
            sourceIPAddress=f"192.0.2.{1 + i % 6 if i < 240 else 8}",
            userIdentity=dict(
                type="IAMUser", userName=f"lab-{i % 6}" if i < 240 else "lab-ops"
            ),
            readOnly=i < 240 or name == "ListUsers",
        )
        if i in (241, 242):
            e["requestParameters"] = dict(userName="lab-new")
        if i == 242:
            e["requestParameters"]["policyArn"] = (
                "arn:aws:iam::aws:policy/AdministratorAccess"
            )
        if i == 243:
            e["requestParameters"] = dict(bucketName="lab-archive")
        if i == 244:
            e["requestParameters"] = dict(
                groupId="sg-lab",
                ipPermissions=dict(
                    items=[
                        dict(
                            ipProtocol="tcp",
                            fromPort=22,
                            toPort=22,
                            ipRanges=dict(items=[dict(cidrIp="0.0.0.0/0")]),
                        )
                    ]
                ),
            )
        if 245 <= i <= 248 or (i < 240 and i % 31 == 0 and service != "signin"):
            e["errorCode"] = "AccessDenied"
        if service == "signin":
            e["responseElements"] = dict(
                ConsoleLogin="Failure" if i == 249 or i % 17 == 0 else "Success"
            )
        if i == 250:
            e["errorCode"] = "SubscriptionRequiredException"
        yield dict(CloudTrailEvent=json.dumps(e))
