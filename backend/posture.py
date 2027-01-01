"""Read-only inventory and configuration evidence for a single AWS account."""

import os
from collections import Counter
from threading import Lock

from botocore.exceptions import ClientError
from sqlalchemy import select

import store
from collector import client, error_code, open_session
from events import mask, now, regions, stamp
from schema import posture_runs

CONTROLS = {
    "S3-PUBLIC": (
        "S3 public access",
        "S3 bucket",
        "High",
        "Review bucket policy and ACL grants and enforce S3 Block Public Access where appropriate.",
    ),
    "IAM-MFA": (
        "IAM user MFA",
        "IAM user",
        "High",
        "Enroll MFA for the IAM user and review whether long-lived user access is needed.",
    ),
    "SG-REMOTE": (
        "Unrestricted SSH or RDP",
        "Security group",
        "High",
        "Limit SSH and RDP ingress to approved networks or managed access paths.",
    ),
    "EBS-ENCRYPTION": (
        "EBS encryption",
        "EBS volume",
        "Medium",
        "Plan a migration to an encrypted volume and enable encryption by default.",
    ),
    "RDS-PUBLIC": (
        "RDS public accessibility",
        "RDS instance",
        "High",
        "Review network dependencies and move the instance to private access.",
    ),
    "TRAIL-LOGGING": (
        "CloudTrail logging",
        "CloudTrail trail",
        "High",
        "Verify trail coverage and restore approved logging and delivery.",
    ),
    "IAM-KEY-AGE": (
        "IAM access key age",
        "IAM access key",
        "Medium",
        "Review active use, rotate aged keys and prefer short-lived credentials.",
    ),
}
GLOBAL = {"S3-PUBLIC", "IAM-MFA", "IAM-KEY-AGE"}
PAB_PROPERTIES = {
    "BlockPublicAcls": "s3.bucket_public_access_block.block_public_acls",
    "IgnorePublicAcls": "s3.bucket_public_access_block.ignore_public_acls",
    "BlockPublicPolicy": "s3.bucket_public_access_block.block_public_policy",
    "RestrictPublicBuckets": "s3.bucket_public_access_block.restrict_public_buckets",
}
LIMITS = (
    "One account and configured regions. Inventory covers the resource types listed here. "
    "S3 covers general-purpose bucket policies and bucket ACLs, not individual objects, access points or independent network paths. "
    "RDS public accessibility is a configuration flag; CloudTrail status does not verify delivery or selectors."
)
scan_lock = Lock()


def observation(code, region, status, reason, resource=None, home=None):
    title, kind, severity, remediation = CONTROLS[code]
    return dict(
        code=code,
        name=title,
        type=kind,
        region=region,
        status=status,
        reason=reason,
        resource=resource,
        homeRegion=home or region,
        severity=severity,
        remediation=remediation,
    )


def assessment(code, region, resource, fails, evidence, home=None):
    status = "Unknown" if fails is None else "Fail" if fails else "Pass"
    return observation(code, region, status, evidence, resource, home)


def pages(api, operation, field, **params):
    for page in api.get_paginator(operation).paginate(**params):
        yield from page.get(field, [])


def read(action, missing=None, fallback=None, **params):
    try:
        return action(**params)
    except ClientError as exc:
        if error_code(exc) == missing:
            return fallback
        raise


def bucket_public(s3, bucket, account, account_config, account_error, bucket_config=None):
    params = dict(Bucket=bucket, ExpectedBucketOwner=account)
    if bucket_config is None:
        config = read(
            s3.get_public_access_block, "NoSuchPublicAccessBlockConfiguration", {}, **params
        )
        bucket_config = config.get("PublicAccessBlockConfiguration", {})
    ignore_acl = bucket_config.get("IgnorePublicAcls") or account_config.get(
        "IgnorePublicAcls"
    )
    restrict_policy = bucket_config.get("RestrictPublicBuckets") or account_config.get(
        "RestrictPublicBuckets"
    )
    if ignore_acl and restrict_policy:
        return (
            False,
            "Effective Block Public Access neutralizes public bucket policy and ACL grants.",
        )
    policy = (
        {}
        if restrict_policy
        else read(
            s3.get_bucket_policy_status,
            "NoSuchBucketPolicy",
            {"PolicyStatus": {"IsPublic": False}},
            **params,
        )
    )
    public_policy = policy.get("PolicyStatus", {}).get("IsPublic")
    if not restrict_policy and not isinstance(public_policy, bool):
        return None, "Bucket policy status unavailable."
    if not ignore_acl:
        acl = s3.get_bucket_acl(**params)
        if "Grants" not in acl:
            return None, "Bucket ACL grants unavailable."
        public_acl = any(
            grant.get("Grantee", {}).get("URI", "").split("/")[-1]
            in ("AllUsers", "AuthenticatedUsers")
            for grant in acl["Grants"]
        )
    else:
        public_acl = False
    if (public_policy or public_acl) and account_error:
        return None, "Account Block Public Access unavailable (" + account_error + ")."
    if public_policy or public_acl:
        return (
            True,
            "Public bucket policy or ACL grant observed under the inspected controls.",
        )
    return (
        False,
        "Inspected configuration showed no effective public bucket policy or ACL grant.",
    )


def bucket_state_observation(s3, bucket, account, home_region, endpoint_region):
    """Capture only the typed bucket-level response from the existing read-only GET."""
    observed_at = None
    try:
        response = s3.get_public_access_block(
            Bucket=bucket,
            ExpectedBucketOwner=account,
        )
        observed_at = now().isoformat()
    except ClientError as exc:
        observed_at = now().isoformat()
        if error_code(exc) == "NoSuchPublicAccessBlockConfiguration":
            return {
                "contract_id": "aws.s3.bucket-public-access-block-observation",
                "contract_version": 1,
                "source_operation": "s3:GetPublicAccessBlock",
                "account_id": mask(account),
                "bucket_id": mask(bucket),
                "home_region": home_region,
                "endpoint_region": endpoint_region,
                "observed_at": observed_at,
                "status": "configuration_absent",
                "unavailable_reason": "bucket_configuration_not_configured",
                "properties": [],
            }, {}
        return {
            "contract_id": "aws.s3.bucket-public-access-block-observation",
            "contract_version": 1,
            "source_operation": "s3:GetPublicAccessBlock",
            "account_id": mask(account),
            "bucket_id": mask(bucket),
            "home_region": home_region,
            "endpoint_region": endpoint_region,
            "observed_at": observed_at,
            "status": "unavailable",
            "unavailable_reason": error_code(exc),
            "properties": [],
        }, None
    except Exception as exc:
        return {
            "contract_id": "aws.s3.bucket-public-access-block-observation",
            "contract_version": 1,
            "source_operation": "s3:GetPublicAccessBlock",
            "account_id": mask(account),
            "bucket_id": mask(bucket),
            "home_region": home_region,
            "endpoint_region": endpoint_region,
            "observed_at": now().isoformat(),
            "status": "unavailable",
            "unavailable_reason": error_code(exc),
            "properties": [],
        }, None

    configuration = response.get("PublicAccessBlockConfiguration")
    if not isinstance(configuration, dict):
        return {
            "contract_id": "aws.s3.bucket-public-access-block-observation",
            "contract_version": 1,
            "source_operation": "s3:GetPublicAccessBlock",
            "account_id": mask(account),
            "bucket_id": mask(bucket),
            "home_region": home_region,
            "endpoint_region": endpoint_region,
            "observed_at": observed_at,
            "status": "unavailable",
            "unavailable_reason": "configuration_response_not_object",
            "properties": [],
        }, None

    properties = []
    for name, identifier in PAB_PROPERTIES.items():
        item = {
            "property_id": identifier,
            "value_type": "boolean",
        }
        if name not in configuration:
            item.update(
                presence_state="unavailable",
                unavailable_reason="response_property_missing",
            )
        elif configuration[name] is None:
            item.update(presence_state="present_null", normalized_value=None)
        elif type(configuration[name]) is bool:
            item.update(presence_state="present", normalized_value=configuration[name])
        else:
            item.update(
                presence_state="unavailable",
                unavailable_reason="response_property_not_boolean",
            )
        properties.append(item)
    return {
        "contract_id": "aws.s3.bucket-public-access-block-observation",
        "contract_version": 1,
        "source_operation": "s3:GetPublicAccessBlock",
        "account_id": mask(account),
        "bucket_id": mask(bucket),
        "home_region": home_region,
        "endpoint_region": endpoint_region,
        "observed_at": observed_at,
        "status": "observed",
        "properties": properties,
    }, configuration


def buckets(session, region, account):
    api = client(session, "s3", region)
    account_error = None
    try:
        control = client(session, "s3control", region)
        config = read(
            control.get_public_access_block,
            "NoSuchPublicAccessBlockConfiguration",
            {},
            AccountId=account,
        ).get("PublicAccessBlockConfiguration", {})
    except Exception as exc:
        config, account_error = {}, error_code(exc)
    for bucket in pages(api, "list_buckets", "Buckets", MaxBuckets=100):
        name = bucket["Name"]
        home = bucket.get("BucketRegion") or "global"
        endpoint = home if home != "global" else region
        s3 = client(session, "s3", endpoint) if endpoint != region else api
        state, bucket_config = bucket_state_observation(s3, name, account, home, endpoint)
        if state["status"] == "unavailable":
            fails, reason = None, "Bucket Public Access Block observation unavailable (" + state["unavailable_reason"] + ")."
        else:
            try:
                fails, reason = bucket_public(
                    s3,
                    name,
                    account,
                    config,
                    account_error,
                    bucket_config=bucket_config,
                )
            except Exception as exc:
                fails, reason = None, error_code(exc)
        yield assessment("S3-PUBLIC", home, mask(name), fails, reason) | {
            "stateObservation": state
        }


def mfa_devices(api, user):
    ref = mask(user["Arn"])
    try:
        enabled = (
            next(
                pages(api, "list_mfa_devices", "MFADevices", UserName=user["UserName"]),
                None,
            )
            is not None
        )
        result = assessment(
            "IAM-MFA",
            "global",
            ref,
            not enabled,
            "MFA device registered." if enabled else "No MFA device listed.",
        )
    except Exception as exc:
        result = assessment("IAM-MFA", "global", ref, None, error_code(exc))
    yield result


def access_keys(api, user, age_limit):
    try:
        for key in pages(
            api, "list_access_keys", "AccessKeyMetadata", UserName=user["UserName"]
        ):
            age = (now() - stamp(key["CreateDate"])).days
            active = key["Status"] == "Active"
            yield assessment(
                "IAM-KEY-AGE",
                "global",
                mask(key["AccessKeyId"]),
                active and age >= age_limit,
                f"{key['Status']} key, {age} days old; threshold {age_limit} days.",
            ) | {"identity": mask(user["Arn"])}
    except Exception as exc:
        yield observation(
            "IAM-KEY-AGE",
            "global",
            "Unknown",
            "Key enumeration unavailable (" + error_code(exc) + ").",
        ) | {"identity": mask(user["Arn"])}


def open_ports(group):
    ports = set()
    for rule in group.get("IpPermissions", []):
        public = any(
            entry.get(cidr) == target
            for field, cidr, target in (
                ("IpRanges", "CidrIp", "0.0.0.0/0"),
                ("Ipv6Ranges", "CidrIpv6", "::/0"),
            )
            for entry in rule.get(field, [])
        )
        if not public:
            continue
        protocol = str(rule.get("IpProtocol"))
        if protocol == "-1":
            ports.update((22, 3389))
        elif protocol in ("6", "tcp"):
            ports.update(
                port
                for port in (22, 3389)
                if rule["FromPort"] <= port <= rule["ToPort"]
            )
    return sorted(ports)


def regional_resources(session, region, code):
    service, operation, field, key = {
        "SG-REMOTE": ("ec2", "describe_security_groups", "SecurityGroups", "GroupId"),
        "EBS-ENCRYPTION": ("ec2", "describe_volumes", "Volumes", "VolumeId"),
        "RDS-PUBLIC": ("rds", "describe_db_instances", "DBInstances", "DBInstanceArn"),
    }[code]
    for resource in pages(client(session, service, region), operation, field):
        ref = mask(resource[key])
        if code == "SG-REMOTE":
            ports = open_ports(resource)
            reason = (
                "World-open TCP ports " + ", ".join(map(str, ports))
                if ports
                else "No world-open SSH or RDP ingress observed."
            )
            fails = bool(ports)
        else:
            property_name = (
                "Encrypted" if code == "EBS-ENCRYPTION" else "PubliclyAccessible"
            )
            value = resource.get(property_name)
            fails = (
                (not value if code == "EBS-ENCRYPTION" else value)
                if isinstance(value, bool)
                else None
            )
            reason = (
                f"{property_name}={value}"
                if fails is not None
                else property_name + " unavailable."
            )
        yield assessment(code, region, ref, fails, reason)


def trails(session, region):
    api = client(session, "cloudtrail", region)
    rows = api.describe_trails(includeShadowTrails=True).get("trailList", [])
    if not rows:
        yield observation(
            "TRAIL-LOGGING", region, "Fail", "No trail visible in this region."
        )
    for trail in rows:
        arn = trail["TrailARN"]
        home = trail.get("HomeRegion") or region
        try:
            logging = api.get_trail_status(Name=arn).get("IsLogging")
            fails = not logging if isinstance(logging, bool) else None
            reason = "CloudTrail IsLogging=" + str(logging)
        except Exception as exc:
            fails, reason = None, error_code(exc)
        yield assessment("TRAIL-LOGGING", region, mask(arn), fails, reason, home)


def check(code, region, action):
    found = False
    try:
        for result in action():
            found = True
            yield result
    except Exception as exc:
        yield observation(
            code, region, "Unknown", "Check incomplete (" + error_code(exc) + ")."
        )
        return
    if not found:
        yield observation(
            code, region, "Not applicable", "No applicable resources returned."
        )


def unavailable(reason):
    return [
        observation(code, region, "Unknown", reason)
        for code in CONTROLS
        for region in (["global"] if code in GLOBAL else regions)
    ]


def inventory_checks(session, account, configured_regions):
    region = configured_regions[0]
    age_limit = max(1, int(os.getenv("IAM_KEY_MAX_AGE_DAYS", "90")))
    yield from check("S3-PUBLIC", "global", lambda: buckets(session, region, account))
    for code in ("IAM-MFA", "IAM-KEY-AGE"):

        def users():
            api = client(session, "iam", region)
            for user in pages(api, "list_users", "Users"):
                yield from (
                    mfa_devices(api, user)
                    if code == "IAM-MFA"
                    else access_keys(api, user, age_limit)
                )

        yield from check(code, "global", users)
    for region in configured_regions:
        for code in ("SG-REMOTE", "EBS-ENCRYPTION", "RDS-PUBLIC"):
            yield from check(
                code, region, lambda: regional_resources(session, region, code)
            )
        yield from check("TRAIL-LOGGING", region, lambda: trails(session, region))


def summarize(results, timestamp=None):
    checks = [dict(r, id=i) for i, r in enumerate(results, 1)]
    counts = Counter(r["status"] for r in checks)
    assessed = counts["Pass"] + counts["Fail"]
    applicable = assessed + counts["Unknown"]
    inventory = {
        (r["type"], r["homeRegion"], r["resource"]): dict(
            type=r["type"], region=r["homeRegion"], resource=r["resource"]
        )
        for r in checks
        if r["resource"]
    }
    return dict(
        time=timestamp,
        score=round(100 * counts["Pass"] / assessed) if assessed else None,
        coverage=round(100 * assessed / applicable) if applicable else None,
        counts={
            status: counts[status]
            for status in ("Pass", "Fail", "Unknown", "Not applicable")
        },
        checks=checks,
        inventory=[dict(item, id=i) for i, item in enumerate(inventory.values(), 1)],
        limits=LIMITS,
    )


def synthetic():
    return [
        assessment(
            code,
            "global" if code in GLOBAL else regions[0],
            "demo-" + code.lower(),
            fails,
            reason,
        )
        for code, fails, reason in (
            ("S3-PUBLIC", True, "Simulated public bucket policy."),
            ("IAM-MFA", False, "Simulated user with MFA enabled."),
            ("IAM-KEY-AGE", True, "Simulated active key, 120 days old."),
            ("SG-REMOTE", True, "Simulated world-open TCP port 22."),
            ("EBS-ENCRYPTION", False, "Simulated encrypted volume."),
            ("RDS-PUBLIC", None, "Simulated missing permission."),
            ("TRAIL-LOGGING", False, "Simulated actively logging trail."),
        )
    ]


def latest(c):
    row = c.execute(
        select(posture_runs.c.time, posture_runs.c.data)
        .where(posture_runs.c.scope == store.scope)
        .order_by(posture_runs.c.id.desc())
        .limit(1)
    ).first()
    if row:
        return summarize(row.data["checks"], row.time)
    if store.mode == "demo":
        return summarize(synthetic())
    return summarize(unavailable("No scan completed in this workspace."))


def scan():
    if store.mode != "live":
        raise ValueError("Live mode required")
    if not scan_lock.acquire(False):
        return {"status": "Busy"}
    try:
        try:
            session = open_session()
            account = client(session, "sts", regions[0]).get_caller_identity()[
                "Account"
            ]
        except Exception as exc:
            results = unavailable(error_code(exc))
        else:
            results = list(inventory_checks(session, account, regions))
        timestamp = store.clock()
        with store.engine.begin() as c:
            store.add(
                c,
                posture_runs,
                scope=store.scope,
                time=timestamp,
                data={"checks": results},
            )
        return {"status": "Completed", "time": timestamp}
    finally:
        scan_lock.release()
