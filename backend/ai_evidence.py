"""Build a bounded, account- and mode-scoped snapshot for local AI."""

from dataclasses import dataclass
from itertools import islice
import re

from sqlalchemy import and_, or_, select

import attack
from events import rules, levels, stamp
from schema import (
    correlation_cases, correlation_evidence, correlations, event_dimensions as ix,
    findings, incidents, ruleset,
)
from security_search import redact

RULES = {str(rule["id"]): rule for rule in rules}
SERVICES = frozenset(rule["category"] + ".amazonaws.com" for rule in rules if rule["category"] != "*") | {
    "sts.amazonaws.com", "cloudshell.amazonaws.com", "rds.amazonaws.com", "kms.amazonaws.com",
}
OPERATIONS = {(op, rule["category"] + ".amazonaws.com") for rule in rules
              for op in rule["operations"] if op and op[0].isupper()}
OPERATIONS.update({
    **dict.fromkeys(("ListBuckets", "GetBucketPolicy", "GetObject", "PutObject"), "s3.amazonaws.com"),
    **dict.fromkeys(("GetUser", "ListUsers", "ListRoles", "GetRole", "ListPolicies"), "iam.amazonaws.com"),
    "DescribeInstances": "ec2.amazonaws.com", "GetCallerIdentity": "sts.amazonaws.com",
    "CreateEnvironment": "cloudshell.amazonaws.com",
}.items())
IDENTITIES = {"Root", "IAMUser", "AssumedRole", "FederatedUser", "AWSAccount", "AWSService", "IdentityCenterUser"}
OUTCOMES = {"No recorded API error", "Recorded failure", "Unknown outcome"}
ERRORS = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError",
          "Client.UnauthorizedOperation", "SubscriptionRequiredException", "InvalidClientTokenId", "OptInRequired"}
STATUSES = {"Open", "Investigating", "Resolved", "False Positive", "Reopened", "Closed"}
PUBLIC_CODE = re.compile(r"^[a-z]{2}(?:-[a-z0-9]{1,15}){1,3}-[1-9][0-9]?$")
SAFE_LABEL = re.compile(r"^[a-zA-Z0-9.:/@+=_-]{1,160}$")
CREDENTIAL = re.compile(r"(?i)(?:AKIA|ASIA|A3T[A-Z0-9])[A-Z0-9]{16}|(?:secret|token|password|authorization)[_:=]")


def safe_label(value):
    if (isinstance(value, str) and SAFE_LABEL.fullmatch(value)
            and not CREDENTIAL.search(value) and redact(value) == value):
        return value
    return None


def allowed(value, values):
    return value if isinstance(value, str) and value in values else None


def utc_time(value):
    try:
        return stamp(value).isoformat()
    except (ValueError, TypeError, OverflowError):
        return None


def observation(row, ref):
    source = allowed(row.get("source"), SERVICES)
    name = row.get("name")
    # Display and prompt use known operation names and typed fields only.
    name = name if isinstance(name, str) and (name, source) in OPERATIONS else None
    region = row.get("region")
    return dict(
        ref=ref, record_id=row.get("id"), event_id=safe_label(row.get("event_ref")), time=utc_time(row.get("time")),
        operation=name, service=source, region=region if isinstance(region, str) and PUBLIC_CODE.fullmatch(region) else None,
        identity=allowed(row.get("identity"), IDENTITIES), actor=safe_label(row.get("actor")),
        resource=safe_label(row.get("resource")), outcome=allowed(row.get("outcome"), OUTCOMES),
        error=allowed(row.get("error"), ERRORS),
    )


@dataclass
class Snapshot:
    kind: str
    target: int
    status: str | None
    evidence: list[dict]
    alerts: list[dict]
    mappings: list[dict]
    limited: bool = False


def partition(scope, anchor):
    # Unknown account never implies authorization to join other unknown accounts.
    account = anchor.account
    return and_(ix.c.scope == scope, ix.c.account == account) if account else and_(
        ix.c.scope == scope, ix.c.id == anchor.event
    )


COLUMNS = (ix.c.id, ix.c.event_ref, ix.c.time, ix.c.name, ix.c.source, ix.c.region,
           ix.c.identity, ix.c.actor, ix.c.resource, ix.c.outcome, ix.c.error)


def proof_filter(anchor):
    values = anchor.data
    exact = values.get("evidenceKeys")
    if isinstance(exact, list):
        pairs = []
        for entry in islice(exact, 48):
            if not isinstance(entry, dict) or entry.get("account") != anchor.account:
                continue
            ref, region = safe_label(entry.get("eventId")), safe_label(entry.get("region"))
            if ref and region:
                pairs.append(and_(ix.c.event_ref == ref, ix.c.region == region))
        return pairs
    legacy = values.get("evidence")
    refs = [safe_label(ref) for ref in islice(legacy, 48)] if isinstance(legacy, list) else []
    return [ix.c.event_ref.in_([ref for ref in refs if ref])] if any(refs) else []


def load(c, scope, kind, target, maximum):
    anchor_query = select(
        findings.c.id.label("alert_id"), findings.c.event, findings.c.data,
        ix.c.account, ruleset.c.code,
    ).select_from(findings.join(ix, ix.c.id == findings.c.event).join(
        ruleset, ruleset.c.id == findings.c.rule
    )).where(ix.c.scope == scope, ruleset.c.scope == scope)
    status = None
    if kind == "incident":
        anchor_query = anchor_query.join(incidents, incidents.c.finding == findings.c.id).where(
            incidents.c.id == target).add_columns(incidents.c.status)
    else:
        anchor_query = anchor_query.where(findings.c.id == target)
    anchor = c.execute(anchor_query).first()
    if not anchor:
        return None
    if kind == "incident":
        status = allowed(anchor.status, STATUSES)
    target_condition = partition(scope, anchor)
    options = [ix.c.id == anchor.event, *proof_filter(anchor)]
    corr_codes = []
    if kind == "incident" and anchor.account:
        linked = select(correlations.c.id, correlations.c.rule).join(
            correlation_cases, correlation_cases.c.correlation == correlations.c.id
        ).where(correlation_cases.c.incident == target, correlations.c.scope == scope,
                correlations.c.account == anchor.account).cte("ai_linked_correlations")
        options.append(ix.c.id.in_(select(correlation_evidence.c.event).join(
            linked, linked.c.id == correlation_evidence.c.correlation)))
        corr_codes = list(c.scalars(select(linked.c.rule).distinct().limit(8)))
    candidates = c.execute(select(*COLUMNS).where(target_condition, or_(*options)).order_by(
        (ix.c.id == anchor.event).desc(), ix.c.time.desc(), ix.c.id.desc()
    ).limit(maximum + 1)).mappings().all()
    selected = candidates[:maximum]
    evidence = [observation(row, f"E{i}") for i, row in enumerate(selected, 1)]
    refs = {row["id"]: e["ref"] for row, e in zip(selected, evidence)}
    if not evidence:
        return None
    mappings = {}
    alerts = []
    row_alerts = c.execute(select(
        findings.c.id.label("alert_id"), findings.c.event, findings.c.data, ruleset.c.code
    ).select_from(findings.join(ruleset, ruleset.c.id == findings.c.rule)).where(
        ruleset.c.scope == scope, findings.c.event.in_(list(refs))
    ).order_by((findings.c.id == anchor.alert_id).desc(), findings.c.id.desc()).limit(17)).all()
    for row in row_alerts[:16]:
        desc = RULES.get(row.code, {})
        alerts.append(dict(id=row.alert_id, code=row.code if desc else None, evidence=refs[row.event],
                           rule=desc.get("name"), condition=desc.get("condition"),
                           severity=allowed(row.data.get("severity"), levels)))
        for mapping in attack.mappings("detections", row.code):
            mappings[mapping["id"]] = mapping
    for code in corr_codes:
        for mapping in attack.mappings("correlations", code):
            mappings[mapping["id"]] = mapping
    return Snapshot(kind, target, status, evidence, alerts, list(mappings.values()),
                    limited=len(candidates) > maximum or len(row_alerts) > 16)
