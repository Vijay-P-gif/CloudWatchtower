"""Account-scoped event correlation over bounded, ordered windows."""

from collections import defaultdict, deque
from dataclasses import dataclass

from sqlalchemy import exists, func, select

import attack
import queries
import store
from events import region_list, regions, stamp, timedelta
from schema import (
    correlation_cases,
    correlation_evidence,
    correlation_rules,
    correlations,
    event_dimensions as index,
    events,
    findings,
    incidents,
    ruleset,
)
from security_search import safe_event


@dataclass(frozen=True)
class Scenario:
    code: str
    name: str
    window: int
    threshold: int
    severity: str
    explanation: str
    investigate: str


SCENARIOS = (
    Scenario(
        "login-recovery",
        "Failed console logins followed by success",
        900,
        3,
        "High",
        "Repeated console failures preceded a successful login for the identity or for a source with withheld identities.",
        "Compare MFA, normal sign-in location and session activity with the identity owner.",
    ),
    Scenario(
        "identity-grant",
        "New IAM identity and administrator grant",
        3600,
        1,
        "High",
        "The same IAM resource was created and subsequently received an administrator policy.",
        "Compare the identity creation and policy assignment with the access approval.",
    ),
    Scenario(
        "key-activity",
        "New access key used for unusual activity",
        3600,
        1,
        "High",
        "Activity using the same newly created credential alias occurred in an unexpected region or produced authorization failures.",
        "Review the key owner, expected workloads, region and actions in CloudTrail.",
    ),
    Scenario(
        "group-alert",
        "Security group change and related alert",
        1800,
        1,
        "High",
        "An alert on the same resource followed a successful security group change.",
        "Review the deployed rule, related approval and affected workload.",
    ),
    Scenario(
        "logging-privilege",
        "Logging change and privileged activity",
        3600,
        1,
        "Critical",
        "A privileged action followed a logging change in the same account.",
        "Verify trail delivery and determine whether the changes share an approved maintenance window.",
    ),
    Scenario(
        "repeated-denial",
        "Repeated API denials for one identity",
        600,
        3,
        "Medium",
        "One AWS identity reached the configured number of denied API requests.",
        "Check whether the identity's expected workload explains the denied requests.",
    ),
    Scenario(
        "multi-region",
        "Unexpected activity across regions",
        1800,
        2,
        "Medium",
        "One identity acted in multiple regions, including a region outside the baseline.",
        "Confirm regions approved for the workload and review its session.",
    ),
    Scenario(
        "resource-alerts",
        "Repeated high alerts for a resource",
        1800,
        2,
        "High",
        "Distinct events with High or Critical findings affected the same resource.",
        "Review the affected resource, event order and authorized operational changes.",
    ),
)
RULES = {rule.code: rule for rule in SCENARIOS}
ALLOWED = {"Open", "Investigating", "Resolved", "False Positive"}
LOG_CHANGES = {
    "StopLogging",
    "DeleteTrail",
    "UpdateTrail",
    "PutEventSelectors",
    "StartLogging",
    "CreateTrail",
}
GROUP_CHANGES = {
    "AuthorizeSecurityGroupIngress",
    "RevokeSecurityGroupIngress",
    "AuthorizeSecurityGroupEgress",
    "RevokeSecurityGroupEgress",
    "ModifySecurityGroupRules",
    "CreateSecurityGroup",
    "DeleteSecurityGroup",
}
PRIVILEGED = {
    "CreateAccessKey",
    "UpdateAssumeRolePolicy",
    "PutUserPolicy",
    "PutRolePolicy",
    "CreatePolicyVersion",
}


def settings(c, scope):
    overrides = {
        r.code: r.data
        for r in c.execute(
            select(correlation_rules).where(correlation_rules.c.scope == scope)
        )
    }
    return {
        code: dict(
            code=code,
            name=rule.name,
            window=rule.window,
            threshold=rule.threshold,
            enabled=True,
            severity=rule.severity,
            mappings=attack.mappings("correlations", code),
        )
        | overrides.get(code, {})
        for code, rule in RULES.items()
    }


def save_rule(c, scope, code, changes):
    current = c.execute(
        select(correlation_rules).where(
            correlation_rules.c.scope == scope, correlation_rules.c.code == code
        )
    ).first()
    if current:
        c.execute(
            correlation_rules.update()
            .where(correlation_rules.c.id == current.id)
            .values(data=(current.data | changes))
        )
    else:
        store.add(c, correlation_rules, scope=scope, code=code, data=changes)


def denied(event):
    return any(
        code in (event.get("error") or "")
        for code in ("AccessDenied", "UnauthorizedOperation", "AuthorizationError")
    )


def classify(event, expected):
    actor, resource, ip = (event.get(field) for field in ("actor", "resource", "ip"))
    source, name = event.get("source"), event.get("name")
    success = event.get("outcome") == "No recorded API error"
    unusual = bool(event.get("region") and event["region"] not in expected)
    if source == "signin.amazonaws.com" and name == "ConsoleLogin":
        if event.get("login") == "Failure":
            if actor or ip:
                yield (
                    "login-recovery",
                    "actor:" + actor if actor else "ip:" + ip,
                    "start",
                )
        elif event.get("login") == "Success" and success:
            if actor:
                yield "login-recovery", "actor:" + actor, "end"
            if ip:
                yield "login-recovery", "ip:" + ip, "end"
    if source == "iam.amazonaws.com" and success and resource:
        if name in ("CreateUser", "CreateRole"):
            yield "identity-grant", name[6:] + ":" + resource, "start"
        if name in ("AttachUserPolicy", "AttachRolePolicy") and event.get("admin"):
            yield "identity-grant", name[6:-6] + ":" + resource, "end"
    if (
        source == "iam.amazonaws.com"
        and name == "CreateAccessKey"
        and success
        and event.get("issuedCredential")
    ):
        yield "key-activity", event["issuedCredential"], "start"
    if event.get("credential") and (unusual or denied(event)):
        yield "key-activity", event["credential"], "end"
    if resource:
        if source == "ec2.amazonaws.com" and name in GROUP_CHANGES and success:
            yield "group-alert", resource, "start"
        if event["alerted"]:
            yield "group-alert", resource, "end"
        if event["high"]:
            yield "resource-alerts", resource, "series"
    if source == "cloudtrail.amazonaws.com" and name in LOG_CHANGES and success:
        yield "logging-privilege", "account", "start"
    if success and (
        event.get("identity") == "Root"
        or (
            source == "iam.amazonaws.com" and (name in PRIVILEGED or event.get("admin"))
        )
    ):
        yield "logging-privilege", "account", "end"
    if actor and denied(event):
        yield "repeated-denial", actor, "series"
    if actor and event.get("region"):
        yield "multi-region", actor, event["region"]


def incident_scope(scope, account):
    return (
        select(incidents)
        .join(findings, incidents.c.finding == findings.c.id)
        .join(index, findings.c.event == index.c.id)
        .where(index.c.scope == scope, index.c.account == account)
    )


def persist(c, scope, account, config, subject, proof):
    first, last = proof[0]["time"], proof[-1]["time"]
    matched = c.execute(
        select(correlations)
        .where(
            correlations.c.scope == scope,
            correlations.c.account == account,
            correlations.c.rule == config["code"],
            correlations.c.subject == subject,
            correlations.c.first <= last,
            correlations.c.last >= first,
        )
        .order_by(correlations.c.id)
        .limit(1)
    ).first()
    identifier = (
        matched.id
        if matched
        else store.add(
            c,
            correlations,
            scope=scope,
            account=account,
            rule=config["code"],
            subject=subject,
            first=first,
            last=last,
            status="Open",
            data=dict(severity=config["severity"]),
        )
    )
    if matched and (first < matched.first or last > matched.last):
        c.execute(
            correlations.update()
            .where(correlations.c.id == identifier)
            .values(first=min(first, matched.first), last=max(last, matched.last))
        )
    known = set(
        c.scalars(
            select(correlation_evidence.c.event).where(
                correlation_evidence.c.correlation == identifier,
                correlation_evidence.c.event.in_([row["id"] for row in proof]),
            )
        )
    )
    additions = [
        dict(correlation=identifier, event=row["id"])
        for row in proof
        if row["id"] not in known
    ]
    if additions:
        c.execute(correlation_evidence.insert(), additions)


def evaluate(c, scope, account, changed, configs, maximum):
    # Only dates that can be affected by incoming evidence are revisited.
    earliest = min(changed.values())
    latest = max(changed.values())
    radius = timedelta(seconds=maximum)
    tagged = select(1).where(findings.c.event == events.c.id)
    high = tagged.where(
        findings.c.data["severity"].as_string().in_(("High", "Critical"))
    )
    statement = (
        select(
            events.c.id,
            events.c.data,
            tagged.exists().label("alerted"),
            high.exists().label("high"),
        )
        .select_from(events.join(index, index.c.id == events.c.id))
        .where(
            index.c.scope == scope,
            index.c.account == account,
            index.c.time.between(
                (stamp(earliest) - radius).isoformat(),
                (stamp(latest) + radius).isoformat(),
            ),
        )
        .order_by(index.c.time, index.c.id)
        .execution_options(yield_per=200)
    )
    expected = set(region_list(store.os.getenv("EXPECTED_REGIONS", ",".join(regions))))
    state = defaultdict(lambda: deque(maxlen=100))
    recent_regions = defaultdict(dict)
    active = stamp(earliest) - radius - timedelta(seconds=1)
    for ordinal, row in enumerate(c.execute(statement)):
        event = dict(row.data, id=row.id, alerted=row.alerted, high=row.high)
        current = stamp(event["time"])
        if ordinal % 512 == 0:
            earliest_context = (current - radius).isoformat()
            state = defaultdict(
                lambda: deque(maxlen=100),
                {
                    key: lane
                    for key, lane in state.items()
                    if lane and lane[-1]["time"] >= earliest_context
                },
            )
            for subject, observations in list(recent_regions.items()):
                retained = {
                    region: item
                    for region, item in observations.items()
                    if item["time"] >= earliest_context
                }
                if retained:
                    recent_regions[subject] = retained
                else:
                    del recent_regions[subject]
        if row.id in changed:
            active = current
        pending = []
        login_linked = False
        for code, subject, phase in classify(event, expected):
            config = configs[code]
            if not config["enabled"]:
                continue
            floor = (current - timedelta(seconds=config["window"])).isoformat()
            cutoff = current - active <= timedelta(seconds=config["window"])
            if code == "multi-region":
                by_region = recent_regions[subject]
                by_region[phase] = event
                evidence = [
                    entry for entry in by_region.values() if entry["time"] >= floor
                ]
                if (
                    cutoff
                    and len(evidence) >= config["threshold"]
                    and any(e["region"] not in expected for e in evidence)
                ):
                    persist(
                        c,
                        scope,
                        account,
                        config,
                        subject,
                        sorted(evidence, key=lambda e: (e["time"], e["id"])),
                    )
                continue
            lane = state[(code, subject)]
            while lane and lane[0]["time"] < floor:
                lane.popleft()
            threshold = config["threshold"]
            if phase == "end" and cutoff and len(lane) >= threshold:
                if code != "login-recovery" or not login_linked:
                    persist(
                        c,
                        scope,
                        account,
                        config,
                        subject,
                        [*list(lane)[-threshold:], event],
                    )
                    if code == "login-recovery":
                        login_linked = True
            if phase == "series" and cutoff and len(lane) + 1 >= threshold:
                evidence = list(lane)[-(threshold - 1) :] if threshold > 1 else []
                persist(c, scope, account, config, subject, [*evidence, event])
            if phase in ("start", "series"):
                pending.append(lane)
        # A single event cannot provide the first and last observations of an episode.
        for lane in pending:
            lane.append(event)


def process(c, scope, identifiers):
    if not identifiers:
        return
    configs = settings(c, scope)
    maximum = max(
        (conf["window"] for conf in configs.values() if conf["enabled"]), default=0
    )
    if not maximum:
        return
    identifiers = list(identifiers)
    for start in range(0, len(identifiers), 500):
        rows = c.execute(
            select(index.c.id, index.c.account, index.c.time).where(
                index.c.scope == scope,
                index.c.id.in_(identifiers[start : start + 500]),
                index.c.account.is_not(None),
            )
        ).all()
        accounts = defaultdict(dict)
        for row in rows:
            accounts[row.account][row.id] = row.time
        for account, changed in accounts.items():
            window = {}
            previous = None
            for identifier, date in sorted(changed.items(), key=lambda item: item[1]):
                current = stamp(date)
                if previous and (current - previous).total_seconds() > 2 * maximum:
                    evaluate(c, scope, account, window, configs, maximum)
                    window = {}
                window[identifier] = date
                previous = current
            evaluate(c, scope, account, window, configs, maximum)


def entry(c, scope, identifier):
    return c.execute(
        select(correlations).where(
            correlations.c.scope == scope, correlations.c.id == identifier
        )
    ).first()


def encode(row):
    rule = RULES[row.rule]
    return dict(
        id=row.id,
        rule=row.rule,
        name=rule.name,
        account=row.account,
        status=row.status,
        first=row.first,
        last=row.last,
        severity=row.data["severity"],
        explanation=rule.explanation,
        investigate=rule.investigate,
        mappings=attack.mappings("correlations", row.rule),
    )


def details(c, scope, row):
    proof = select(correlation_evidence.c.event).where(
        correlation_evidence.c.correlation == row.id
    )
    evidence = [
        safe_event(item)
        for item in queries.read(
            c,
            "events",
            queries.base("events", scope)
            .where(events.c.id.in_(proof))
            .order_by(events.c.time, events.c.id)
            .limit(500),
        )
    ]
    identifiers = [item["id"] for item in evidence]
    alerts = queries.read(
        c,
        "findings",
        queries.base("findings", scope)
        .where(findings.c.event.in_(identifiers))
        .order_by(events.c.time, findings.c.id)
        .limit(500),
    )
    case = c.scalar(
        select(correlation_cases.c.incident).where(
            correlation_cases.c.correlation == row.id
        )
    )
    return dict(
        encode(row),
        evidence=evidence,
        alerts=alerts,
        incident=case,
        event_count=c.scalar(select(func.count()).select_from(proof.subquery())),
        identities=sorted({e["actor"] for e in evidence if e.get("actor")}),
        resources=sorted({e["resource"] for e in evidence if e.get("resource")}),
    )
