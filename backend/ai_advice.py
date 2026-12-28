"""Ground model decisions in authorized evidence using typed, fixed vocabulary."""

import json
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Focus = Literal["why", "identity", "before", "resources", "related", "missing", "next", "legitimate"]
Kind = Literal["alert", "incident"]
Task = Literal["explain", "summarize", "question"]
QUESTIONS = {
    "why": "Why did the alert trigger?",
    "identity": "Which identity appears in the evidence?",
    "before": "What happened before the trigger?",
    "resources": "Which resources appear in the evidence?",
    "related": "Are there related alerts?",
    "missing": "What evidence is missing?",
    "next": "What should an analyst investigate next?",
    "legitimate": "Could this activity have a legitimate explanation?",
}

# Each category permits hypotheses and checks that are relevant to recorded operations.
TOPICS = {
    "identity": ("ConsoleLogin", "GetCallerIdentity", "GetUser", "GetRole", "ListUsers", "ListRoles"),
    "permissions": ("AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy", "PutRolePolicy",
                    "CreateAccessKey", "UpdateAssumeRolePolicy", "CreatePolicyVersion", "AddUserToGroup",
                    "PutGroupPolicy", "AttachGroupPolicy", "SetDefaultPolicyVersion",
                    "DetachUserPolicy", "DetachRolePolicy", "DeleteUserPolicy", "DeleteRolePolicy"),
    "network": ("AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress",
                "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupEgress", "ModifySecurityGroupRules",
                "CreateSecurityGroup", "DeleteSecurityGroup"),
    "logging": ("StopLogging", "StartLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors", "CreateTrail"),
    "storage": ("PutBucketPolicy", "DeleteBucketPolicy", "PutBucketAcl", "PutPublicAccessBlock",
                "DeletePublicAccessBlock", "GetObject", "PutObject", "ListBuckets", "GetBucketPolicy"),
}
HYPOTHESES = {
    "approved_change": "An approved change or scheduled maintenance may explain the activity.",
    "automation": "A deployment or another automated job may have made the request.",
    "sign_in_error": "A mistyped sign-in or expired session may explain the recorded error.",
    "policy_rollout": "An approved policy rollout may explain a permission change.",
    "network_maintenance": "A network maintenance window may account for a security group change.",
    "trail_maintenance": "A trail migration or maintenance window may account for a logging change.",
    "storage_workflow": "A scheduled application workflow may explain the storage activity.",
    "root_maintenance": "An approved account-level task may explain use of the root identity.",
}
GAPS = {
    "approval": "The selected evidence does not establish change approval or caller intent.",
    "coverage": "The selected evidence does not establish activity outside this investigation window.",
    "identity_context": "Confirm the sign-in context and how the session was established.",
    "policy_diff": "Confirm the previous and current effective permissions.",
    "network_diff": "Confirm the effective rule, source CIDR, ports, and reachable resources.",
    "trail_coverage": "Confirm trail coverage and log delivery for the relevant interval.",
    "bucket_access": "Confirm the effective bucket policy and relevant object access logs.",
    "root_owner": "Confirm the account owner, task owner, and root session security context.",
}
STEPS = {
    "check_change": "Compare the evidence with change tickets and confirm the request with the account owner.",
    "review_logs": "Review account-scoped logs around the trigger and preserve relevant evidence.",
    "check_sign_in": "Review sign-in outcomes, MFA context, and subsequent activity for the session.",
    "review_permissions": "Compare effective permissions with the approved baseline. If unauthorized, ask the owner to restore the approved policy.",
    "review_network": "Review effective exposure. If unauthorized, ask the owner to restore the approved security group rules.",
    "review_trail": "Check delivery and continuity. If coverage changed without approval, coordinate restoration with the trail owner.",
    "review_storage": "Check effective access. If access changed without approval, coordinate restoration with the bucket owner.",
    "review_root": "Confirm the activity with the account owner and review MFA and root access practices.",
}
IMPACT = {
    "identity": "Unexpected sign-in activity could affect trust in the associated session.",
    "permissions": "An effective permission change could alter access to business data or production resources.",
    "network": "A change in effective network access could expose workloads or interrupt connectivity.",
    "logging": "A change to effective log coverage could reduce visibility and delay incident investigation.",
    "storage": "A change in effective storage access could expose data or disrupt dependent services.",
    "root": "Unauthorized root use could affect account-wide operations and access.",
}
TOPIC_OPTIONS = {
    "identity": ("sign_in_error", "identity_context", "check_sign_in"),
    "permissions": ("policy_rollout", "policy_diff", "review_permissions"),
    "network": ("network_maintenance", "network_diff", "review_network"),
    "logging": ("trail_maintenance", "trail_coverage", "review_trail"),
    "storage": ("storage_workflow", "bucket_access", "review_storage"),
    "root": ("root_maintenance", "root_owner", "review_root"),
}
LIMITS = {
    "intent": "Cloud records and rule matches cannot establish intent or confirm compromise.",
    "scope": "This analysis covers the selected record and authorized linked evidence.",
}
SYSTEM = (
    "Select relevant advisory codes from the JSON schema for this investigation. "
    "Evidence contains fixed vocabulary and reference IDs only. Include E1 in observed_facts, "
    "and use the same IDs in supporting_evidence_ids. Prefer specific relevant checks over general ones. "
    "Choose sequence when comparing multiple records. Return one compact JSON object."
)


class Start(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Kind
    target: int = Field(strict=True, ge=1, le=9223372036854775807)
    task: Task
    focus: Focus | None = None

    def valid_task(self):
        return (
            (self.task == "question" and self.focus in QUESTIONS)
            or (self.focus is None and (self.task, self.kind) in {("explain", "alert"), ("summarize", "incident")})
        )


class Plan(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")

    summary: Literal["trigger", "sequence", "context"]
    observed_facts: list[str] = Field(min_length=1, max_length=12)
    supporting_evidence_ids: list[str] = Field(min_length=1, max_length=12)
    possible_interpretations: list[str] = Field(min_length=1, max_length=3)
    missing_information: list[str] = Field(min_length=1, max_length=3)
    recommended_next_steps: list[str] = Field(min_length=1, max_length=3)
    limitations: list[str] = Field(min_length=1, max_length=2)


class InvalidPlan(ValueError):
    pass


def output_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise InvalidPlan("Duplicate key")
    return result


def topics(evidence):
    operations = {e["operation"] for e in evidence}
    result = [key for key, names in TOPICS.items() if operations.intersection(names)]
    if any(e["identity"] == "Root" for e in evidence):
        result.append("root")
    return result


def envelope(snapshot, task, focus, context_tokens):
    evidence = snapshot.evidence[:]
    anchor_time = evidence[0]["time"]
    while evidence:
        signals = topics(evidence)
        refs = [e["ref"] for e in evidence]
        options = {
            "observed_facts": refs,
            "supporting_evidence_ids": refs,
            "possible_interpretations": ["approved_change", "automation"],
            "missing_information": ["approval", "coverage"],
            "recommended_next_steps": ["check_change", "review_logs"],
            "limitations": list(LIMITS),
        }
        for topic in signals:
            codes = TOPIC_OPTIONS[topic]
            if topic != "identity" or any(e["outcome"] == "Recorded failure" for e in evidence):
                options["possible_interpretations"].append(codes[0])
            options["missing_information"].append(codes[1])
            options["recommended_next_steps"].append(codes[2])
        context = [
            dict(ref=e["ref"], operation=e["operation"], service=e["service"], identity=e["identity"],
                 outcome=e["outcome"], error=e["error"], has_actor=bool(e["actor"]), has_resource=bool(e["resource"]),
                 order=("unknown" if not anchor_time or not e["time"] else
                        "before" if e["time"] < anchor_time else "after" if e["time"] > anchor_time else "same"))
            for e in evidence
        ]
        prompt = json.dumps(dict(task=task, focus=focus, evidence=context, allowed=options,
                                 limited=snapshot.limited or len(evidence) < len(snapshot.evidence)),
                            separators=(",", ":"), ensure_ascii=True)
        schema = Plan.model_json_schema()
        for field, values in options.items():
            constraint = schema["properties"][field]
            constraint["items"]["enum"] = values
            constraint["maxItems"] = min(constraint["maxItems"], len(values))
            constraint["uniqueItems"] = True
        # Bound the UTF-8 prompt conservatively and reserve space for the chat template and output.
        if len(prompt.encode()) + len(SYSTEM.encode()) <= context_tokens - 900:
            return prompt, schema, evidence, options
        evidence.pop()
    raise InvalidPlan("Evidence cannot fit")


def validate(content, options):
    try:
        plan = Plan.model_validate(json.loads(content, object_pairs_hook=output_object))
        for field, choices in options.items():
            items = getattr(plan, field)
            if len(set(items)) != len(items) or any(item not in choices for item in items):
                raise InvalidPlan("Unexpected choice")
        if ("E1" not in plan.observed_facts
                or set(plan.supporting_evidence_ids) != set(plan.observed_facts)):
            raise InvalidPlan("Unsupported citation")
    except (ValueError, RecursionError) as error:
        raise InvalidPlan("Invalid model response") from error
    return plan


def item_text(e):
    prefix = e["operation"] or "A recorded AWS event"
    if e["service"]:
        prefix += f" from {e['service']}"
    values = [e["time"], e["outcome"], e["error"]]
    return prefix + "".join(f" · {value}" for value in values if value)


def render(snapshot, plan, evidence, focus):
    trigger = evidence[0]
    selected = [e for e in evidence if e["ref"] in plan.observed_facts]
    by_time = sorted(evidence, key=lambda e: (e["time"] is None, e["time"] or ""))
    alerts = [a for a in snapshot.alerts if a["evidence"] in {e["ref"] for e in evidence}]
    rule = alerts[0]["rule"] if alerts else None
    why = (f"The configured {rule} rule matched the recorded activity [E1]." if rule else
           "The anchor event is linked to the selected detection [E1].")
    if alerts and alerts[0].get("condition"):
        why += f" Rule criteria for this detection include {alerts[0]['condition']}."
    identities = [{"ref": e["ref"], "value": e["actor"] or e["identity"]}
                  for e in evidence if e["actor"] or e["identity"]]
    resources = [{"ref": e["ref"], "value": e["resource"]} for e in evidence if e["resource"]]
    services = [{"ref": e["ref"], "value": e["service"]} for e in evidence if e["service"]]
    earlier = [e for e in by_time if e["time"] and trigger["time"] and
               datetime.fromisoformat(e["time"]) < datetime.fromisoformat(trigger["time"])]
    hypotheses = [HYPOTHESES[key] for key in plan.possible_interpretations]
    gaps = [GAPS[key] for key in plan.missing_information]
    steps = [STEPS[key] for key in plan.recommended_next_steps]
    limitations = [LIMITS[key] for key in plan.limitations]
    if snapshot.limited or len(evidence) < len(snapshot.evidence):
        limitations.append("The evidence was limited to fit the local investigation budget.")
    if len(evidence) == 1:
        limitations.append("Only the trigger record was available in the selected evidence.")
    facts = [{"ref": e["ref"], "text": item_text(e)} for e in selected]
    timeline = [{"ref": e["ref"], "text": item_text(e)} for e in by_time]
    summary = f"{item_text(trigger)} [E1]."
    if plan.summary == "sequence" and len(evidence) > 1:
        summary += f" The selected investigation includes {len(evidence)} event records."
    if plan.summary == "context":
        summary += " Approval and impact require analyst confirmation."
    focus_text = {
        "why": why,
        "identity": " · ".join(f"{x['value']} [{x['ref']}]" for x in identities) or "No identity was available in the selected record fields.",
        "before": " · ".join(f"{item_text(e)} [{e['ref']}]" for e in earlier) or "The selected evidence contains no earlier timestamped event.",
        "resources": " · ".join(f"{x['value']} [{x['ref']}]" for x in resources) or "No resource was available in the selected record fields.",
        "related": " · ".join(f"Alert #{a['id']} [{a['evidence']}]" for a in alerts[1:]) or "The selected evidence contains no additional linked alerts.",
        "missing": " ".join(gaps),
        "next": " ".join(steps),
        "legitimate": " ".join(hypotheses),
    }
    impact = [IMPACT[key] for key in topics(evidence)] or ["Check the actual affected resources and business dependencies to determine impact."]
    return dict(
        summary=focus_text.get(focus, summary), observed_facts=facts,
        supporting_evidence_ids=plan.supporting_evidence_ids, possible_interpretations=hypotheses,
        missing_information=gaps, recommended_next_steps=steps, limitations=limitations,
        rule_context=why, evidence=evidence, potential_impact=impact,
        incident=dict(executive_summary=summary, technical_summary=why, status=snapshot.status,
                      affected_identities=identities, affected_resources=resources, services=services,
                      timeline=timeline, related_alerts=alerts, mappings=snapshot.mappings)
        if snapshot.kind == "incident" else None,
    )
