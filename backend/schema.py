from sqlalchemy import (
    Table,
    MetaData,
    Column as C,
    String,
    Integer,
    JSON,
    Boolean,
    ForeignKey,
    UniqueConstraint,
)

meta = MetaData()


def table(name, *cols):
    return Table(name, meta, C("id", Integer, primary_key=True), *cols)


def field(name):
    return C(name, String, nullable=False, index=True)


def fk(name, target):
    return C(name, Integer, ForeignKey(target + ".id"), nullable=False, index=True)


def data():
    return C("data", JSON, nullable=False)


users = table(
    "users",
    C("username", String, unique=True),
    field("role"),
    C("password", String),
    C("active", Boolean, nullable=False, server_default="true"),
)
sessions = table("sessions", fk("owner", "users"), field("digest"), field("expires"))
connections = table(
    "connections", C("mode", String, unique=True), C("legacy_audit_through", Integer)
)
ruleset = table(
    "rules",
    fk("scope", "connections"),
    field("code"),
    data(),
    UniqueConstraint("scope", "code"),
)
events = table(
    "events",
    fk("scope", "connections"),
    field("key"),
    field("time"),
    data(),
    UniqueConstraint("scope", "key"),
)
event_dimensions = Table(
    "event_dimensions",
    meta,
    C("id", Integer, ForeignKey("events.id", ondelete="CASCADE"), primary_key=True),
    C("scope", Integer, nullable=False),
    C("time", String, nullable=False),
    *(
        C(name, String)
        for name in (
            "region",
            "source",
            "name",
            "outcome",
            "actor",
            "event_ref",
            "account",
            "identity",
            "ip",
            "resource",
            "error",
            "credential",
            "issued_credential",
        )
    ),
)
findings = table(
    "findings",
    fk("event", "events"),
    fk("rule", "rules"),
    field("status"),
    data(),
    UniqueConstraint("event", "rule"),
)
incidents = table(
    "incidents",
    fk("finding", "findings"),
    fk("owner", "users"),
    field("status"),
    field("time"),
    data(),
)
notes = table(
    "notes", fk("incident", "incidents"), fk("owner", "users"), field("time"), data()
)


def scoped(name, *extras):
    return table(name, fk("scope", "connections"), field("time"), data(), *extras)


jobs = scoped("jobs", C("region", String))
audit = scoped(
    "audit", C("incident", Integer), C("previous", String), C("seal", String)
)
reports = scoped("reports")
posture_runs = scoped("posture_runs")
checkpoints = table(
    "checkpoints",
    fk("scope", "connections"),
    field("region"),
    field("time"),
    UniqueConstraint("scope", "region"),
)
collection_cursors = table(
    "collection_cursors",
    fk("scope", "connections"),
    field("region"),
    data(),
    UniqueConstraint("scope", "region"),
)
preferences = table(
    "preferences", fk("owner", "users"), data(), UniqueConstraint("owner")
)
inbox = table(
    "notifications",
    fk("finding", "findings"),
    field("time"),
    field("status"),
    UniqueConstraint("finding"),
)
identities = table(
    "federated_identities",
    fk("owner", "users"),
    field("issuer"),
    field("subject"),
    UniqueConstraint("issuer", "subject"),
)
oidc_flows = table(
    "oidc_flows",
    C("browser", String, nullable=False, unique=True),
    field("expires"),
    data(),
)

searches = scoped(
    "security_searches", fk("owner", "users"), C("name", String, nullable=False)
)
correlation_rules = table(
    "correlation_rules",
    fk("scope", "connections"),
    field("code"),
    data(),
    UniqueConstraint("scope", "code"),
)
correlations = table(
    "correlations",
    fk("scope", "connections"),
    field("account"),
    field("rule"),
    field("subject"),
    field("first"),
    field("last"),
    field("status"),
    data(),
)
correlation_evidence = table(
    "correlation_evidence",
    fk("correlation", "correlations"),
    C("event", Integer, ForeignKey("events.id", ondelete="CASCADE"), nullable=False),
    UniqueConstraint("correlation", "event"),
)
correlation_cases = table(
    "correlation_cases",
    fk("correlation", "correlations"),
    fk("incident", "incidents"),
    UniqueConstraint("correlation"),
)
timeline_notes = scoped("timeline_notes", fk("owner", "users"), fk("event", "events"))
export_jobs = scoped(
    "export_jobs",
    fk("owner", "users"),
    field("status"),
    field("token"),
    C("lease", String),
    C("worker", String),
    C("done", Integer, nullable=False),
    C("expires", String),
    UniqueConstraint("token"),
)
audit_anchors = table(
    "audit_anchors",
    fk("scope", "connections"),
    field("namespace"),
    C("sequence", Integer, nullable=False),
    C("digest", String, nullable=False),
    UniqueConstraint("scope"),
    UniqueConstraint("namespace"),
)
audit_checks = scoped("audit_checks", field("status"))
