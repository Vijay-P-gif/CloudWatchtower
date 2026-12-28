from alembic import op
from sqlalchemy import (
    Table,
    MetaData,
    Column as C,
    String,
    Integer,
    JSON,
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
    "users", C("username", String, unique=True), field("role"), C("password", String)
)
sessions = table("sessions", fk("owner", "users"), field("digest"), field("expires"))
connections = table("connections", C("mode", String, unique=True))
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


def scoped(name):
    return table(name, fk("scope", "connections"), field("time"), data())


jobs = scoped("jobs")
audit = scoped("audit")
reports = scoped("reports")
checkpoints = table(
    "checkpoints",
    fk("scope", "connections"),
    field("region"),
    field("time"),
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


revision = "001"
down_revision = None


def upgrade():
    meta.create_all(op.get_bind())


def downgrade():
    raise RuntimeError("Restore a verified backup into a new database")
