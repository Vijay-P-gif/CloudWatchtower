"""Extend the event index and add scoped SIEM, export and audit stores."""

from alembic import op
import sqlalchemy as sa

revision = "004"
down_revision = "003"

EXTRA = {
    "event_ref": "eventId",
    "account": "account",
    "identity": "identity",
    "ip": "ip",
    "resource": "resource",
    "error": "error",
    "credential": "credential",
    "issued_credential": "issuedCredential",
}


def event_index(connection):
    for name in EXTRA:
        op.add_column("event_dimensions", sa.Column(name, sa.String()))
    if connection.dialect.name == "postgresql":
        values = ", ".join(f"events.data ->> '{key}'" for key in EXTRA.values())
    else:
        values = ", ".join(
            f"json_extract(events.data, '$.{key}')" for key in EXTRA.values()
        )
    op.execute(f"""
        UPDATE event_dimensions SET ({", ".join(EXTRA)}) =
        (SELECT {values} FROM events WHERE events.id = event_dimensions.id)
    """)

    fields = {
        **{name: name for name in ("region", "source", "name", "outcome", "actor")},
        **EXTRA,
    }
    columns = ", ".join(("id", "scope", "time", *fields))
    updates = ", ".join(
        f"{name} = excluded.{name}" for name in ("scope", "time", *fields)
    )
    if connection.dialect.name == "postgresql":
        values = ", ".join(f"NEW.data ->> '{key}'" for key in fields.values())
        op.execute(f"""
            CREATE OR REPLACE FUNCTION cloudwatchtower_project_event() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                INSERT INTO event_dimensions ({columns})
                VALUES (NEW.id, NEW.scope, NEW.time, {values})
                ON CONFLICT (id) DO UPDATE SET {updates};
                RETURN NEW;
            END; $$
        """)
    else:
        values = ", ".join(
            f"json_extract(NEW.data, '$.{key}')" for key in fields.values()
        )
        for operation in ("INSERT", "UPDATE"):
            trigger = "cloudwatchtower_project_event_" + operation.lower()
            op.execute(f"DROP TRIGGER {trigger}")
            op.execute(f"""
                CREATE TRIGGER {trigger} AFTER {operation} ON events BEGIN
                    INSERT INTO event_dimensions ({columns})
                    VALUES (NEW.id, NEW.scope, NEW.time, {values})
                    ON CONFLICT (id) DO UPDATE SET {updates};
                END
            """)
    for name in (
        "event_ref",
        "account",
        "actor",
        "identity",
        "ip",
        "name",
        "region",
        "source",
        "resource",
        "outcome",
        "error",
    ):
        op.create_index(
            f"ix_security_event_{name}_time",
            "event_dimensions",
            ["scope", name, "time", "id"],
        )
    for name in ("actor", "ip", "resource"):
        op.create_index(
            f"ix_timeline_account_{name}",
            "event_dimensions",
            ["scope", "account", name, "time", "id"],
        )


def create(name, *columns):
    op.create_table(name, sa.Column("id", sa.Integer(), primary_key=True), *columns)


def number(name, target=None):
    fk = [sa.ForeignKey(target + ".id")] if target else []
    return sa.Column(name, sa.Integer(), *fk, nullable=False)


def field(name, nullable=False):
    return sa.Column(name, sa.String(), nullable=nullable)


def payload():
    return sa.Column("data", sa.JSON(), nullable=False)


def scoped(name, *columns):
    create(name, number("scope", "connections"), field("time"), payload(), *columns)


def upgrade():
    event_index(op.get_bind())
    op.add_column("connections", sa.Column("legacy_audit_through", sa.Integer()))
    op.execute("""
        UPDATE connections SET legacy_audit_through =
        (SELECT MAX(audit.id) FROM audit WHERE audit.scope = connections.id
         AND audit.seal IS NULL AND audit.previous IS NULL)
    """)
    scoped("security_searches", number("owner", "users"), field("name"))
    create(
        "correlation_rules",
        number("scope", "connections"),
        field("code"),
        payload(),
        sa.UniqueConstraint("scope", "code"),
    )
    create(
        "correlations",
        number("scope", "connections"),
        field("account"),
        field("rule"),
        field("subject"),
        field("first"),
        field("last"),
        field("status"),
        payload(),
    )
    create(
        "correlation_evidence",
        number("correlation", "correlations"),
        sa.Column(
            "event",
            sa.Integer(),
            sa.ForeignKey("events.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.UniqueConstraint("correlation", "event"),
    )
    create(
        "correlation_cases",
        number("correlation", "correlations"),
        number("incident", "incidents"),
        sa.UniqueConstraint("correlation"),
    )
    scoped("timeline_notes", number("owner", "users"), number("event", "events"))
    scoped(
        "export_jobs",
        number("owner", "users"),
        field("status"),
        field("token"),
        field("lease", True),
        field("worker", True),
        number("done"),
        field("expires", True),
        sa.UniqueConstraint("token"),
    )
    create(
        "audit_anchors",
        number("scope", "connections"),
        field("namespace"),
        number("sequence"),
        field("digest"),
        sa.UniqueConstraint("scope"),
        sa.UniqueConstraint("namespace"),
    )
    scoped("audit_checks", field("status"))
    for name, table, columns in (
        ("search_owner", "security_searches", ["scope", "owner", "id"]),
        ("correlations_latest", "correlations", ["scope", "last", "id"]),
        (
            "correlation_match",
            "correlations",
            ["scope", "account", "rule", "subject", "last"],
        ),
        ("correlation_event_lookup", "correlation_evidence", ["event", "correlation"]),
        ("timeline_notes_event", "timeline_notes", ["scope", "event", "id"]),
        ("export_queue", "export_jobs", ["scope", "status", "id"]),
        ("export_owner", "export_jobs", ["scope", "owner", "id"]),
        ("audit_checks_scope", "audit_checks", ["scope", "id"]),
    ):
        op.create_index("ix_" + name, table, columns)
    # SQLite deployments can leave foreign-key enforcement to the application.
    if op.get_bind().dialect.name == "sqlite":
        op.execute("""
            CREATE TRIGGER cloudwatchtower_remove_correlation_evidence AFTER DELETE ON events
            BEGIN DELETE FROM correlation_evidence WHERE event = OLD.id; END
        """)


def downgrade():
    raise RuntimeError("Restore a verified backup into a new database")
