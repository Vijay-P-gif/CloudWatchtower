import re

import sqlalchemy as sa
from alembic import op

revision = "003"
down_revision = "002"


def event_projection(connection):
    dimensions = ("region", "source", "name", "outcome", "actor")
    op.create_table(
        "event_dimensions",
        sa.Column(
            "id",
            sa.Integer(),
            sa.ForeignKey("events.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("scope", sa.Integer(), nullable=False),
        sa.Column("time", sa.String(), nullable=False),
        *(sa.Column(name, sa.String()) for name in dimensions),
    )
    properties = ("id", "scope", "time", *dimensions)
    names = ", ".join(properties)
    source = sa.table(
        "events",
        sa.column("id"),
        sa.column("scope"),
        sa.column("time"),
        sa.column("data", sa.JSON()),
    )
    projection = sa.table("event_dimensions", *(sa.column(name) for name in properties))
    connection.execute(
        projection.insert().from_select(
            properties,
            sa.select(
                source.c.id,
                source.c.scope,
                source.c.time,
                *(source.c.data[name].as_string() for name in dimensions),
            ),
        )
    )
    op.create_index(
        "ix_event_dimensions_scope_time_id", "event_dimensions", ["scope", "time", "id"]
    )
    op.create_index(
        "ix_event_dimensions_scope_source_region",
        "event_dimensions",
        ["scope", "source", "region"],
    )
    updates = ", ".join(f"{name} = excluded.{name}" for name in properties[1:])
    header = ", ".join(("NEW.id", "NEW.scope", "NEW.time"))
    if connection.dialect.name == "postgresql":
        fields = ", ".join(f"NEW.data ->> '{name}'" for name in dimensions)
        op.execute(f"""
            CREATE FUNCTION cloudwatchtower_project_event() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN
                INSERT INTO event_dimensions ({names}) VALUES ({header}, {fields})
                ON CONFLICT (id) DO UPDATE SET {updates};
                RETURN NEW;
            END; $$
        """)
        op.execute("""
            CREATE TRIGGER cloudwatchtower_project_event
            AFTER INSERT OR UPDATE ON events FOR EACH ROW EXECUTE FUNCTION cloudwatchtower_project_event()
        """)
    else:
        fields = ", ".join(f"json_extract(NEW.data, '$.{name}')" for name in dimensions)
        for operation in ("INSERT", "UPDATE"):
            op.execute(f"""
                CREATE TRIGGER cloudwatchtower_project_event_{operation.lower()} AFTER {operation} ON events
                BEGIN
                    INSERT INTO event_dimensions ({names}) VALUES ({header}, {fields})
                    ON CONFLICT (id) DO UPDATE SET {updates};
                END
            """)
        op.execute("""
            CREATE TRIGGER cloudwatchtower_project_event_delete AFTER DELETE ON events
            BEGIN DELETE FROM event_dimensions WHERE id = OLD.id; END
        """)


def upgrade():
    op.add_column(
        "users",
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.true()),
    )
    op.add_column("jobs", sa.Column("region", sa.String()))
    op.add_column("audit", sa.Column("incident", sa.Integer()))
    op.add_column("audit", sa.Column("previous", sa.String(64)))
    op.add_column("audit", sa.Column("seal", sa.String(64)))
    op.create_table(
        "federated_identities",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("owner", sa.Integer(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("issuer", sa.String(), nullable=False),
        sa.Column("subject", sa.String(), nullable=False),
        sa.UniqueConstraint("issuer", "subject"),
    )
    op.create_table(
        "oidc_flows",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("browser", sa.String(), nullable=False, unique=True),
        sa.Column("expires", sa.String(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
    )
    for table, columns in (
        ("events", ["scope", "time", "id"]),
        ("events", ["scope", "id"]),
        ("jobs", ["scope", "region", "id"]),
        ("audit", ["scope", "incident", "id"]),
        ("audit", ["scope", "id"]),
        ("posture_runs", ["scope", "id"]),
        ("oidc_flows", ["expires"]),
        ("federated_identities", ["owner"]),
    ):
        op.create_index("ix_" + table + "_" + "_".join(columns), table, columns)

    connection = op.get_bind()
    event_projection(connection)
    jobs = sa.table("jobs", sa.column("region"), sa.column("data", sa.JSON()))
    connection.execute(jobs.update().values(region=jobs.c.data["region"].as_string()))
    audit = sa.table(
        "audit",
        sa.column("id", sa.Integer()),
        sa.column("data", sa.JSON()),
        sa.column("incident", sa.Integer()),
    )
    last = 0
    while batch := connection.execute(
        sa.select(audit.c.id, audit.c.data)
        .where(audit.c.id > last)
        .order_by(audit.c.id)
        .limit(1000)
    ).all():
        cases = []
        for event in batch:
            incident = event.data.get("incident")
            if incident is None:
                old = re.fullmatch(
                    r"(?:Opened case|Note on case|Updated incidents) (\d+)(?: .*|)",
                    event.data.get("action", ""),
                )
                incident = int(old[1]) if old else None
            if incident is not None:
                cases.append({"event_id": event.id, "case_id": incident})
        if cases:
            connection.execute(
                audit.update()
                .where(audit.c.id == sa.bindparam("event_id"))
                .values(incident=sa.bindparam("case_id")),
                cases,
            )
        last = batch[-1].id

    if connection.dialect.name == "postgresql":
        op.execute("""
            CREATE FUNCTION cloudwatchtower_reject_audit_change() RETURNS trigger
            LANGUAGE plpgsql AS $$ BEGIN
              RAISE EXCEPTION 'Audit records are append-only';
            END; $$
        """)
        op.execute("""
            CREATE TRIGGER cloudwatchtower_audit_append_only
            BEFORE UPDATE OR DELETE OR TRUNCATE ON audit
            FOR EACH STATEMENT EXECUTE FUNCTION cloudwatchtower_reject_audit_change()
        """)
    else:
        for operation in ("UPDATE", "DELETE"):
            op.execute(f"""
                CREATE TRIGGER cloudwatchtower_audit_no_{operation.lower()}
                BEFORE {operation} ON audit BEGIN
                    SELECT RAISE(ABORT, 'Audit records are append-only');
                END
            """)
        op.execute("""
            CREATE TRIGGER cloudwatchtower_audit_no_replace
            BEFORE INSERT ON audit
            WHEN EXISTS (SELECT 1 FROM audit WHERE id = NEW.id)
            BEGIN SELECT RAISE(ABORT, 'Audit records are append-only'); END
        """)


def downgrade():
    raise RuntimeError("Restore a verified backup into a new database")
