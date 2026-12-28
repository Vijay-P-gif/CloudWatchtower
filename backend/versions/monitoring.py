from alembic import op
import sqlalchemy as sa

revision = "002"
down_revision = "001"


def upgrade():
    op.create_table(
        "posture_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "scope", sa.Integer(), sa.ForeignKey("connections.id"), nullable=False
        ),
        sa.Column("time", sa.String(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
    )
    op.create_index("ix_posture_runs_scope", "posture_runs", ["scope"])
    op.create_index("ix_posture_runs_time", "posture_runs", ["time"])
    op.create_table(
        "collection_cursors",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column(
            "scope", sa.Integer(), sa.ForeignKey("connections.id"), nullable=False
        ),
        sa.Column("region", sa.String(), nullable=False),
        sa.Column("data", sa.JSON(), nullable=False),
        sa.UniqueConstraint("scope", "region"),
    )
    op.create_index("ix_collection_cursors_scope", "collection_cursors", ["scope"])
    op.create_index("ix_collection_cursors_region", "collection_cursors", ["region"])


def downgrade():
    raise RuntimeError("Restore a verified backup into a new database")
