"""Inventory, evidence-backed matches, alerts and opt-in monitoring state."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None
j = sa.JSON().with_variant(JSONB(), "postgresql")


def upgrade():
    op.create_table(
        "software_inventory",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("vendor", sa.String(120)),
        sa.Column("product", sa.String(120)),
        sa.Column("installed_version", sa.String(100)),
        sa.Column("cpe23", sa.String(512)),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_table(
        "software_matches",
        sa.Column(
            "software_id",
            sa.String(36),
            sa.ForeignKey("software_inventory.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column(
            "cve_id",
            sa.String(32),
            sa.ForeignKey("vulnerabilities.cve_id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("evidence", j, nullable=False),
        sa.Column("fingerprint", sa.String(64), nullable=False),
        sa.Column("is_kev", sa.Boolean(), nullable=False),
        sa.Column(
            "checked_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('confirmed','possible','unknown')", name="ck_match_status"
        ),
    )
    op.create_table(
        "alerts",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("dedup_key", sa.String(64), unique=True, nullable=False),
        sa.Column(
            "software_id",
            sa.String(36),
            sa.ForeignKey("software_inventory.id", ondelete="SET NULL"),
        ),
        sa.Column("software_name", sa.String(120), nullable=False),
        sa.Column("cve_id", sa.String(32), nullable=False),
        sa.Column("event", sa.String(32), nullable=False),
        sa.Column("confidence", sa.String(16), nullable=False),
        sa.Column("summary", sa.Text(), nullable=False),
        sa.Column("source_references", j, nullable=False),
        sa.Column("is_read", sa.Boolean(), server_default="false", nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index("ix_alerts_software_id", "alerts", ["software_id"])
    op.create_index("ix_alerts_cve_id", "alerts", ["cve_id"])
    op.create_table(
        "monitoring_config",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("enabled", sa.Boolean(), server_default="false", nullable=False),
        sa.Column(
            "interval_seconds", sa.Integer(), server_default="3600", nullable=False
        ),
        sa.Column(
            "sync_window_hours", sa.Integer(), server_default="1", nullable=False
        ),
        sa.Column(
            "index_after_sync", sa.Boolean(), server_default="false", nullable=False
        ),
        *[
            sa.Column(key, sa.DateTime(timezone=True))
            for key in ("next_run_at", "heartbeat_at", "last_success_at")
        ],
        sa.CheckConstraint("id = 1", name="ck_monitoring_singleton"),
        sa.CheckConstraint(
            "interval_seconds >= 60 AND interval_seconds <= 604800",
            name="ck_monitoring_interval",
        ),
        sa.CheckConstraint(
            "sync_window_hours >= 1 AND sync_window_hours <= 2880",
            name="ck_monitoring_window",
        ),
    )
    op.execute("INSERT INTO monitoring_config (id) VALUES (1)")
    op.create_table(
        "monitoring_runs",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("details", j, nullable=False),
        sa.Column("error", sa.Text()),
    )


def downgrade():
    for table in (
        "monitoring_runs",
        "monitoring_config",
        "alerts",
        "software_matches",
        "software_inventory",
    ):
        op.drop_table(table)
