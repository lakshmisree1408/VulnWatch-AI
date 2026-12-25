"""Vulnerability intelligence, KEV catalog, and synchronization history."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "vulnerabilities",
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_modified_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cvss_score", sa.Float()),
        sa.Column("severity", sa.String(16)),
        sa.Column("affected_software", postgresql.JSONB(), nullable=False),
        sa.Column("source_references", postgresql.JSONB(), nullable=False),
        sa.Column("nvd_data", postgresql.JSONB(), nullable=False),
        sa.Column("is_kev", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("kev_date_added", sa.Date()),
        sa.Column("cisa_data", postgresql.JSONB()),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "cvss_score >= 0 AND cvss_score <= 10", name="ck_cvss_range"
        ),
        sa.CheckConstraint(
            "severity IN ('CRITICAL','HIGH','MEDIUM','LOW','NONE')", name="ck_severity"
        ),
    )
    op.create_index(
        "ix_vulnerabilities_published_cve",
        "vulnerabilities",
        ["published_at", "cve_id"],
    )
    op.create_index("ix_vulnerabilities_severity", "vulnerabilities", ["severity"])
    op.create_index("ix_vulnerabilities_kev", "vulnerabilities", ["is_kev"])
    op.create_table(
        "kev_entries",
        sa.Column("cve_id", sa.String(32), primary_key=True),
        sa.Column("date_added", sa.Date(), nullable=False),
        sa.Column("source_data", postgresql.JSONB(), nullable=False),
    )
    op.create_table(
        "sync_states",
        sa.Column("source", sa.String(16), primary_key=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("watermark", sa.DateTime(timezone=True)),
        sa.Column("metadata_json", postgresql.JSONB(), nullable=False),
    )
    op.create_table(
        "sync_runs",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("source", sa.String(16), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("records_processed", sa.Integer(), nullable=False),
        sa.Column("error", sa.Text()),
    )
    op.create_index("ix_sync_runs_source", "sync_runs", ["source"])


def downgrade():
    op.drop_table("sync_runs")
    op.drop_table("sync_states")
    op.drop_table("kev_entries")
    op.drop_table("vulnerabilities")
