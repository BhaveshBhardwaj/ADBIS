"""mitigation migration honeypot schema

Revision ID: 0002_mitig_migr_honeypot
Revises: 0001_initial
Create Date: 2026-04-16
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0002_mitig_migr_honeypot"
down_revision: Union[str, None] = "0001_initial"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "policies",
        sa.Column("exfiltration_block_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.add_column(
        "policies",
        sa.Column("honeypot_engagement_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.add_column(
        "policies",
        sa.Column("redact_export_payloads", sa.Boolean(), nullable=False, server_default=sa.text("true")),
    )

    op.create_table(
        "data_migration_jobs",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("entity_type", sa.String(length=64), nullable=False),
        sa.Column("operation", sa.String(length=16), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False),
        sa.Column("records_total", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("records_processed", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("records_failed", sa.Integer(), nullable=False, server_default=sa.text("0")),
        sa.Column("error_log", sa.Text(), nullable=True),
        sa.Column("initiated_by", sa.String(length=120), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_data_migration_jobs_entity_type", "data_migration_jobs", ["entity_type"])

    op.create_table(
        "honeypot_lures",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("lure_type", sa.String(length=64), nullable=False),
        sa.Column("resource_name", sa.String(length=255), nullable=False, unique=True),
        sa.Column("trigger_conditions_json", sa.Text(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_by", sa.String(length=120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_honeypot_lures_resource_name", "honeypot_lures", ["resource_name"], unique=True)

    op.create_table(
        "honeypot_engagements",
        sa.Column("id", sa.String(length=36), primary_key=True),
        sa.Column("lure_id", sa.String(length=36), nullable=False),
        sa.Column("entity_id", sa.String(length=120), nullable=False),
        sa.Column("correlation_id", sa.String(length=36), nullable=False),
        sa.Column("detected_access_json", sa.Text(), nullable=False),
        sa.Column("engaged_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_honeypot_engagements_lure_id", "honeypot_engagements", ["lure_id"])
    op.create_index("ix_honeypot_engagements_entity_id", "honeypot_engagements", ["entity_id"])
    op.create_index("ix_honeypot_engagements_correlation_id", "honeypot_engagements", ["correlation_id"])


def downgrade() -> None:
    op.drop_index("ix_honeypot_engagements_correlation_id", table_name="honeypot_engagements")
    op.drop_index("ix_honeypot_engagements_entity_id", table_name="honeypot_engagements")
    op.drop_index("ix_honeypot_engagements_lure_id", table_name="honeypot_engagements")
    op.drop_table("honeypot_engagements")

    op.drop_index("ix_honeypot_lures_resource_name", table_name="honeypot_lures")
    op.drop_table("honeypot_lures")

    op.drop_index("ix_data_migration_jobs_entity_type", table_name="data_migration_jobs")
    op.drop_table("data_migration_jobs")

    op.drop_column("policies", "redact_export_payloads")
    op.drop_column("policies", "honeypot_engagement_enabled")
    op.drop_column("policies", "exfiltration_block_enabled")
