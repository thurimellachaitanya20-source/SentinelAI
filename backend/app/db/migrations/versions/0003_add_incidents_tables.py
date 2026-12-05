"""Add incidents and incident_alerts tables for Milestone 4 Phase A.

Revision ID: 0003_add_incidents_tables
Revises: 0002_add_alerts_table
Create Date: 2026-12-04

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003_add_incidents_tables"
down_revision: Union[str, Sequence[str], None] = "0002_add_alerts_table"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "incidents",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("dedup_key", sa.String(length=255), nullable=False),
        sa.Column("entity_key", sa.String(length=255), nullable=False),
        sa.Column("title", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=32), nullable=False, server_default="new"),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("risk_score", sa.Integer(), nullable=False),
        sa.Column("risk_breakdown", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("primary_src_ip", sa.String(length=45), nullable=True),
        sa.Column("primary_username", sa.String(length=128), nullable=True),
        sa.Column("alert_count", sa.Integer(), nullable=False, server_default="1"),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("analyst_notes", sa.Text(), nullable=True),
        sa.Column(
            "mitre_tactics",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column(
            "mitre_techniques",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
            server_default=sa.text("'[]'::jsonb"),
        ),
        sa.Column("threat_intel_summary", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("dedup_key", name="uq_incidents_dedup_key"),
    )
    op.create_index("ix_incidents_entity_key", "incidents", ["entity_key"])
    op.create_index("ix_incidents_status", "incidents", ["status"])
    op.create_index("ix_incidents_severity", "incidents", ["severity"])
    op.create_index("ix_incidents_risk_score", "incidents", ["risk_score"])
    op.create_index("ix_incidents_primary_src_ip", "incidents", ["primary_src_ip"])
    op.create_index("ix_incidents_primary_username", "incidents", ["primary_username"])
    op.create_index("ix_incidents_first_seen", "incidents", ["first_seen"])

    op.create_table(
        "incident_alerts",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "incident_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("incidents.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "alert_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("alerts.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("alert_id", name="uq_incident_alerts_alert_id"),
    )
    op.create_index("ix_incident_alerts_incident_id", "incident_alerts", ["incident_id"])


def downgrade() -> None:
    op.drop_index("ix_incident_alerts_incident_id", table_name="incident_alerts")
    op.drop_table("incident_alerts")

    op.drop_index("ix_incidents_first_seen", table_name="incidents")
    op.drop_index("ix_incidents_primary_username", table_name="incidents")
    op.drop_index("ix_incidents_primary_src_ip", table_name="incidents")
    op.drop_index("ix_incidents_risk_score", table_name="incidents")
    op.drop_index("ix_incidents_severity", table_name="incidents")
    op.drop_index("ix_incidents_status", table_name="incidents")
    op.drop_index("ix_incidents_entity_key", table_name="incidents")
    op.drop_table("incidents")
