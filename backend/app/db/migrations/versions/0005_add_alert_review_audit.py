"""Add analyst review disposition fields to alerts and append-only alert_review_history table.

Revision ID: 0005_add_alert_review_audit
Revises: 0004_add_threat_intel_cache
Create Date: 2026-12-05

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0005_add_alert_review_audit"
down_revision: Union[str, Sequence[str], None] = "0004_add_threat_intel_cache"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "alerts",
        sa.Column(
            "disposition",
            sa.String(length=32),
            nullable=False,
            server_default="needs_review",
        ),
    )
    op.add_column("alerts", sa.Column("analyst_rationale", sa.Text(), nullable=True))
    op.add_column(
        "alerts",
        sa.Column("reviewed_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.create_index("ix_alerts_disposition", "alerts", ["disposition"])

    op.create_table(
        "alert_review_history",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "alert_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("alerts.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("previous_disposition", sa.String(length=32), nullable=False),
        sa.Column("new_disposition", sa.String(length=32), nullable=False),
        sa.Column("previous_rationale", sa.Text(), nullable=True),
        sa.Column("new_rationale", sa.Text(), nullable=True),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_alert_review_history_alert_id", "alert_review_history", ["alert_id"])
    op.create_index(
        "ix_alert_review_history_changed_at", "alert_review_history", ["changed_at"]
    )


def downgrade() -> None:
    op.drop_index("ix_alert_review_history_changed_at", table_name="alert_review_history")
    op.drop_index("ix_alert_review_history_alert_id", table_name="alert_review_history")
    op.drop_table("alert_review_history")

    op.drop_index("ix_alerts_disposition", table_name="alerts")
    op.drop_column("alerts", "reviewed_at")
    op.drop_column("alerts", "analyst_rationale")
    op.drop_column("alerts", "disposition")
