"""Add threat_intel_cache table for Milestone 4 Phase B.

Revision ID: 0004_add_threat_intel_cache
Revises: 0003_add_incidents_tables
Create Date: 2026-12-04

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_add_threat_intel_cache"
down_revision: Union[str, Sequence[str], None] = "0003_add_incidents_tables"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "threat_intel_cache",
        sa.Column("indicator", sa.String(length=128), primary_key=True, nullable=False),
        sa.Column("indicator_type", sa.String(length=32), nullable=False, server_default="ip"),
        sa.Column("reputation", sa.String(length=32), nullable=False),
        sa.Column("confidence_score", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("source", sa.String(length=64), nullable=False),
        sa.Column("is_synthetic_test", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("raw_response", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_threat_intel_cache_expires_at", "threat_intel_cache", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_threat_intel_cache_expires_at", table_name="threat_intel_cache")
    op.drop_table("threat_intel_cache")
