"""Initial M1 schema: ingestion_batches and normalized_events.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-04

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_initial_schema"
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "ingestion_batches",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("total_records", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("parsed_records", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("failed_records", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_ingestion_batches_source_type", "ingestion_batches", ["source_type"])

    op.create_table(
        "normalized_events",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column(
            "batch_id",
            sa.Uuid(as_uuid=True),
            sa.ForeignKey("ingestion_batches.id", ondelete="SET NULL"),
            nullable=True,
        ),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_type", sa.String(length=32), nullable=False),
        sa.Column("source_name", sa.String(length=128), nullable=False),
        sa.Column("src_ip", sa.String(length=45), nullable=True),
        sa.Column("src_port", sa.Integer(), nullable=True),
        sa.Column("dst_ip", sa.String(length=45), nullable=True),
        sa.Column("dst_port", sa.Integer(), nullable=True),
        sa.Column("protocol", sa.String(length=32), nullable=True),
        sa.Column("username", sa.String(length=128), nullable=True),
        sa.Column("hostname", sa.String(length=255), nullable=True),
        sa.Column("event_action", sa.String(length=128), nullable=False),
        sa.Column("outcome", sa.String(length=16), nullable=False, server_default="unknown"),
        sa.Column("ml_features", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("raw_log", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index("ix_normalized_events_timestamp", "normalized_events", ["timestamp"])
    op.create_index("ix_normalized_events_source_type", "normalized_events", ["source_type"])
    op.create_index("ix_normalized_events_src_ip", "normalized_events", ["src_ip"])
    op.create_index("ix_normalized_events_dst_ip", "normalized_events", ["dst_ip"])
    op.create_index("ix_normalized_events_username", "normalized_events", ["username"])


def downgrade() -> None:
    op.drop_index("ix_normalized_events_username", table_name="normalized_events")
    op.drop_index("ix_normalized_events_dst_ip", table_name="normalized_events")
    op.drop_index("ix_normalized_events_src_ip", table_name="normalized_events")
    op.drop_index("ix_normalized_events_source_type", table_name="normalized_events")
    op.drop_index("ix_normalized_events_timestamp", table_name="normalized_events")
    op.drop_table("normalized_events")

    op.drop_index("ix_ingestion_batches_source_type", table_name="ingestion_batches")
    op.drop_table("ingestion_batches")
