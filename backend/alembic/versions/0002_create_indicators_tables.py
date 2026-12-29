"""create indicators and investigation_indicators tables

Revision ID: 0002_create_indicators
Revises: 0001_create_investigations
Create Date: 2026-12-29 23:13:00.000000

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0002_create_indicators"
down_revision: Union[str, None] = "0001_create_investigations"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "indicators",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("indicator_type", sa.String(length=32), nullable=False),
        sa.Column("normalized_value", sa.String(length=2048), nullable=False),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "indicator_type", "normalized_value", name="uq_indicators_type_value"
        ),
    )
    op.create_index("ix_indicators_indicator_type", "indicators", ["indicator_type"])
    op.create_index("ix_indicators_normalized_value", "indicators", ["normalized_value"])

    op.create_table(
        "investigation_indicators",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("indicator_id", sa.String(length=36), nullable=False),
        sa.Column("original_value", sa.String(length=2048), nullable=False),
        sa.Column("source_location", sa.String(length=255), nullable=False),
        sa.Column("context", sa.String(length=255), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["indicator_id"], ["indicators.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["investigation_id"], ["investigations.id"], ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "investigation_id", "indicator_id", name="uq_investigation_indicator"
        ),
    )
    op.create_index(
        "ix_investigation_indicators_indicator_id",
        "investigation_indicators",
        ["indicator_id"],
    )
    op.create_index(
        "ix_investigation_indicators_investigation_id",
        "investigation_indicators",
        ["investigation_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_investigation_indicators_investigation_id",
        table_name="investigation_indicators",
    )
    op.drop_index(
        "ix_investigation_indicators_indicator_id",
        table_name="investigation_indicators",
    )
    op.drop_table("investigation_indicators")

    op.drop_index("ix_indicators_normalized_value", table_name="indicators")
    op.drop_index("ix_indicators_indicator_type", table_name="indicators")
    op.drop_table("indicators")
