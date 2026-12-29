"""create investigations and investigation_findings tables

Revision ID: 0001_create_investigations
Revises: 
Create Date: 2026-12-29 23:06:00.000000

"""
from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "0001_create_investigations"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "investigations",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("filename", sa.String(length=255), nullable=True),
        sa.Column("sender", sa.String(length=512), nullable=True),
        sa.Column("recipients", sa.JSON(), nullable=False),
        sa.Column("subject", sa.String(length=998), nullable=True),
        sa.Column("email_date", sa.String(length=128), nullable=True),
        sa.Column("analysis_status", sa.String(length=32), nullable=False),
        sa.Column("risk_level", sa.String(length=32), nullable=True),
        sa.Column("assessment_status", sa.String(length=32), nullable=True),
        sa.Column("total_findings", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_investigations_analysis_status", "investigations", ["analysis_status"])
    op.create_index("ix_investigations_created_at", "investigations", ["created_at"])
    op.create_index("ix_investigations_risk_level", "investigations", ["risk_level"])
    op.create_index("ix_investigations_sender", "investigations", ["sender"])
    op.create_index("ix_investigations_subject", "investigations", ["subject"])

    op.create_table(
        "investigation_findings",
        sa.Column("id", sa.String(length=36), nullable=False),
        sa.Column("investigation_id", sa.String(length=36), nullable=False),
        sa.Column("finding_id", sa.String(length=32), nullable=False),
        sa.Column("title", sa.String(length=512), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("severity", sa.String(length=32), nullable=False),
        sa.Column("supporting_evidence", sa.JSON(), nullable=False),
        sa.Column("source_location", sa.String(length=255), nullable=False),
        sa.Column("recommended_action", sa.Text(), nullable=False),
        sa.ForeignKeyConstraint(["investigation_id"], ["investigations.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_investigation_findings_finding_id", "investigation_findings", ["finding_id"])
    op.create_index("ix_investigation_findings_investigation_id", "investigation_findings", ["investigation_id"])
    op.create_index("ix_investigation_findings_severity", "investigation_findings", ["severity"])


def downgrade() -> None:
    op.drop_index("ix_investigation_findings_severity", table_name="investigation_findings")
    op.drop_index("ix_investigation_findings_investigation_id", table_name="investigation_findings")
    op.drop_index("ix_investigation_findings_finding_id", table_name="investigation_findings")
    op.drop_table("investigation_findings")

    op.drop_index("ix_investigations_subject", table_name="investigations")
    op.drop_index("ix_investigations_sender", table_name="investigations")
    op.drop_index("ix_investigations_risk_level", table_name="investigations")
    op.drop_index("ix_investigations_created_at", table_name="investigations")
    op.drop_index("ix_investigations_analysis_status", table_name="investigations")
    op.drop_table("investigations")
