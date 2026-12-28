"""defense actions and platform settings

Revision ID: 7c1e0d5a9b32
Revises: 51a72c25c0cf
"""

from __future__ import annotations

from typing import Sequence, Union

import sqlalchemy as sa
from alembic import op

revision: str = "7c1e0d5a9b32"
down_revision: Union[str, None] = "51a72c25c0cf"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    # On SQLite the app may already have created these tables at startup.
    existing = set(sa.inspect(op.get_bind()).get_table_names())
    if "defense_actions" not in existing:
        op.create_table(
            "defense_actions",
            sa.Column("id", sa.String(36), primary_key=True),
            sa.Column("target_type", sa.String(16), nullable=False),
            sa.Column("target_value", sa.String(2048), nullable=False),
            sa.Column("status", sa.String(16), nullable=False),
            sa.Column("origin", sa.String(16), nullable=False),
            sa.Column("reason", sa.Text(), nullable=False),
            sa.Column("risk_score", sa.Float(), nullable=True),
            sa.Column("analysis_id", sa.String(36), sa.ForeignKey("analyses.id", ondelete="SET NULL"), nullable=True),
            sa.Column("incident_id", sa.String(36), sa.ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True),
            sa.Column("decided_by", sa.String(255), nullable=True),
            sa.Column("is_synthetic", sa.Boolean(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )
        op.create_index("ix_defense_actions_status", "defense_actions", ["status"])
        op.create_index("ix_defense_actions_analysis_id", "defense_actions", ["analysis_id"])
        op.create_index("ix_defense_actions_created_at", "defense_actions", ["created_at"])
    if "platform_settings" not in existing:
        op.create_table(
            "platform_settings",
            sa.Column("key", sa.String(64), primary_key=True),
            sa.Column("value", sa.JSON(), nullable=False),
            sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        )


def downgrade() -> None:
    op.drop_table("platform_settings")
    op.drop_table("defense_actions")
