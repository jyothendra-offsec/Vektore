"""add waivers

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-15 00:21:15.985820
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "waivers",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(length=64), nullable=False),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("entity_ref", sa.String(length=255), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                "done_elsewhere",
                "not_applicable",
                name="waiverstatus",
                native_enum=False,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("rule_id", "entity_type", "entity_ref"),
    )


def downgrade() -> None:
    op.drop_table("waivers")
