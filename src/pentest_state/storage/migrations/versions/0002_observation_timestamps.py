"""add observation timestamps

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-14 23:38:53.211474
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    with op.batch_alter_table("facts", schema=None) as batch_op:
        batch_op.add_column(sa.Column("observed_at", sa.DateTime(), nullable=True))
    op.execute("UPDATE facts SET observed_at = created_at WHERE observed_at IS NULL")
    with op.batch_alter_table("facts", schema=None) as batch_op:
        batch_op.alter_column("observed_at", existing_type=sa.DateTime(), nullable=False)

    with op.batch_alter_table("hosts", schema=None) as batch_op:
        batch_op.add_column(sa.Column("last_seen", sa.DateTime(), nullable=True))

    with op.batch_alter_table("services", schema=None) as batch_op:
        batch_op.add_column(sa.Column("observed_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("services", schema=None) as batch_op:
        batch_op.drop_column("observed_at")

    with op.batch_alter_table("hosts", schema=None) as batch_op:
        batch_op.drop_column("last_seen")

    with op.batch_alter_table("facts", schema=None) as batch_op:
        batch_op.drop_column("observed_at")
