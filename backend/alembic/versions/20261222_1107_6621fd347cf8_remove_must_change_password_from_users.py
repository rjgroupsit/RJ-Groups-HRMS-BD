"""remove must_change_password from users

Revision ID: 6621fd347cf8
Revises: 1750ca301e5c
Create Date: 2026-12-22 11:07:16.349749

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '6621fd347cf8'
down_revision: Union[str, Sequence[str], None] = '1750ca301e5c'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Safely remove must_change_password column from users table."""
    connection = op.get_bind()
    inspector = sa.inspect(connection)
    columns = {col["name"] for col in inspector.get_columns("users")}

    if "must_change_password" in columns:
        op.drop_column("users", "must_change_password")


def downgrade() -> None:
    """Re-add must_change_password column to users table."""
    connection = op.get_bind()
    inspector = sa.inspect(connection)
    columns = {col["name"] for col in inspector.get_columns("users")}

    if "must_change_password" not in columns:
        op.add_column(
            "users",
            sa.Column(
                "must_change_password",
                sa.Boolean(),
                server_default=sa.false(),
                nullable=False,
            ),
        )
