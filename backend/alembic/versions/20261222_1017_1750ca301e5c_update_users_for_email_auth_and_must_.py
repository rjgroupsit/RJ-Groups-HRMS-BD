"""update users for email auth and must_change_password

Revision ID: 1750ca301e5c
Revises: 5c1bd7537a89
Create Date: 2026-12-22 10:17:48.987409

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '1750ca301e5c'
down_revision: Union[str, Sequence[str], None] = '5c1bd7537a89'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Apply schema upgrade."""
    connection = op.get_bind()

    missing_email_count = connection.execute(
        sa.text(
            "SELECT COUNT(*) FROM users WHERE email IS NULL OR TRIM(email) = ''"
        )
    ).scalar()
    if missing_email_count and missing_email_count > 0:
        raise RuntimeError(
            f"Cannot enforce NOT NULL on users.email: {missing_email_count} user(s) "
            "have NULL or empty email values. Assign unique emails first."
        )

    duplicate_email_count = connection.execute(
        sa.text(
            "SELECT COUNT(*) FROM ("
            "  SELECT LOWER(TRIM(email)) AS norm_email "
            "  FROM users "
            "  GROUP BY LOWER(TRIM(email)) "
            "  HAVING COUNT(*) > 1"
            ") AS dupes"
        )
    ).scalar()
    if duplicate_email_count and duplicate_email_count > 0:
        raise RuntimeError(
            "Cannot enforce case-insensitive email uniqueness: duplicate emails exist."
        )

    connection.execute(
        sa.text("UPDATE users SET email = LOWER(TRIM(email))")
    )

    op.alter_column(
        "users",
        "username",
        existing_type=sa.String(length=100),
        nullable=True,
    )
    op.alter_column(
        "users",
        "email",
        existing_type=sa.String(length=150),
        nullable=False,
    )
    op.add_column(
        "users",
        sa.Column(
            "must_change_password",
            sa.Boolean(),
            server_default=sa.false(),
            nullable=False,
        ),
    )


def downgrade() -> None:
    """Revert schema upgrade."""
    connection = op.get_bind()
    null_username_count = connection.execute(
        sa.text("SELECT COUNT(*) FROM users WHERE username IS NULL")
    ).scalar()
    if null_username_count and null_username_count > 0:
        raise RuntimeError(
            f"Cannot revert users.username to NOT NULL: {null_username_count} user(s) "
            "have NULL username values."
        )

    op.drop_column("users", "must_change_password")
    op.alter_column(
        "users",
        "email",
        existing_type=sa.String(length=150),
        nullable=True,
    )
    op.alter_column(
        "users",
        "username",
        existing_type=sa.String(length=100),
        nullable=False,
    )
