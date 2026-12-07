"""sign-in lockout

`users.failed_logins` and `users.locked_until`, for USR-9: after a configured
number of consecutive failed sign-ins the account is locked for a while. There
was no limit at all on guessing a password.

Revision ID: f3b7d9a04c61
Revises: e8a1c5d27b94
Created: 2026-12-07 19:10:00.000000

"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision: str = 'f3b7d9a04c61'
down_revision: str | None = 'e8a1c5d27b94'
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.add_column('users', sa.Column('failed_logins', sa.Integer(), server_default='0', nullable=False))
    op.add_column('users', sa.Column('locked_until', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column('users', 'locked_until')
    op.drop_column('users', 'failed_logins')
