"""who approved, who accepted, and when a password changed

Three things the platform acted on but did not record:

- `risks.gate_governance_approved_by` / `_at`: RESIDUAL.4 asks for an approver
  and a time. It was a boolean an analyst ticked.
- `threat_scenarios.accepted_by` / `accepted_at`: a locally accepted scenario
  stored nobody (ROLE-4).
- `users.credentials_changed_at`: lets a token issued before a password change
  be refused, so a reset ends the account's open sessions (USR-8).

All nullable, with no backfill. An approval ticked before this release has no
approver the database can name, and inventing one would be an attestation
about somebody. Such a risk keeps its tick, and RESIDUAL.4 asks for a recorded
approval the next time the gate is evaluated.

Revision ID: e8a1c5d27b94
Revises: d2f61a7c9e40
Created: 2026-12-07 16:40:00.000000

"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision: str = 'e8a1c5d27b94'
down_revision: str | None = 'd2f61a7c9e40'
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.add_column('risks', sa.Column('gate_governance_approved_by', sa.String(length=36), nullable=True))
    op.add_column('risks', sa.Column('gate_governance_approved_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('threat_scenarios', sa.Column('accepted_by', sa.String(length=36), nullable=True))
    op.add_column('threat_scenarios', sa.Column('accepted_at', sa.DateTime(timezone=True), nullable=True))
    op.add_column('users', sa.Column('credentials_changed_at', sa.DateTime(timezone=True), nullable=True))


def downgrade() -> None:
    op.drop_column('users', 'credentials_changed_at')
    op.drop_column('threat_scenarios', 'accepted_at')
    op.drop_column('threat_scenarios', 'accepted_by')
    op.drop_column('risks', 'gate_governance_approved_at')
    op.drop_column('risks', 'gate_governance_approved_by')
