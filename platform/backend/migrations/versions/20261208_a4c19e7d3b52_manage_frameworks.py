"""manage frameworks

`compliance_frameworks.status`, `.source`, `.replaces_id` and `.retired_at`, so
a framework can be created, imported, versioned and retired in the platform
rather than only by dropping a file into config/frameworks (CFV-3, CFV-4,
ADO-4). Every framework already loaded came from a catalogue file and is in
use as published, which is what the defaults record.

Revision ID: a4c19e7d3b52
Revises: f3b7d9a04c61
Created: 2026-12-08 10:00:00.000000

"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa


revision: str = 'a4c19e7d3b52'
down_revision: str | None = 'f3b7d9a04c61'
branch_labels: str | None = None
depends_on: str | None = None


def upgrade() -> None:
    op.add_column('compliance_frameworks', sa.Column('status', sa.String(length=16), server_default='Published', nullable=False))
    op.add_column('compliance_frameworks', sa.Column('source', sa.String(length=16), server_default='catalogue', nullable=False))
    op.add_column('compliance_frameworks', sa.Column('replaces_id', sa.String(length=36), nullable=True))
    op.add_column('compliance_frameworks', sa.Column('retired_at', sa.DateTime(timezone=True), nullable=True))
    op.create_foreign_key(
        'compliance_frameworks_replaces_id_fkey', 'compliance_frameworks', 'compliance_frameworks',
        ['replaces_id'], ['id'], ondelete='SET NULL',
    )


def downgrade() -> None:
    op.drop_constraint('compliance_frameworks_replaces_id_fkey', 'compliance_frameworks', type_='foreignkey')
    op.drop_column('compliance_frameworks', 'retired_at')
    op.drop_column('compliance_frameworks', 'replaces_id')
    op.drop_column('compliance_frameworks', 'source')
    op.drop_column('compliance_frameworks', 'status')
