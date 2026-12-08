"""complexity profiles

`engine_profile` holds the complexity profile in force (PRF-5), one row, read at
the start of every transaction by every process.

Separation of duties moves from three CHECK constraints to one trigger that
reads that row (PRF-6). A CHECK constraint can only see the row being written,
so it enforced SEP-1, PINV-5's no-self-approval and TINV-2's independent
sign-off for every installation, including a team of one, where they cannot be
satisfied at all. The trigger enforces exactly the same conditions unless the
profile in force has switched separation of duties off, and it still refuses a
direct SQL write that the service layer would refuse.

Revision ID: b7e2d4f19a60
Revises: f3b7d9a04c61
Created: 2026-12-08 14:00:00.000000

"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql


revision: str = 'b7e2d4f19a60'
down_revision: str | None = 'f3b7d9a04c61'
branch_labels: str | None = None
depends_on: str | None = None


RULE_RELAXED = """
CREATE OR REPLACE FUNCTION grc_rule_relaxed(rule text) RETURNS boolean AS $$
    SELECT COALESCE(
        (SELECT rule = ANY (relaxed_rules) FROM engine_profile WHERE id = 1),
        false
    )
$$ LANGUAGE sql STABLE;
"""

SEPARATION = """
CREATE OR REPLACE FUNCTION grc_separation_of_duties() RETURNS trigger AS $$
BEGIN
    IF TG_TABLE_NAME = 'risks' THEN
        IF NEW.risk_owner_id IS NOT NULL AND NEW.risk_stakeholder_id IS NOT NULL
           AND NEW.risk_owner_id = NEW.risk_stakeholder_id
           AND NOT grc_rule_relaxed('SEP-1') THEN
            RAISE EXCEPTION 'SEP-1: the Risk Owner is never also the Risk Stakeholder'
                USING ERRCODE = 'check_violation',
                      CONSTRAINT = 'ck_risks_sep1_owner_not_stakeholder';
        END IF;
    ELSIF TG_TABLE_NAME = 'policies' THEN
        IF NEW.approved_by IS NOT NULL AND NEW.policy_owner_id IS NOT NULL
           AND NEW.approved_by = NEW.policy_owner_id
           AND NOT grc_rule_relaxed('PINV-5.2') THEN
            RAISE EXCEPTION 'PINV-5: a policy is never approved by its own owner'
                USING ERRCODE = 'check_violation',
                      CONSTRAINT = 'ck_policies_no_self_approval';
        END IF;
    ELSIF TG_TABLE_NAME = 'threat_models' THEN
        IF NEW.appsec_signoff_by IS NOT NULL
           AND NEW.appsec_signoff_by = NEW.system_owner_id
           AND NOT grc_rule_relaxed('TINV-2.3') THEN
            RAISE EXCEPTION 'TINV-2: the AppSec sign-off never comes from the System Owner'
                USING ERRCODE = 'check_violation',
                      CONSTRAINT = 'ck_threat_models_appsec_independent';
        END IF;
    END IF;
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;
"""

TABLES = ("risks", "policies", "threat_models")


def upgrade() -> None:
    op.create_table(
        'engine_profile',
        sa.Column('id', sa.Integer(), nullable=False),
        sa.Column('profile', sa.String(length=16), nullable=False),
        sa.Column('overrides', postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column('relaxed_rules', postgresql.ARRAY(sa.String(length=32)), nullable=False),
        sa.Column('version', sa.Integer(), nullable=False),
        sa.Column('updated_by', sa.String(length=36), nullable=True),
        sa.Column('updated_at', sa.DateTime(timezone=True), server_default=sa.text('now()'), nullable=False),
        sa.CheckConstraint('id = 1', name='ck_engine_profile_single_row'),
        sa.ForeignKeyConstraint(['updated_by'], ['users.id'], ondelete='SET NULL'),
        sa.PrimaryKeyConstraint('id'),
    )
    op.execute(RULE_RELAXED)
    op.execute(SEPARATION)
    op.drop_constraint('ck_risks_sep1_owner_not_stakeholder', 'risks', type_='check')
    op.drop_constraint('ck_policies_no_self_approval', 'policies', type_='check')
    op.drop_constraint('ck_threat_models_appsec_independent', 'threat_models', type_='check')
    for table in TABLES:
        op.execute(
            f"CREATE TRIGGER trg_{table}_separation_of_duties BEFORE INSERT OR UPDATE ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION grc_separation_of_duties()"
        )


def downgrade() -> None:
    for table in TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS trg_{table}_separation_of_duties ON {table}")
    op.create_check_constraint(
        'ck_threat_models_appsec_independent', 'threat_models',
        'appsec_signoff_by IS NULL OR appsec_signoff_by <> system_owner_id',
    )
    op.create_check_constraint(
        'ck_policies_no_self_approval', 'policies',
        'approved_by IS NULL OR policy_owner_id IS NULL OR approved_by <> policy_owner_id',
    )
    op.create_check_constraint(
        'ck_risks_sep1_owner_not_stakeholder', 'risks',
        'risk_owner_id IS NULL OR risk_stakeholder_id IS NULL OR risk_owner_id <> risk_stakeholder_id',
    )
    op.execute("DROP FUNCTION IF EXISTS grc_separation_of_duties()")
    op.execute("DROP FUNCTION IF EXISTS grc_rule_relaxed(text)")
    op.drop_table('engine_profile')
