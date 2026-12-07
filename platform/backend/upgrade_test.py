"""Do the migrations take a real database forward, and back?

Three things, each against a schema built by the migrations themselves rather
than by today's models:

1. A database at the first migration with no history is adopted and upgraded,
   and the later migrations really run. It used to be stamped at the latest
   revision, which skipped them, and this test could not see it: it built its
   "old" database from the current models, so there was nothing left to skip.
2. A 0.1.0 database, which predates migrations and lacks what 0.2.0 added, is
   refused with nothing changed, instead of being stamped and started broken.
3. Every migration's downgrade runs, and the upgrade runs again after it.

THIS DROPS THE WHOLE SCHEMA of the database in DATABASE_URL. It refuses to run
outside a development environment.
"""
import sys

from alembic import command
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text

from app.core.config import settings
from app.core.db import engine
from app.db_init import (
    INITIAL_REVISION,
    _alembic_config,
    _install_immutability_triggers,
    _migrate,
    _verify_immutability_triggers,
)

if not settings.is_development:
    print("upgrade_test.py drops every table in the database it is pointed at.")
    print("It only runs with ENVIRONMENT=development. This is '" + settings.environment + "'. Nothing was touched.")
    sys.exit(2)

PASS, FAIL = [], []
config = _alembic_config()
HEAD = ScriptDirectory.from_config(config).get_current_head()


def check(label, ok, detail=""):
    (PASS if ok else FAIL).append(label)
    print(("  PASS  " if ok else "  FAIL  ") + label + ("" if ok else "  -> " + str(detail)))


def empty_database():
    with engine.begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE"))
        c.execute(text("CREATE SCHEMA public"))
    engine.dispose()


def tables():
    return set(inspect(engine).get_table_names())


def columns(table):
    return {c["name"] for c in inspect(engine).get_columns(table)}


def revision():
    with engine.connect() as c:
        return c.execute(text("SELECT version_num FROM alembic_version")).scalar()


def schema_at_first_migration_without_history():
    empty_database()
    command.upgrade(config, INITIAL_REVISION)
    with engine.begin() as c:
        c.execute(text("DROP TABLE alembic_version"))
        c.execute(text(
            "INSERT INTO users (id, email, full_name, seniority, password_hash) "
            "VALUES ('legacy-user', 'legacy@example.com', 'Legacy Record', 'Director', 'x')"
        ))


print("\n-- 1. a database at the first migration, with no history ----")
schema_at_first_migration_without_history()
before = tables()
check("built by the first migration, not by today's models",
      "control_reviews" not in before and "pre_tier_assigned" in columns("risks"), sorted(before)[:5])
check("no migration history", "alembic_version" not in before)

_migrate()

check("migration history adopted", "alembic_version" in tables())
check("it ends at the latest revision", revision() == HEAD, (revision(), HEAD))
check("the later migrations ran: control_reviews and risk_assets exist",
      {"control_reviews", "risk_assets"} <= tables(), {"control_reviews", "risk_assets"} - tables())
check("the later migrations ran: the attested precondition columns are gone",
      "pre_tier_assigned" not in columns("risks"))
check("the later migrations ran: the newest columns exist",
      "credentials_changed_at" in columns("users") and "accepted_by" in columns("threat_scenarios"))
with engine.connect() as c:
    survived = c.execute(text("SELECT full_name FROM users WHERE id = 'legacy-user'")).scalar()
check("the pre-existing row survived", survived == "Legacy Record", survived)
check("no tables lost", before - {"alembic_version"} <= tables(), before - tables())
with engine.begin() as c:
    _install_immutability_triggers(c)
    try:
        _verify_immutability_triggers(c)
        check("append-only triggers verified after upgrade", True)
    except RuntimeError as exc:
        check("append-only triggers verified after upgrade", False, exc)
_migrate()
check("a second boot changes nothing", revision() == HEAD, revision())

print("\n-- 2. a 0.1.0 database is refused, untouched ----------------")
schema_at_first_migration_without_history()
with engine.begin() as c:
    # What 0.2.0 added without a migration, taken away again.
    for t in ("control_requirement_links", "requirement_assessments",
              "compliance_requirements", "compliance_frameworks"):
        c.execute(text("DROP TABLE IF EXISTS " + t + " CASCADE"))
    c.execute(text("ALTER TABLE attack_surfaces DROP COLUMN compliance_scopes"))
engine.dispose()
shape = tables()
try:
    _migrate()
    check("a 0.1.0 database is refused", False, "it was adopted")
except RuntimeError as exc:
    check("a 0.1.0 database is refused", True)
    check("the refusal says what it is and what to do",
          "0.1.0" in str(exc) and "Nothing has been changed" in str(exc), str(exc)[:160])
check("nothing was stamped", "alembic_version" not in tables())
check("no table was added or removed", tables() == shape, tables() ^ shape)
with engine.connect() as c:
    survived = c.execute(text("SELECT full_name FROM users WHERE id = 'legacy-user'")).scalar()
check("its data is still there", survived == "Legacy Record", survived)

print("\n-- 3. every downgrade runs, and the upgrade runs again ------")
empty_database()
command.upgrade(config, "head")
try:
    command.downgrade(config, INITIAL_REVISION)
    check("downgraded to the first migration", revision() == INITIAL_REVISION, revision())
    check("the downgrades undid what the upgrades did",
          "control_reviews" not in tables() and "pre_tier_assigned" in columns("risks"))
    command.upgrade(config, "head")
    check("and upgraded to the latest again", revision() == HEAD, revision())
except Exception as exc:  # a broken downgrade is a finding, not a crash
    check("downgrade and re-upgrade", False, type(exc).__name__ + ": " + str(exc)[:200])

print("\n" + "=" * 58)
print("passed: " + str(len(PASS)) + "   failed: " + str(len(FAIL)))
print("=" * 58)
sys.exit(1 if FAIL else 0)
