"""Where the complexity profile is kept, and how it changes (PRF-5, PRF-6, PRF-7).

One row. `profile` and `overrides` are what an Admin chose; `relaxed_rules` is
the resolved list of switched-off rule ids, written alongside so the database
triggers enforcing separation of duties can read it without knowing the
presets. `version` increases on every change, and each process compares it at
the start of a transaction to know when to reload.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String, func, select
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, Session, mapped_column

from app.core import profile as prf
from app.core.db import Base


class EngineProfile(Base):
    __tablename__ = "engine_profile"
    __table_args__ = (CheckConstraint("id = 1", name="ck_engine_profile_single_row"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    profile: Mapped[str] = mapped_column(String(16), nullable=False)
    overrides: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    relaxed_rules: Mapped[list] = mapped_column(ARRAY(String(32)), nullable=False, default=list)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_by: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


def ensure(session: Session) -> EngineProfile:
    """The row, created from governance.yml the first time (PRF-5).

    engine.profile and engine.overrides in governance.yml are where an
    installation starts. After the first boot the profile is changed on the
    Settings page, and a restart does not put it back.
    """
    from app.core.governance import governance

    row = session.get(EngineProfile, 1)
    if row is not None:
        return row
    effective = prf.resolve(governance.engine_profile, governance.engine_overrides)
    row = EngineProfile(
        id=1,
        profile=effective.profile,
        overrides=effective.overrides,
        relaxed_rules=sorted(effective.relaxed_rules),
        version=1,
    )
    session.add(row)
    session.flush()
    return row


def load(session: Session) -> prf.Effective:
    row = ensure(session)
    effective = prf.resolve(row.profile, row.overrides, row.version)
    prf.set_current(effective)
    return effective


def _diff(before: prf.Effective, after: prf.Effective) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if before.profile != after.profile:
        out["profile"] = {"from": before.profile, "to": after.profile}
    for section in ("modules", "switches", "automatic", "cascades"):
        was, now = getattr(before, section), getattr(after, section)
        on, off = sorted(now - was), sorted(was - now)
        if on or off:
            out[section] = {"on": on, "off": off}
    return out


def impact(session: Session, before: prf.Effective, after: prf.Effective) -> dict[str, Any]:
    """What a change would do to the records already there (PRF-7).

    Loosening never invalidates a record. Tightening can: a risk owned by its
    own stakeholder was fine a moment ago and now breaks SEP-1. Existing
    records are not refused retroactively, because refusing every later edit
    to them would freeze them; they are listed, so the change is made knowing
    what has to be put right.
    """
    from app.engine.invariants import invariants

    tightened = sorted(after.switches - before.switches)
    newly_enforced = set(before.relaxed_rules) - set(after.relaxed_rules)
    breaking: list[dict[str, Any]] = []
    checked = [inv for inv in invariants.all() if inv.id in newly_enforced]
    if checked:
        from app.core.service import entity_model

        for inv in checked:
            model = entity_model(inv.entity)
            if model is None:
                continue
            refs = []
            for record in session.execute(select(model)).scalars():
                try:
                    ok = bool(inv.holds(record, _Ctx(session)))
                except Exception:
                    ok = False
                if not ok:
                    refs.append(str(getattr(record, "reference", None) or record.id))
            if refs:
                breaking.append({"rule": inv.id, "entity": inv.entity, "records": refs[:50],
                                 "count": len(refs)})
    from app.core.service import waiting_at_automatic_steps

    newly_automatic = after.automatic - before.automatic
    waiting = [
        w for w in waiting_at_automatic_steps(session, after)
        if any(step.startswith(w["entity"] + ".") for step in newly_automatic)
    ]
    hidden = []
    for key in sorted(before.modules - after.modules):
        hidden.append({"module": key, "label": prf.MODULES[key].label})
    return {
        "changes": _diff(before, after),
        "switches_tightened": tightened,
        "records_breaking_new_rules": breaking,
        "modules_hidden": hidden,
        "waiting_at_automatic_steps": waiting,
        "note": (
            "Records are kept when a module is switched off, and come back when it "
            "is switched on. A record that breaks a rule just switched on is not "
            "changed; it is refused at its next edit until it is put right."
        ),
    }


class _Ctx:
    def __init__(self, session: Session) -> None:
        self.session = session
        self.payload: dict[str, Any] = {}
        self.actor_id = None
        self.actor_roles: tuple[str, ...] = ()


def save(
    session: Session, actor_id: str | None, profile: str, overrides: Any, dry_run: bool = False
) -> dict[str, Any]:
    from app.engine.audit import AuditTrail

    row = ensure(session)
    session.refresh(row, with_for_update=True)
    before = prf.resolve(row.profile, row.overrides, row.version)
    after = prf.resolve(profile, overrides, row.version + 1)
    report = impact(session, before, after)
    if dry_run or not report["changes"] and after.overrides == before.overrides:
        session.rollback()
        return {"saved": False, "impact": report, **prf.describe(after if dry_run else before)}
    row.profile = after.profile
    row.overrides = after.overrides
    row.relaxed_rules = sorted(after.relaxed_rules)
    row.version = after.version
    row.updated_by = actor_id
    row.updated_at = func.now()
    AuditTrail.record(
        session,
        actor_id=actor_id,
        entity_type="engine_profile",
        entity_id="1",
        action="PROFILE_CHANGED",
        changed_fields={**report["changes"], "overrides": after.overrides},
    )
    session.commit()
    prf.set_current(after)
    # A record already waiting at a step this made automatic moves on now,
    # not whenever somebody next happens to edit it (PRF-3).
    from app.core.service import sweep_automatic_steps

    report["advanced"] = sweep_automatic_steps(session, actor_id) if after.automatic else []
    session.commit()
    return {"saved": True, "impact": report, **prf.describe(after)}


def requires_module(key: str) -> Any:
    """A router dependency serving its routes only while `key` is switched on."""
    from fastapi import Depends

    from app.core.db import get_session
    from app.core.errors import ModuleOff

    def check(session: Session = Depends(get_session)) -> None:
        session.connection()  # starts the transaction, which brings the profile up to date
        if not prf.module_on(key):
            raise ModuleOff(
                prf.MODULES[key].label + " is switched off in this installation's "
                "complexity profile. An Admin switches it on under Settings, Complexity; "
                "its records were kept.",
                detail={"rule": "PRF-4", "module": key},
            )

    return Depends(check)
