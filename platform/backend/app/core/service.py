"""Base service.

Every module's service subclasses this. The point is that there is exactly one
write path, and that path always runs the same four steps in the same order:

    1. mutate           apply the caller's change
    2. enforce          run every invariant registered for the entity
    3. cascade          propagate to related entities
    4. audit            record what happened, including the gate evaluation

Skipping any of them is not possible from a router, because routers never touch
the session directly.
"""

from __future__ import annotations

from typing import Any, Generic, Sequence, TypeVar

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

import logging

from sqlalchemy import event
from sqlalchemy.exc import IntegrityError

from app.core.db import SessionLocal
from app.core.errors import Conflict, DomainError, Forbidden, NotFound
from app.engine import AuditTrail, StateMachine, TransitionContext, cascades, invariants

logger = logging.getLogger("grc.service")

T = TypeVar("T")

# Bounds a chain of automatic steps. The longest the profiles allow is three;
# this only stops a misconfiguration from looping.
MAX_AUTOMATIC_STEPS = 8


def entity_model(entity_name: str) -> type | None:
    """The model behind a lifecycle entity name, from the services that own them."""
    stack = list(LifecycleService.__subclasses__())
    while stack:
        cls = stack.pop()
        stack.extend(cls.__subclasses__())
        if getattr(cls, "entity_name", None) == entity_name and getattr(cls, "model", None):
            return cls.model
    return None


class LifecycleService(Generic[T]):
    """Generic CRUD plus gated transitions for one entity type."""

    model: type
    machine: StateMachine
    entity_name: str
    reference_prefix: str = ""
    reference_field: str = "reference"

    # Fields whose permitted values come from config/governance.yml rather than
    # from a CHECK constraint, so an organisation can change its taxonomy
    # without a schema migration. Validated on every create and update.
    taxonomy: dict[str, str] = {}

    # Which permissions.edit list governs changes to this record's content
    # (codified-rules 2.5). None means the record has no edit rule of its own.
    edit_kind: str | None = None

    # Fields that name a person as accountable, and the role each requires
    # (ROLE-1). Set to the same map the module's ownership invariant uses, so a
    # deactivated person cannot be newly named in one (USR-4).
    owner_roles: dict[str, str] = {}

    def __init__(self, session: Session, actor_id: str | None, actor_roles: Sequence[str] = ()):
        self.session = session
        self.actor_id = actor_id
        self.actor_roles = tuple(actor_roles)
        # Who is acting in this transaction, for the automatic steps taken
        # when it commits (PRF-3).
        if actor_id is not None:
            session.info["actor"] = (actor_id, self.actor_roles)

    # -- context ----------------------------------------------------------

    def context(self, **payload: Any) -> TransitionContext:
        return TransitionContext(
            session=self.session,
            actor_id=self.actor_id,
            actor_roles=self.actor_roles,
            payload=payload,
        )

    # -- reads ------------------------------------------------------------

    def get(self, entity_id: str) -> T:
        entity = self.session.get(self.model, entity_id)
        if entity is None:
            raise NotFound(self.entity_name + " " + entity_id + " not found")
        return entity

    def list(self, **filters: Any) -> list[T]:
        stmt = select(self.model)
        for field, value in filters.items():
            if value is None:
                continue
            column = getattr(self.model, field, None)
            if column is None:
                continue
            stmt = stmt.where(column == value)
        return list(self.session.execute(stmt).scalars().all())

    # -- references -------------------------------------------------------

    def next_reference(self) -> str:
        """Human-readable sequential identifier, e.g. RISK-004."""
        if not self.reference_prefix:
            raise NotImplementedError(self.entity_name + " has no reference prefix")
        column = getattr(self.model, self.reference_field)
        # One allocation at a time per prefix, until this transaction ends. Two
        # people creating a risk in the same instant both counted the same
        # rows, both took RISK-008, and one of them got a constraint error.
        self.session.execute(
            text("SELECT pg_advisory_xact_lock(hashtext(:p))"), {"p": "ref:" + self.reference_prefix}
        )
        count = self.session.execute(select(func.count()).select_from(self.model)).scalar_one()
        candidate = self.reference_prefix + "-" + str(count + 1).zfill(3)
        # Tolerate gaps from deletions without ever colliding.
        while self.session.execute(select(column).where(column == candidate)).first():
            count += 1
            candidate = self.reference_prefix + "-" + str(count + 1).zfill(3)
        return candidate

    # -- taxonomy ---------------------------------------------------------

    def validate_taxonomy(self, values: dict[str, Any]) -> None:
        # Refuse a value that is not in the configured list, and name the
        # configuration key so the operator knows where to add it.
        from app.core.governance import governance

        for field, config_key in self.taxonomy.items():
            if field not in values:
                continue
            value = values[field]
            if value is None:
                continue
            allowed = getattr(governance, config_key)
            if value not in allowed:
                raise Conflict(
                    str(value)
                    + " is not a permitted "
                    + field.replace("_", " ")
                    + ". Configured values are: "
                    + ", ".join(str(a) for a in allowed)
                    + ". Add it to config/governance.yml and restart the API "
                    + "to widen the taxonomy.",
                    detail={"field": field, "allowed": list(allowed)},
                )

    # -- enforcement ------------------------------------------------------

    def enforce(self, entity: Any, entity_name: str | None = None, **payload: Any) -> None:
        invariants.enforce(
            entity_name or self.entity_name, entity, self.context(**payload)
        )

    def invariant_report(self, entity: Any, entity_name: str | None = None) -> list[dict[str, Any]]:
        return invariants.evaluate_all(
            entity_name or self.entity_name, entity, self.context()
        )

    # -- writes -----------------------------------------------------------

    def apply(self, entity: Any, changes: dict[str, Any], *, action: str = "UPDATE") -> Any:
        """Apply a partial update, enforce invariants, audit the field-level diff."""
        self.validate_taxonomy(changes)
        if self.owner_roles:
            from app.core.ownership import assert_assignable

            assert_assignable(self.session, entity, changes, self.owner_roles)
        before = {k: getattr(entity, k, None) for k in changes}
        for field, value in changes.items():
            if not hasattr(entity, field):
                continue
            setattr(entity, field, value)
        self.session.flush()
        self.enforce(entity)
        diff = AuditTrail.diff(before, {k: getattr(entity, k, None) for k in changes})
        if diff:
            AuditTrail.record(
                self.session,
                actor_id=self.actor_id,
                entity_type=self.entity_name,
                entity_id=entity.id,
                action=action,
                changed_fields=diff,
            )
        return entity

    def create(self, entity: Any, *, action: str = "CREATE") -> Any:
        self.validate_taxonomy(
            {f: getattr(entity, f, None) for f in self.taxonomy}
        )
        if self.owner_roles:
            from app.core.ownership import assert_assignable

            named = {f: getattr(entity, f, None) for f in self.owner_roles}
            assert_assignable(self.session, object(), named, self.owner_roles)
        self.session.add(entity)
        self.session.flush()
        self.enforce(entity)
        AuditTrail.record(
            self.session,
            actor_id=self.actor_id,
            entity_type=self.entity_name,
            entity_id=entity.id,
            action=action,
            changed_fields={"created": True},
        )
        return entity

    # -- transitions ------------------------------------------------------

    def gate_report(self, entity: Any) -> list[dict[str, Any]]:
        return self.machine.gate_report(entity, self.context())

    def evaluate(self, entity: Any, target: str, **payload: Any) -> dict[str, Any]:
        return self.machine.evaluate(entity, target, self.context(**payload)).as_dict()

    def transition(
        self, entity: Any, target: str, system: bool = False, **payload: Any
    ) -> dict[str, Any]:
        """Fire a gated transition. Gate, invariants, cascades and audit all land
        in one transaction; any failure rolls the whole thing back.

        `system=True` is for transitions the specification makes automatic, not
        discretionary. It waives the role check and nothing else."""
        ctx = self.context(**payload)
        # Take the row, and read it again as it now is. Two people firing
        # different transitions on one record at the same moment both read the
        # same state, both passed their gates, both ran their cascades, and the
        # last commit won. The second now waits for the first, sees the state
        # the first left, and is told that transition is no longer valid.
        self.lock(entity)
        result, transition = self.machine.fire(entity, target, ctx, system=system)

        self.on_transition(entity, result, transition, payload)
        self.session.flush()

        # Invariants run after the transition so rules that only bind in the new
        # state (RINV-6 at readout, CINV-8 at deprecation) are actually evaluated.
        self.enforce(entity, **payload)

        effects = cascades.emit_all(
            transition.cascades,
            self.session,
            self.entity_name,
            entity.id,
            self.actor_id,
            **payload,
        )
        self.session.flush()

        AuditTrail.record_transition(
            self.session,
            actor_id=self.actor_id,
            entity_type=self.entity_name,
            entity_id=entity.id,
            gate_result=result,
            cascade_effects=effects,
        )
        automatic = self.advance(entity)
        self.session.commit()
        return {
            "entity_id": entity.id,
            "from": result.source,
            "to": result.target,
            "gate": result.gate,
            "checks": [c.as_dict() for c in result.checks],
            "cascades": effects,
            "automatic": automatic,
        }

    def advance(self, entity: Any) -> list[dict[str, Any]]:
        """Take every step the complexity profile makes automatic (PRF-3).

        From the record's current state, a gate the profile marks automatic is
        fired by the platform as soon as its conditions hold, then the same is
        tried from the state it lands in. It is the same gate a person would
        fire, with the same preconditions, invariants, cascades and audit: only
        the role check is waived, as for any transition the platform makes.
        A gate whose conditions do not hold yet is left for the next change.
        Does not commit; it runs inside the caller's transaction.
        """
        machine = getattr(self, "machine", None)
        if machine is None:
            return []
        if machine.entity != self.entity_name:
            return []
        taken: list[dict[str, Any]] = []
        for _ in range(MAX_AUTOMATIC_STEPS):
            step = machine.automatic_from(machine.current_state(entity))
            if step is None:
                break
            ctx = self.context()
            if not machine.evaluate(entity, step.target, ctx).passed:
                break
            # A step that turns out to break a rule is not taken, and must not
            # take the person's own change down with it.
            savepoint = self.session.begin_nested()
            try:
                result, transition = machine.fire(entity, step.target, ctx, system=True)
                self.on_transition(entity, result, transition, {})
                self.session.flush()
                self.enforce(entity)
                effects = cascades.emit_all(
                    transition.cascades, self.session, self.entity_name, entity.id, self.actor_id
                )
                self.session.flush()
                AuditTrail.record_transition(
                    self.session,
                    actor_id=self.actor_id,
                    entity_type=self.entity_name,
                    entity_id=entity.id,
                    gate_result=result,
                    cascade_effects=effects,
                    automatic=True,
                )
                savepoint.commit()
            except (DomainError, IntegrityError) as exc:
                savepoint.rollback()
                logger.info("automatic step %s on %s %s not taken: %s",
                            step.gate, self.entity_name, entity.id, exc)
                break
            taken.append({"from": result.source, "to": result.target, "gate": result.gate,
                          "cascades": effects})
        return taken

    def on_transition(self, entity: Any, result: Any, transition: Any, payload: dict) -> None:
        """Hook for module-specific side effects that belong to the transition
        itself rather than to a cascade. Overridden where needed."""
        return None

    # -- helpers ----------------------------------------------------------

    def can_edit(self, also_user: str | None = None) -> bool:
        from app.core.governance import governance

        if self.edit_kind is None:
            return True
        allowed = governance.edit_permissions.get(self.edit_kind, ())
        return any(r in self.actor_roles for r in allowed) or (
            also_user is not None and also_user == self.actor_id
        )

    def require_open(self, entity: Any, machine: StateMachine | None = None) -> None:
        """PERM-7: a record in a final state is not edited.

        Closed risks, completed treatments, deprecated policies and
        decommissioned deployments all used to accept edits, so the record of
        how something ended could be rewritten afterwards. Leaving a final
        state is a transition (reopening a risk), and it is audited as one.
        """
        machine = machine or getattr(self, "machine", None)
        if machine is None:
            return
        state = getattr(entity, machine.state_field, None)
        if state in machine.terminal:
            label = getattr(entity, "reference", None) or self.entity_name
            raise Conflict(
                "PERM-7: " + str(label) + " is " + str(state).replace("_", " ")
                + ", which is final. It cannot be changed"
                + (
                    "; " + " or ".join(sorted(t.gate for t in machine.transitions if t.source == state))
                    + " leaves that state."
                    if any(t.source == state for t in machine.transitions)
                    else "."
                ),
                detail={"rule": "PERM-7", "state": state},
            )

    def require_edit(self, also_user: str | None = None, entity: Any = None) -> None:
        """PERM-1: only the configured roles change what a record says.

        Roles used to gate transitions and nothing else, so anyone signed in
        could rewrite a risk's statement, change its owners, link controls to
        it or set its scores. `also_user` admits one named person besides the
        configured roles, such as an asset's own system owner. Pass `entity`
        to also refuse a record in a final state (PERM-7).
        """
        from app.core.governance import governance

        if self.can_edit(also_user):
            if entity is not None:
                self.require_open(entity)
            return
        allowed = governance.edit_permissions.get(self.edit_kind or "", ())
        raise Forbidden(
            "PERM-1: changing a " + str(self.edit_kind) + " requires one of: "
            + (", ".join(allowed) or "no role (none is configured)")
            + ". Who may edit is set in permissions.edit." + str(self.edit_kind)
            + " in config/governance.yml.",
            detail={"rule": "PERM-1", "record": self.edit_kind, "allowed": list(allowed)},
        )

    def update(self, entity: Any, changes: dict[str, Any]) -> Any:
        """An edit made by a person, as opposed to a change made by the engine.
        Routers call this; internal flows keep calling apply."""
        self.lock(entity)
        self.require_edit(entity=entity)
        return self.apply(entity, changes)

    def lock(self, entity: Any) -> None:
        """Hold this record for the rest of the transaction (SELECT FOR UPDATE)."""
        if getattr(entity, "id", None) is None:
            return
        self.session.flush()
        self.session.refresh(entity, with_for_update=True)

    def require_role(self, *roles: str) -> None:
        if not any(r in self.actor_roles for r in roles):
            raise Conflict("this action requires one of: " + ", ".join(roles))


def service_for(model: type) -> type[LifecycleService] | None:
    stack = list(LifecycleService.__subclasses__())
    while stack:
        cls = stack.pop()
        stack.extend(cls.__subclasses__())
        machine = getattr(cls, "machine", None)
        if getattr(cls, "model", None) is model and machine is not None                 and machine.entity == cls.entity_name:
            return cls
    return None


@event.listens_for(SessionLocal, "before_commit")
def _take_automatic_steps(session) -> None:
    """PRF-3, wherever the change came from.

    A record can become ready to move on through any write: an edit, a linked
    control reaching Operating, a cascade from another record. Rather than
    every route remembering to ask, every record this transaction holds is
    offered its automatic step as the transaction commits.
    """
    from app.core import profile

    if not profile.current().automatic or session.info.get("advancing"):
        return
    actor_id, roles = session.info.get("actor") or (None, ())
    session.info["advancing"] = True
    try:
        for obj in list(session.identity_map.values()):
            cls = service_for(type(obj))
            if cls is None or cls.machine.automatic_from(cls.machine.current_state(obj)) is None:
                continue
            cls(session, actor_id, roles).advance(obj)
        session.flush()
    finally:
        session.info["advancing"] = False


def _automatic_services(effective: Any = None) -> list[tuple[type[LifecycleService], set[str]]]:
    """Every service with an automatic step on, and the states it leaves from."""
    from app.core import profile

    steps = (effective or profile.current()).automatic
    out = []
    seen: set[type] = set()
    stack = list(LifecycleService.__subclasses__())
    while stack:
        cls = stack.pop()
        stack.extend(cls.__subclasses__())
        machine = getattr(cls, "machine", None)
        model = getattr(cls, "model", None)
        if machine is None or model is None or model in seen or machine.entity != cls.entity_name:
            continue
        sources = {
            t.source for t in machine._edges.values()
            if t.roles and t.source != "*" and f"{machine.entity}.{t.gate}" in steps
        }
        if sources:
            seen.add(model)
            out.append((cls, sources))
    return out


def waiting_at_automatic_steps(session: Session, effective: Any = None) -> list[dict[str, Any]]:
    """Records sitting in a state an automatic step leaves from (PRF-3, PRF-7).

    `effective` is the profile to read the steps from: the impact preview
    passes the one being proposed. Each is offered its step when the profile is
    applied, and moves on if that step's conditions hold.
    """
    out = []
    for cls, sources in _automatic_services(effective):
        field = getattr(cls.model, cls.machine.state_field)
        count = session.execute(
            select(func.count()).select_from(cls.model).where(field.in_(sources))
        ).scalar_one()
        if count:
            out.append({"entity": cls.entity_name, "states": sorted(sources), "count": count})
    return out


def sweep_automatic_steps(session: Session, actor_id: str | None = None) -> list[str]:
    """Offer every waiting record its automatic step (PRF-3).

    The commit hook covers a record somebody writes to. This covers the rest: a
    record already waiting when the profile made its step automatic, and one
    whose condition came true with time rather than a write (a policy's
    effective date). Runs when the profile changes and with the scheduled jobs.
    Does not commit.
    """
    moved: list[str] = []
    session.info["advancing"] = True
    try:
        for cls, sources in _automatic_services():
            field = getattr(cls.model, cls.machine.state_field)
            records = session.execute(select(cls.model).where(field.in_(sources))).scalars().all()
            service = cls(session, actor_id, ())
            for record in records:
                if service.advance(record):
                    moved.append(str(getattr(record, cls.reference_field, None) or record.id))
        session.flush()
    finally:
        session.info["advancing"] = False
    return moved
