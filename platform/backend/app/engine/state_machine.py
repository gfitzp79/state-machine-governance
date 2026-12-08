"""Generic, declarative state machine.

Every lifecycle in the platform (risk, control objective, control deployment,
policy, policy exception, treatment, threat model) is expressed as an instance of
`StateMachine`. A module declares its states, its legal edges, and the named
preconditions guarding each edge. Nothing else in the codebase is permitted to
mutate a lifecycle field directly.

Design principle carried over from the specification: gates are enforced here, at
the service layer, never in the UI. The UI may hide a button for convenience but
correctness does not depend on it.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field, replace
from typing import Any

from app.core.errors import GateBlocked, InvalidTransition

logger = logging.getLogger("grc.engine")


@dataclass(frozen=True)
class TransitionContext:
    """Everything a precondition may consult beyond the entity itself."""

    session: Any
    actor_id: str | None = None
    actor_roles: tuple[str, ...] = ()
    payload: dict[str, Any] = field(default_factory=dict)

    def has_role(self, *roles: str) -> bool:
        return any(r in self.actor_roles for r in roles)


@dataclass(frozen=True)
class CheckResult:
    """The outcome of a single named precondition. Surfaced verbatim to the UI so
    a blocked transition tells the user exactly which condition failed."""

    id: str
    name: str
    passed: bool
    detail: str = ""
    # Set on a failed check that the request itself can satisfy, such as a
    # reason typed when the transition is fired. A gate report is evaluated
    # with no request, so without this the check reads as a hard block and the
    # interface never offers the field that would clear it.
    satisfiable_by: str | None = None
    # Passed because the complexity profile switches this rule off (PRF-2),
    # not because it was met. Reported so nobody reads one as the other.
    relaxed: bool = False

    def as_dict(self) -> dict[str, Any]:
        out = {"id": self.id, "name": self.name, "passed": self.passed, "detail": self.detail}
        if self.satisfiable_by:
            out["satisfiable_by"] = self.satisfiable_by
        if self.relaxed:
            out["relaxed"] = True
        return out


@dataclass(frozen=True)
class GateResult:
    gate: str
    source: str
    target: str
    checks: tuple[CheckResult, ...]

    @property
    def passed(self) -> bool:
        return all(c.passed for c in self.checks)

    @property
    def failures(self) -> tuple[CheckResult, ...]:
        return tuple(c for c in self.checks if not c.passed)

    @property
    def inputs_needed(self) -> tuple[str, ...]:
        """What the request must carry for this gate to pass, when that is the
        only thing missing. Empty when any failure is a real block."""
        if any(not c.passed and not c.satisfiable_by for c in self.checks):
            return ()
        return tuple(sorted({c.satisfiable_by for c in self.checks if not c.passed and c.satisfiable_by}))

    def as_dict(self) -> dict[str, Any]:
        return {
            "gate": self.gate,
            "source": self.source,
            "target": self.target,
            "passed": self.passed,
            "inputs_needed": list(self.inputs_needed),
            "checks": [c.as_dict() for c in self.checks],
        }


Predicate = Callable[[Any, TransitionContext], bool]


@dataclass(frozen=True)
class Precondition:
    """A single, individually reportable gate condition.

    `id` is the specification reference (a gate item number, or the invariant the
    condition enforces) so every block is traceable back to the codified rules.
    """

    id: str
    name: str
    predicate: Predicate
    detail: str = ""
    # "reason" when the condition is met by a reason supplied with the
    # transition request. Reported so the interface asks for it.
    requires_input: str | None = None

    def evaluate(self, entity: Any, ctx: TransitionContext) -> CheckResult:
        from app.core import profile

        if profile.relaxed(self.id):
            return CheckResult(self.id, self.name, True, profile.relaxed_note(self.id), relaxed=True)
        try:
            passed = bool(self.predicate(entity, ctx))
        except Exception:  # a precondition must never 500 the request
            # It fails closed, and it is logged. It used to return the
            # exception text to the caller, which for a database error is the
            # SQL statement and its parameters, and to log nothing.
            logger.exception("precondition %s raised while being evaluated", self.id)
            return CheckResult(
                self.id, self.name, False,
                "This condition could not be evaluated. It has been logged for the "
                "platform's operators.",
            )
        return CheckResult(
            self.id,
            self.name,
            passed,
            "" if passed else profile.without_relaxed(self.detail),
            None if passed else self.requires_input,
        )


@dataclass(frozen=True)
class Transition:
    source: str
    target: str
    gate: str
    preconditions: tuple[Precondition, ...] = ()
    cascades: tuple[str, ...] = ()
    # Who may fire it. Empty means no person: only the platform, as a system
    # transition. These are the defaults; transitions.<entity>.<gate> in
    # config/governance.yml replaces them for one organisation.
    roles: tuple[str, ...] = ()
    description: str = ""


# Every lifecycle the application defines, by entity. Lets the start-up check
# notice configuration for a lifecycle that does not exist.
MACHINES: dict[str, "StateMachine"] = {}


class TransitionConfigError(RuntimeError):
    """transitions.* in config/governance.yml names something that cannot be applied."""


class StateMachine:
    """Declarative lifecycle definition plus the single entry point for firing a
    transition. `fire` is the only sanctioned way to change a lifecycle field."""

    def __init__(
        self,
        entity: str,
        state_field: str,
        initial: str,
        states: Sequence[str],
        transitions: Iterable[Transition],
        terminal: Sequence[str] = (),
    ) -> None:
        self.entity = entity
        self.state_field = state_field
        self.initial = initial
        self.states = tuple(states)
        self.terminal = tuple(terminal)
        self._edges: dict[tuple[str, str], Transition] = {}
        for t in transitions:
            if t.source != "*" and t.source not in self.states:
                raise ValueError(entity + ": unknown source state " + t.source)
            if t.target not in self.states:
                raise ValueError(entity + ": unknown target state " + t.target)
            self._edges[(t.source, t.target)] = t
        self._default_roles = {t.gate: t.roles for t in self._edges.values()}

        from app.core.governance import governance

        self.configure_roles(governance.transition_roles.get(entity, {}))
        MACHINES[entity] = self

    # -- configuration ----------------------------------------------------

    def configure_roles(self, by_gate: dict[str, tuple[str, ...]]) -> None:
        """Who may fire each gate, as this organisation has set it (PERM-8).

        Every gate's roles were written into its definition, so an organisation
        whose Risk Committee closes risks, rather than its CISO, had to change
        code. A gate named here takes the roles given; a gate not named keeps
        its default. A gate is the unit because it is the decision: one gate
        may cover several edges, such as sending a risk back to Treatment from
        any of three phases, and they are one decision with one set of roles.
        """
        gates = {t.gate for t in self._edges.values()}
        system_only = {g for g, r in self._default_roles.items() if not r}
        for gate, roles in by_gate.items():
            where = "transitions." + self.entity + "." + gate
            if gate not in gates:
                raise TransitionConfigError(
                    where + ": the " + self.entity.replace("_", " ") + " lifecycle has no "
                    "gate of that name. Its gates are: " + ", ".join(sorted(gates - system_only))
                )
            if gate in system_only:
                raise TransitionConfigError(
                    where + ": this transition is made by the platform, on a date or an "
                    "event, and no person fires it. Remove it from the configuration."
                )
            if not roles:
                raise TransitionConfigError(
                    where + " is empty, which would leave nobody able to make this "
                    "decision. Remove the entry to keep the default roles."
                )
        for key, t in list(self._edges.items()):
            roles = tuple(by_gate.get(t.gate, self._default_roles[t.gate]))
            if roles != t.roles:
                self._edges[key] = replace(t, roles=roles)

    def default_roles(self, gate: str) -> tuple[str, ...]:
        return self._default_roles.get(gate, ())

    # -- introspection ----------------------------------------------------

    @property
    def transitions(self) -> tuple[Transition, ...]:
        return tuple(self._edges.values())

    def lookup(self, source: str, target: str) -> Transition | None:
        """The edge from `source` to `target`, if there is one.

        A wildcard edge ("from any state") does not apply to a state already
        final, and never from a state to itself. It used to do both, so a
        decommissioned deployment could be decommissioned again and re-run
        every cascade that goes with it. Leaving a final state takes an edge
        that names it, such as reopening a closed risk.
        """
        direct = self._edges.get((source, target))
        if direct is not None:
            return direct
        if source == target or source in self.terminal:
            return None
        return self._edges.get(("*", target))

    def targets_from(self, source: str) -> tuple[str, ...]:
        direct = [t for (s, t) in self._edges if s == source]
        wildcard = (
            [] if source in self.terminal
            else [t for (s, t) in self._edges if s == "*" and t != source]
        )
        return tuple(dict.fromkeys(direct + wildcard))

    def automatic_from(self, source: str) -> Transition | None:
        """The step the complexity profile makes automatic from `source`, if any
        (PRF-3). Only a gate a person could fire qualifies."""
        from app.core import profile

        for t in self._edges.values():
            if t.source == source and t.roles and profile.automatic(self.entity, t.gate):
                return t
        return None

    def describe(self) -> dict[str, Any]:
        """Machine-readable definition. Served to the UI so the client renders the
        lifecycle from the specification rather than a hard-coded copy of it."""
        from app.core import profile

        relaxed = profile.current().relaxed_rules
        return {
            "entity": self.entity,
            "state_field": self.state_field,
            "initial": self.initial,
            "states": list(self.states),
            "terminal": list(self.terminal),
            "transitions": [
                {
                    "source": t.source,
                    "target": t.target,
                    "gate": t.gate,
                    "roles": list(t.roles),
                    # Shown so an operator can see what their configuration
                    # changed, and what the specification recommends.
                    "default_roles": list(self._default_roles.get(t.gate, ())),
                    "cascades": list(t.cascades),
                    "cascades_off": [c for c in t.cascades if not profile.cascade_on(c)],
                    "automatic": bool(t.roles) and profile.automatic(self.entity, t.gate),
                    "description": t.description,
                    "preconditions": [
                        {"id": p.id, "name": p.name, "detail": p.detail, "relaxed": p.id in relaxed}
                        for p in t.preconditions
                    ],
                }
                for t in self._edges.values()
            ],
        }

    # -- evaluation -------------------------------------------------------

    def current_state(self, entity: Any) -> str:
        return getattr(entity, self.state_field)

    def evaluate(self, entity: Any, target: str, ctx: TransitionContext) -> GateResult:
        """Evaluate a gate without mutating anything. Drives the UI's
        'what is blocking this?' panel."""
        source = self.current_state(entity)
        transition = self.lookup(source, target)
        if transition is None:
            raise InvalidTransition(
                self.entity + ": " + source + " -> " + target + " is not a valid transition",
                detail={
                    "source": source,
                    "target": target,
                    "allowed": list(self.targets_from(source)),
                },
            )
        checks = tuple(p.evaluate(entity, ctx) for p in transition.preconditions)
        return GateResult(transition.gate, source, target, checks)

    def gate_report(self, entity: Any, ctx: TransitionContext) -> list[dict[str, Any]]:
        """Every outbound edge from the current state, each with its live gate
        evaluation. This is what the lifecycle panel in the UI renders."""
        source = self.current_state(entity)
        report: list[dict[str, Any]] = []
        for target in self.targets_from(source):
            transition = self.lookup(source, target)
            if transition is None:
                continue
            result = self.evaluate(entity, target, ctx)
            report.append(
                {
                    **result.as_dict(),
                    "roles": list(transition.roles),
                    "role_permitted": bool(transition.roles) and ctx.has_role(*transition.roles),
                    "system_only": not transition.roles,
                    "automatic": self.automatic_from(source) is transition,
                    "description": transition.description,
                }
            )
        return report

    def fire(
        self, entity: Any, target: str, ctx: TransitionContext, system: bool = False
    ) -> tuple[GateResult, Transition]:
        """Attempt the transition. Raises GateBlocked with the full precondition
        breakdown if any condition is unmet. Does not commit; the caller owns the
        transaction so cascades and audit land atomically with the state change.

        `system=True` marks a transition the specification makes automatic rather
        than discretionary, such as a failing control test propagating to Failed
        (DL-1). It skips the role check, because no human is choosing to make the
        transition. It never skips a precondition.
        """
        source = self.current_state(entity)
        transition = self.lookup(source, target)
        if transition is None:
            raise InvalidTransition(
                self.entity + ": " + source + " -> " + target + " is not a valid transition",
                detail={
                    "source": source,
                    "target": target,
                    "allowed": list(self.targets_from(source)),
                },
            )
        if not system and not transition.roles:
            # No roles means no person fires it. It used to mean anybody could:
            # the exception expiry gate named no roles, so any signed-in user
            # could expire any approved exception.
            raise GateBlocked(
                transition.gate + ": this transition is made by the platform, not by a person",
                detail={"gate": transition.gate, "required_roles": [], "system_only": True},
            )
        if not system and not ctx.has_role(*transition.roles):
            raise GateBlocked(
                transition.gate + ": your roles do not permit this transition",
                detail={"gate": transition.gate, "required_roles": list(transition.roles)},
            )

        result = self.evaluate(entity, target, ctx)
        if not result.passed:
            raise GateBlocked(
                transition.gate
                + " blocked: "
                + "; ".join(c.id + " " + c.name for c in result.failures),
                detail=result.as_dict(),
            )

        setattr(entity, self.state_field, target)
        return result, transition
