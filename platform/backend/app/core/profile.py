"""Complexity profiles: how much of the engine an organisation runs (PRF-1..7).

The engine was written for an organisation with a risk committee, a separate
AppSec team and a CISO who never owns a risk. A team of one cannot satisfy
separation of duties at all, and a team of three spends its week ticking gates
that exist to coordinate thirty people. This module is how the same engine
serves both without becoming a different product.

What a profile can change is fixed here, in code, never in configuration:

- **Modules** a team can do without: threat modelling, policies, treatment
  plans, compliance, effectiveness reviews. Switched off, a module's screens
  and API go away and its records are kept.
- **Process rules**: separation of duties, a formal readout, evidence before
  scoring and the like. Each switch names the specification rules it relaxes.
  A relaxed rule still appears in every gate report, marked as not required,
  so nobody mistakes "not checked" for "passed".
- **Automatic steps**: gates the platform fires by itself, as soon as their
  remaining conditions hold, so a record passes through a phase nobody needs
  to stop at. The state still exists and the transition is still audited.
- **Optional cascades**: the SLA timers and forum queues that only mean
  something when there is a forum.

What a profile can never change is everything that keeps a record true:
whether a control is Operating, whether a requirement is Covered, that a
Critical risk is never accepted, that history is immutable. Those rules are
simply absent from the catalogue below, so no profile and no override can
name them (PRF-1).

The resolved profile lives in one database row (engine_profile), read at the
start of every transaction, so every API worker and the scheduler apply the
same rules, and the database triggers that enforce separation of duties read
the same row (PRF-6).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("grc.profile")

PROFILES = ("Low", "Medium", "High")
DEFAULT_PROFILE = "High"


class ProfileError(ValueError):
    """A profile or an override names something that cannot be applied."""


# -- the catalogue -----------------------------------------------------------


@dataclass(frozen=True)
class Module:
    key: str
    label: str
    description: str
    # Cascades that only do anything for this module's records, switched off
    # with it so nothing is created that nobody can see.
    cascades: tuple[str, ...] = ()


@dataclass(frozen=True)
class Switch:
    key: str
    label: str
    description: str
    # What an organisation gives up by switching it off. Shown beside the
    # toggle, because every one of these exists for a reason.
    cost: str
    # The specification rules it relaxes: gate preconditions and invariants,
    # matched by id.
    rules: tuple[str, ...]


@dataclass(frozen=True)
class Automatic:
    key: str  # "<entity>.<GATE>"
    label: str
    description: str
    module: str | None = None

    @property
    def entity(self) -> str:
        return self.key.split(".", 1)[0]

    @property
    def gate(self) -> str:
        return self.key.split(".", 1)[1]


@dataclass(frozen=True)
class OptionalCascade:
    event: str
    label: str
    cost: str


MODULES: dict[str, Module] = {
    m.key: m
    for m in (
        Module(
            "treatment",
            "Treatment plans",
            "Separate treatment records with a validator, an owner's commitment, "
            "check-ins and completion evidence. Without them a risk's treatment "
            "is its strategy and the analyst confirms the mitigation is in place.",
        ),
        Module(
            "policy",
            "Policies and exceptions",
            "The policy lifecycle, approval, review cycles and time-bound exceptions.",
        ),
        Module(
            "threat",
            "Threat modelling",
            "Threat models, attack surfaces, scenarios and their promotion into risks.",
        ),
        Module(
            "compliance",
            "Compliance",
            "Frameworks, requirements, coverage and the Statement of Applicability.",
        ),
        Module(
            "review",
            "Effectiveness reviews",
            "A retest opened automatically when a repaired control comes back into "
            "service, before anything that depends on it re-assesses (REV-1).",
            cascades=("deployment.repaired",),
        ),
    )
}

SWITCHES: dict[str, Switch] = {
    s.key: s
    for s in (
        Switch(
            "separation_of_duties",
            "Separation of duties",
            "The person who decides is never the person who oversees: a risk's owner "
            "is not its stakeholder or the owner of a control it relies on, a validator "
            "is not the treatment owner, nobody approves their own policy or exception, "
            "and a threat model's two sign-offs come from two people.",
            "One person can hold both sides of a decision. Right for a team of one, "
            "where the alternative is a fictional second person.",
            ("SEP-1", "SEP-2", "SEP-3", "SEP-4", "SEP-5", "RINV-3", "CINV-3",
             "PE-7", "PINV-5.2", "TINV-2.3"),
        ),
        Switch(
            "evidence_before_scoring",
            "Control evidence before scoring",
            "A risk is not scored until a linked control is Operating and rated with "
            "evidence (RINV-8.4).",
            "A risk can be scored before any control is assessed. Residual scoring "
            "still needs evidence (RINV-1, RINV-9 are not switchable).",
            ("RINV-8.4",),
        ),
        Switch(
            "formal_readout",
            "Formal readout",
            "A risk rated Moderate or above is presented and confirmed by its owner "
            "before residual scoring (RINV-6).",
            "No governance forum sees the risk before its residual is scored.",
            ("RINV-6",),
        ),
        Switch(
            "treatment_validation",
            "Treatment validation",
            "A treatment is validated for feasibility by a GRC Engineer and committed "
            "to by its owner before it is presented (RINV-12).",
            "A plan can be presented that nobody has checked can be delivered.",
            ("RINV-12", "RINV-12.1", "RINV-12.2"),
        ),
        Switch(
            "residual_governance",
            "Governance approval of residual",
            "A residual score needs documented governance approval and drift tracked "
            "over the treatment period before monitoring starts (RESIDUAL.4, RESIDUAL.5).",
            "The analyst's evidenced residual stands without a second approval.",
            ("RESIDUAL.4", "RESIDUAL.5"),
        ),
    )
}

AUTOMATIC: dict[str, Automatic] = {
    a.key: a
    for a in (
        Automatic(
            "risk.GATE_INTAKE_COMPLETE",
            "Admit complete risks",
            "A risk whose statement is complete moves from Intake to Preconditions.",
        ),
        Automatic(
            "risk.GATE_PRECONDITIONS_MET",
            "Start scoring when preconditions hold",
            "A risk moves from Preconditions to Scoring once every scoring "
            "precondition is met.",
        ),
        Automatic(
            "risk.GATE_READOUT_COMPLETE",
            "Pass through readout",
            "A risk moves from Readout to residual scoring as soon as readout is "
            "confirmed, or at once where a formal readout is switched off.",
        ),
        Automatic(
            "control_activity.GATE_ACTIVITY_ACTIVE",
            "Activate approved activities",
            "A control activity linked to its objective is Active without a separate step.",
        ),
        Automatic(
            "treatment.GATE_TREATMENT_STARTED",
            "Start approved treatments",
            "An approved treatment is In Progress without a separate step.",
            module="treatment",
        ),
        Automatic(
            "policy.GATE_POLICY_ACTIVE",
            "Activate approved policies",
            "An approved policy whose effective date has come is Active without a "
            "separate step.",
            module="policy",
        ),
    )
}

OPTIONAL_CASCADES: dict[str, OptionalCascade] = {
    c.event: c
    for c in (
        OptionalCascade(
            "risk.admitted",
            "Owner assignment deadline",
            "No deadline is set for naming a new risk's owner.",
        ),
        OptionalCascade(
            "risk.readout_queued",
            "Governance forum queue",
            "Risks ready for readout are not queued for a forum.",
        ),
        OptionalCascade(
            "policy.revision_opened",
            "Re-alignment deadline on policy revision",
            "Controls under a revised policy are not flagged for re-alignment (PINV-7 "
            "still holds once the revision is approved).",
        ),
    )
}

# Which module each lifecycle belongs to. Risk and control lifecycles belong to
# none: they are the platform.
MACHINE_MODULE: dict[str, str] = {
    "policy": "policy",
    "policy_exception": "policy",
    "treatment": "treatment",
    "threat_model": "threat",
    "control_review": "review",
    "requirement_assessment": "compliance",
}

# -- the presets -------------------------------------------------------------

_ALL_MODULES = frozenset(MODULES)
_ALL_SWITCHES = frozenset(SWITCHES)
_ALL_CASCADES = frozenset(OPTIONAL_CASCADES)

PRESETS: dict[str, dict[str, Any]] = {
    "Low": {
        "summary": "One person, or two. Risks, controls and compliance, with the "
        "steps that exist to coordinate a team passed through automatically.",
        "modules": frozenset({"compliance"}),
        "switches": frozenset(),
        "automatic": frozenset(
            {
                "risk.GATE_INTAKE_COMPLETE",
                "risk.GATE_PRECONDITIONS_MET",
                "risk.GATE_READOUT_COMPLETE",
                "control_activity.GATE_ACTIVITY_ACTIVE",
            }
        ),
        "cascades": frozenset(),
    },
    "Medium": {
        "summary": "A small team. Treatment plans, policies and reviews, with "
        "separation of duties; threat modelling and the formal forum left out.",
        "modules": frozenset({"treatment", "policy", "compliance", "review"}),
        "switches": frozenset(
            {"separation_of_duties", "evidence_before_scoring", "treatment_validation"}
        ),
        "automatic": frozenset(
            {
                "risk.GATE_INTAKE_COMPLETE",
                "risk.GATE_READOUT_COMPLETE",
                "control_activity.GATE_ACTIVITY_ACTIVE",
                "treatment.GATE_TREATMENT_STARTED",
            }
        ),
        "cascades": frozenset({"policy.revision_opened"}),
    },
    "High": {
        "summary": "Every lifecycle, gate and cascade the specification defines. "
        "For an organisation with a risk committee and separate security teams.",
        "modules": _ALL_MODULES,
        "switches": _ALL_SWITCHES,
        "automatic": frozenset(),
        "cascades": _ALL_CASCADES,
    },
}

_SECTIONS = {
    "modules": MODULES,
    "switches": SWITCHES,
    "automatic": AUTOMATIC,
    "cascades": OPTIONAL_CASCADES,
}

# -- resolution --------------------------------------------------------------


@dataclass(frozen=True)
class Effective:
    profile: str = DEFAULT_PROFILE
    overrides: dict[str, dict[str, bool]] = field(default_factory=dict)
    modules: frozenset[str] = _ALL_MODULES
    switches: frozenset[str] = _ALL_SWITCHES
    automatic: frozenset[str] = frozenset()
    cascades: frozenset[str] = _ALL_CASCADES
    version: int = 0

    @property
    def relaxed_rules(self) -> frozenset[str]:
        return frozenset(
            rule for key, s in SWITCHES.items() if key not in self.switches for rule in s.rules
        )

    @property
    def cascades_off(self) -> frozenset[str]:
        off = {e for e in OPTIONAL_CASCADES if e not in self.cascades}
        for key, module in MODULES.items():
            if key not in self.modules:
                off.update(module.cascades)
        return frozenset(off)

    def is_on(self, section: str, key: str) -> bool:
        return key in getattr(self, section)


def normalise_overrides(overrides: Any) -> dict[str, dict[str, bool]]:
    """Validate an overrides document and return it in canonical form.

    Every name is checked against the catalogue, and the message lists what
    can be named, so a typo is refused rather than silently ignored.
    """
    if overrides in (None, {}):
        return {}
    if not isinstance(overrides, dict):
        raise ProfileError("overrides must be a mapping of section to switches")
    clean: dict[str, dict[str, bool]] = {}
    for section, values in overrides.items():
        catalogue = _SECTIONS.get(section)
        if catalogue is None:
            raise ProfileError(
                "overrides." + str(section) + " is not a section. The sections are: "
                + ", ".join(_SECTIONS)
            )
        if values in (None, {}):
            continue
        if not isinstance(values, dict):
            raise ProfileError("overrides." + section + " must map names to true or false")
        for key, value in values.items():
            if key not in catalogue:
                raise ProfileError(
                    "overrides." + section + "." + str(key) + " cannot be changed by a "
                    "profile. What can be: " + ", ".join(sorted(catalogue))
                    + (
                        ". The rules that keep records true are not switchable (PRF-1)."
                        if section == "switches" else ""
                    )
                )
            if not isinstance(value, bool):
                raise ProfileError(
                    "overrides." + section + "." + key + " must be true or false"
                )
            clean.setdefault(section, {})[key] = value
    return clean


def resolve(profile: str, overrides: Any = None, version: int = 0) -> Effective:
    if profile not in PRESETS:
        raise ProfileError(
            "profile " + repr(profile) + " is not one of: " + ", ".join(PROFILES)
        )
    clean = normalise_overrides(overrides)
    preset = PRESETS[profile]
    chosen: dict[str, set[str]] = {s: set(preset[s]) for s in _SECTIONS}
    for section, values in clean.items():
        for key, on in values.items():
            (chosen[section].add if on else chosen[section].discard)(key)
    # An automatic step in a module that is switched off has nothing to move.
    chosen["automatic"] = {
        a for a in chosen["automatic"]
        if AUTOMATIC[a].module is None or AUTOMATIC[a].module in chosen["modules"]
    }
    return Effective(
        profile=profile,
        overrides=clean,
        modules=frozenset(chosen["modules"]),
        switches=frozenset(chosen["switches"]),
        automatic=frozenset(chosen["automatic"]),
        cascades=frozenset(chosen["cascades"]),
        version=version,
    )


# -- the current profile -----------------------------------------------------

_current = Effective()
_table_seen = False


def current() -> Effective:
    return _current


def set_current(effective: Effective) -> None:
    global _current
    _current = effective


def relaxed(rule_id: str) -> bool:
    """True when this rule is switched off in the profile in force."""
    return rule_id in _current.relaxed_rules


def module_on(key: str) -> bool:
    return key in _current.modules


def cascade_on(event: str) -> bool:
    return event not in _current.cascades_off


def automatic(entity: str, gate: str) -> bool:
    return (entity + "." + gate) in _current.automatic


def without_relaxed(text: str) -> str:
    """`text` without the sentences that cite only rules switched off (PRF-2).

    A failing check explains itself, and an explanation can mention a rule the
    profile has relaxed: "the owner and the stakeholder must be different
    people (SEP-1)". In a profile without SEP-1 that sentence is false, so it
    is left out rather than shown beside a check that no longer asks for it.
    """
    import re

    relaxed_now = _current.relaxed_rules
    if not relaxed_now or not text:
        return text
    kept = []
    for sentence in re.split(r"(?<=\.)\s+", text):
        cited = re.findall(r"\(([A-Z][A-Z0-9.\-]*\d)\)", sentence)
        if cited and all(c in relaxed_now for c in cited):
            continue
        kept.append(sentence)
    return " ".join(kept)


def switch_for(rule_id: str) -> Switch | None:
    return next((s for s in SWITCHES.values() if rule_id in s.rules), None)


def relaxed_note(rule_id: str) -> str:
    s = switch_for(rule_id)
    return (
        "Not required in the " + _current.profile + " profile"
        + (": " + s.label.lower() + " is switched off." if s else ".")
    )


def refresh(connection: Any) -> None:
    """Bring this process's profile up to date with the database row.

    Called at the start of every transaction. It reads one integer, and only
    reads the rest when another process has changed the profile, so every
    worker applies a change from its next transaction on.
    """
    from sqlalchemy import text

    global _table_seen
    if not _table_seen:
        # Before the migration has run there is no table. Asked this way, so
        # a missing table never aborts the caller's transaction.
        if connection.execute(text("SELECT to_regclass('engine_profile')")).scalar() is None:
            return
        _table_seen = True
    row = connection.execute(text("SELECT version FROM engine_profile WHERE id = 1")).first()
    if row is None or row[0] == _current.version:
        return
    full = connection.execute(
        text("SELECT profile, overrides, version FROM engine_profile WHERE id = 1")
    ).first()
    try:
        set_current(resolve(full[0], full[1] or {}, int(full[2])))
    except ProfileError:
        # The row was valid when it was written; a catalogue entry it names
        # has since been removed from the code. Keep enforcing everything
        # rather than guess.
        logger.exception("engine_profile names something this version cannot apply")
        set_current(Effective(version=int(full[2])))


# -- describing it -----------------------------------------------------------


def describe(effective: Effective | None = None) -> dict[str, Any]:
    """The catalogue with each entry's state, served to the Settings and Engine
    pages, so both render what the engine applies rather than a copy of it."""
    e = effective or _current
    return {
        "profile": e.profile,
        "overrides": e.overrides,
        "version": e.version,
        "presets": {
            name: {
                "summary": p["summary"],
                **{s: sorted(p[s]) for s in _SECTIONS},
            }
            for name, p in PRESETS.items()
        },
        "modules": [
            {"key": m.key, "label": m.label, "description": m.description,
             "on": m.key in e.modules, "cascades": list(m.cascades)}
            for m in MODULES.values()
        ],
        "switches": [
            {"key": s.key, "label": s.label, "description": s.description,
             "cost": s.cost, "rules": list(s.rules), "on": s.key in e.switches}
            for s in SWITCHES.values()
        ],
        "automatic": [
            {"key": a.key, "entity": a.entity, "gate": a.gate, "label": a.label,
             "description": a.description, "module": a.module, "on": a.key in e.automatic}
            for a in AUTOMATIC.values()
        ],
        "cascades": [
            {"event": c.event, "label": c.label, "cost": c.cost, "on": c.event in e.cascades}
            for c in OPTIONAL_CASCADES.values()
        ],
        "relaxed_rules": sorted(e.relaxed_rules),
        "cascades_off": sorted(e.cascades_off),
    }
