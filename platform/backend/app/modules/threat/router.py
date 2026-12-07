"""Threat management API."""

from __future__ import annotations

from datetime import date
from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field

from app.core import authz
from app.core.errors import NotFound
from app.core.governance import governance
from app.core.security import CurrentUser, DbSession
from app.modules.threat.machine import THREAT_MODEL_MACHINE
from app.modules.threat.models import (
    ASSURANCE_LEVELS,
    COMPONENT_TYPES,
    SEVERITIES,
    STRIDE_CATEGORIES,
    ThreatScenario,
)
from app.modules.threat.service import ThreatModelService, summarise_model

router = APIRouter(prefix="/threat-models", tags=["threat models"])


class ModelCreate(BaseModel):
    # extra="forbid" on every request body here: an unknown field is dropped
    # silently by default, so a client sending `status` or `accepted_by` would
    # get 200 and believe it had been recorded.
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=3, max_length=300)
    attack_surface_id: str
    system_owner_id: str
    appsec_partner_id: str | None = None
    description: str | None = None
    methodology: str = "STRIDE"


class ModelUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = None
    description: str | None = None
    appsec_partner_id: str | None = None
    system_owner_id: str | None = None


class ComponentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    component_type: str
    description: str | None = None
    data_classification: str | None = None
    data_types: list[str] = []
    trust_zone: str | None = None
    exposure: str | None = None
    attack_surface_id: str | None = None
    source_component_id: str | None = None
    target_component_id: str | None = None


class ComponentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = None
    component_type: str | None = None
    description: str | None = None
    data_classification: str | None = None
    data_types: list[str] | None = None
    trust_zone: str | None = None
    exposure: str | None = None
    attack_surface_id: str | None = None
    source_component_id: str | None = None
    target_component_id: str | None = None


class ScenarioUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    description: str | None = None
    category: str | None = None
    inherent_severity: str | None = None
    remediation_target_date: date | None = None
    status_rationale: str | None = None
    component_id: str | None = None


class CommentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    body: str
    parent_comment_id: str | None = None


class EvidenceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str
    evidence_ref: str
    evidence_type: str | None = None
    notes: str | None = None
    supports: str | None = None
    supersedes_id: str | None = None


class RiskLinkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    risk_id: str
    link_type: str = "Represents"
    rationale: str | None = None


class ReopenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rationale: str


class ScenarioCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    component_id: str
    category: str
    description: str
    inherent_severity: str
    remediation_target_date: date | None = None


class MitigateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    deployment_id: str
    effectiveness_assurance: str = "Fully_Mitigated"


class AcceptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    acceptance_expiry: date
    acceptance_rationale: str


class PromoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = None
    cause: str | None = None
    threat_event: str | None = None
    vulnerability: str | None = None
    impact_statement: str | None = None
    tier: str = "Tier_3"
    risk_owner_id: str | None = None
    risk_stakeholder_id: str | None = None
    risk_analyst_id: str | None = None


class SignoffRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    as_role: str  # "appsec" or "owner"


class TransitionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str
    reason: str | None = None


def _svc(session, user) -> ThreatModelService:
    return ThreatModelService(session, user.id, user.role_names)


def _scenario(session, tm, scenario_id: str) -> ThreatScenario:
    """The scenario, but only as part of the model named in the URL.

    A scenario id from another model used to be accepted here, so the model in
    the path was whichever one the caller liked and the permission check on it
    said nothing about the record being changed.
    """
    scenario = session.get(ThreatScenario, scenario_id)
    if scenario is None or scenario.threat_model_id != tm.id:
        raise NotFound("threat scenario not found")
    return scenario


# PERM-6. The model's own named system owner may edit it, so System_Owner
# passes the coarse guard; the service then admits only that one person.
_EDIT = authz.editors("threat_model", "System_Owner")


@router.get("")
def list_models(
    session: DbSession, user: CurrentUser, state: str | None = None
) -> list[dict[str, Any]]:
    svc = _svc(session, user)
    rows = [summarise_model(m) for m in svc.list(lifecycle_state=state)]
    rows.sort(key=lambda r: r["reference"])
    return rows


@router.post("", status_code=201, dependencies=[authz.editors("threat_model")])
def create_model(payload: ModelCreate, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    svc = _svc(session, user)
    return svc.detail(svc.create_model(payload.model_dump(exclude_none=True)))


@router.get("/machine")
def threat_machine(user: CurrentUser) -> dict[str, Any]:
    return THREAT_MODEL_MACHINE.describe()


@router.get("/reference-data")
def reference_data(user: CurrentUser) -> dict[str, Any]:
    return {
        "stride_categories": list(STRIDE_CATEGORIES),
        "component_types": list(COMPONENT_TYPES),
        "severities": list(SEVERITIES),
        "assurance_levels": list(ASSURANCE_LEVELS),
        "data_classifications": list(governance.data_classifications),
        "sensitive_threshold": governance.sensitive_classification_threshold,
        "trust_zones": governance.trust_zone_detail,
        "exposure_levels": list(governance.exposure_levels),
        "data_types": list(governance.data_types),
        "risk_link_types": [
            t for t in governance.risk_link_type_detail if not t.get("creates_risk")
        ],
        "evidence_types": [
            "Design_Review",
            "Penetration_Test",
            "Code_Review",
            "Scan_Result",
            "Architecture_Diagram",
            "Configuration_Export",
            "Ticket",
            "Other",
        ],
        "stride_control_families": governance.stride_control_families,
    }


@router.get("/{model_id}")
def get_model(model_id: str, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    svc = _svc(session, user)
    return svc.detail(svc.get(model_id))


@router.patch("/{model_id}", dependencies=[_EDIT])
def update_model(
    model_id: str, payload: ModelUpdate, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.update_model(tm, payload.model_dump(exclude_unset=True))
    return svc.detail(tm)


@router.post("/{model_id}/components", status_code=201, dependencies=[_EDIT])
def add_component(
    model_id: str, payload: ComponentCreate, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.add_component(tm, payload.model_dump(exclude_none=True))
    return svc.detail(tm)


@router.delete("/{model_id}/components/{component_id}", dependencies=[_EDIT])
def delete_component(
    model_id: str, component_id: str, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.delete_component(tm, component_id)
    return svc.detail(tm)


@router.get("/{model_id}/context")
def model_context(model_id: str, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    """The control and risk posture of the asset this model is scoped to.

    Read-only and informative. Nothing here mitigates a scenario or changes a
    severity; it exists to make control gaps visible during modelling (TINV-7).
    """
    svc = _svc(session, user)
    return svc.environment(svc.get(model_id))


@router.patch("/{model_id}/components/{component_id}", dependencies=[_EDIT])
def update_component(
    model_id: str,
    component_id: str,
    payload: ComponentUpdate,
    session: DbSession,
    user: CurrentUser,
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.update_component(tm, component_id, payload.model_dump(exclude_unset=True))
    return svc.detail(tm)


@router.patch("/{model_id}/scenarios/{scenario_id}", dependencies=[_EDIT])
def update_scenario(
    model_id: str,
    scenario_id: str,
    payload: ScenarioUpdate,
    session: DbSession,
    user: CurrentUser,
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.update_scenario(_scenario(session, tm, scenario_id), payload.model_dump(exclude_unset=True))
    return svc.detail(tm)


@router.post("/{model_id}/scenarios/{scenario_id}/reopen", dependencies=[_EDIT])
def reopen_scenario(
    model_id: str,
    scenario_id: str,
    payload: ReopenRequest,
    session: DbSession,
    user: CurrentUser,
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.reopen_scenario(_scenario(session, tm, scenario_id), payload.rationale)
    return svc.detail(tm)


@router.delete("/{model_id}/scenarios/{scenario_id}/mitigations/{link_id}", dependencies=[_EDIT])
def unlink_mitigation(
    model_id: str,
    scenario_id: str,
    link_id: str,
    session: DbSession,
    user: CurrentUser,
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.unlink_mitigation(_scenario(session, tm, scenario_id), link_id)
    return svc.detail(tm)


@router.post(
    "/{model_id}/scenarios/{scenario_id}/comments",
    status_code=201,
    dependencies=[
        authz.anyone("discussion on a threat scenario is open to every signed-in user")
    ],
)
def add_scenario_comment(
    model_id: str,
    scenario_id: str,
    payload: CommentRequest,
    session: DbSession,
    user: CurrentUser,
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.add_comment(_scenario(session, tm, scenario_id), payload.body, payload.parent_comment_id)
    return svc.detail(tm)


@router.post("/{model_id}/scenarios/{scenario_id}/evidence", status_code=201, dependencies=[_EDIT])
def add_scenario_evidence(
    model_id: str,
    scenario_id: str,
    payload: EvidenceRequest,
    session: DbSession,
    user: CurrentUser,
) -> dict[str, Any]:
    """Append-only: the database rejects UPDATE and DELETE on evidence, so a
    correction supersedes rather than rewrites (TINV-10)."""
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.add_evidence(_scenario(session, tm, scenario_id), payload.model_dump(exclude_none=True))
    return svc.detail(tm)


@router.post("/{model_id}/scenarios/{scenario_id}/risks", status_code=201, dependencies=[_EDIT])
def link_scenario_risk(
    model_id: str,
    scenario_id: str,
    payload: RiskLinkRequest,
    session: DbSession,
    user: CurrentUser,
) -> dict[str, Any]:
    """Reference an existing risk rather than minting a duplicate (TINV-8)."""
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.link_risk(
        _scenario(session, tm, scenario_id),
        payload.risk_id,
        payload.link_type,
        payload.rationale,
    )
    return svc.detail(tm)


@router.delete("/{model_id}/scenarios/{scenario_id}/risks/{link_id}", dependencies=[_EDIT])
def unlink_scenario_risk(
    model_id: str,
    scenario_id: str,
    link_id: str,
    session: DbSession,
    user: CurrentUser,
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.unlink_risk(_scenario(session, tm, scenario_id), link_id)
    return svc.detail(tm)


@router.post("/{model_id}/scenarios", status_code=201, dependencies=[_EDIT])
def add_scenario(
    model_id: str, payload: ScenarioCreate, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.add_scenario(tm, payload.model_dump(exclude_none=True))
    return svc.detail(tm)


@router.post("/{model_id}/scenarios/{scenario_id}/mitigate", dependencies=[_EDIT])
def mitigate_scenario(
    model_id: str,
    scenario_id: str,
    payload: MitigateRequest,
    session: DbSession,
    user: CurrentUser,
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.mitigate(
        _scenario(session, tm, scenario_id),
        payload.deployment_id,
        payload.effectiveness_assurance,
    )
    return svc.detail(tm)


@router.post("/{model_id}/scenarios/{scenario_id}/accept", dependencies=[_EDIT])
def accept_scenario(
    model_id: str,
    scenario_id: str,
    payload: AcceptRequest,
    session: DbSession,
    user: CurrentUser,
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.accept_locally(
        _scenario(session, tm, scenario_id),
        payload.acceptance_expiry,
        payload.acceptance_rationale,
    )
    return svc.detail(tm)


@router.post("/{model_id}/scenarios/{scenario_id}/promote", dependencies=[_EDIT])
def promote_scenario(
    model_id: str,
    scenario_id: str,
    payload: PromoteRequest,
    session: DbSession,
    user: CurrentUser,
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    risk = svc.promote_to_risk(
        _scenario(session, tm, scenario_id), payload.model_dump(exclude_none=True)
    )
    return {
        "promoted_risk": {"id": risk.id, "reference": risk.reference, "title": risk.title},
        "model": svc.detail(tm),
    }


# TINV-2 decides which signature a caller may give. These are the only roles
# that could ever give one: AppSec for the AppSec signature, the named System
# Owner for the owner signature, and Admin, which the rule admits for both.
@router.post(
    "/{model_id}/signoff",
    dependencies=[
        authz.roles(
            "signing off a threat model",
            "AppSec_Lead",
            "AppSec_Engineer",
            "System_Owner",
            "Admin",
        )
    ],
)
def sign_off(
    model_id: str, payload: SignoffRequest, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    svc.sign_off(tm, payload.as_role)
    return svc.detail(tm)


@router.post("/{model_id}/transition", dependencies=[authz.gate(THREAT_MODEL_MACHINE)])
def transition_model(
    model_id: str, payload: TransitionRequest, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _svc(session, user)
    tm = svc.get(model_id)
    result = svc.transition(tm, payload.target, reason=payload.reason)
    return {"transition": result, "model": svc.detail(tm)}
