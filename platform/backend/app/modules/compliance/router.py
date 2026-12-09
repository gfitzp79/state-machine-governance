"""Compliance and assurance API."""

from __future__ import annotations

from datetime import date
from typing import Any

from typing import Literal

from fastapi import APIRouter
from pydantic import BaseModel, Field

from app.core import authz
from app.core.governance import governance
from app.core.security import CurrentUser, DbSession
from app.modules.compliance.machine import APPROVER, ASSESSOR, REQUIREMENT_ASSESSMENT_MACHINE
from app.modules.compliance.frameworks import MAX_IMPORT_BYTES, FrameworkManager
from app.modules.compliance.service import ComplianceService

router = APIRouter(prefix="/compliance", tags=["compliance"])


class AssessBody(BaseModel):
    model_config = {"extra": "forbid"}

    target: str
    rationale: str | None = None
    owner_id: str | None = None
    compensating_expiry: date | None = None


class LinkBody(BaseModel):
    model_config = {"extra": "forbid"}

    objective_id: str
    coverage_level: str = Field(default="Full")
    rationale: str | None = None


class CoverageBody(BaseModel):
    model_config = {"extra": "forbid"}

    coverage_level: str


class AdoptBody(BaseModel):
    model_config = {"extra": "forbid"}

    adopted: bool


class ScopeBody(BaseModel):
    model_config = {"extra": "forbid"}

    compliance_scopes: list[str]


class FrameworkCreate(BaseModel):
    model_config = {"extra": "forbid"}

    framework_id: str = Field(max_length=64)
    name: str = Field(max_length=200)
    version: str = Field(max_length=32)
    authority: str | None = Field(default=None, max_length=200)
    source_url: str | None = None


class FrameworkImport(BaseModel):
    model_config = {"extra": "forbid"}

    format: Literal["csv", "yaml"]
    content: str = Field(max_length=MAX_IMPORT_BYTES)
    # For a CSV, which carries only requirements. A YAML catalogue names its own.
    framework_id: str | None = Field(default=None, max_length=64)
    name: str | None = Field(default=None, max_length=200)
    version: str | None = Field(default=None, max_length=32)
    authority: str | None = Field(default=None, max_length=200)


class FrameworkUpdate(BaseModel):
    model_config = {"extra": "forbid"}

    name: str | None = Field(default=None, max_length=200)
    version: str | None = Field(default=None, max_length=32)
    authority: str | None = Field(default=None, max_length=200)
    source_url: str | None = None
    licence_note: str | None = None


class RequirementCreate(BaseModel):
    model_config = {"extra": "forbid"}

    ref: str = Field(max_length=64)
    title: str
    requirement_text: str | None = None
    category: str | None = Field(default=None, max_length=200)


class RequirementUpdate(BaseModel):
    model_config = {"extra": "forbid"}

    ref: str | None = Field(default=None, max_length=64)
    title: str | None = None
    requirement_text: str | None = None
    category: str | None = Field(default=None, max_length=200)


class RequirementsImport(BaseModel):
    model_config = {"extra": "forbid"}

    format: Literal["csv", "yaml"]
    content: str = Field(max_length=MAX_IMPORT_BYTES)


class NewVersion(BaseModel):
    model_config = {"extra": "forbid"}

    framework_id: str = Field(max_length=64)
    version: str = Field(max_length=32)
    name: str | None = Field(default=None, max_length=200)


MANAGING = authz.roles("managing frameworks", *APPROVER)


def _manager(session: DbSession, user: CurrentUser) -> FrameworkManager:
    return FrameworkManager(session, user.id, user.role_names)


def _framework_dict(f, by_id: dict[str, str] | None = None) -> dict[str, Any]:
    return {
        "id": f.id,
        "framework_id": f.framework_id,
        "name": f.name,
        "version": f.version,
        "authority": f.authority,
        "adopted": f.adopted,
        "redistributable": f.redistributable,
        "licence_note": f.licence_note,
        "source_url": f.source_url,
        "requirements": f.requirement_count,
        "status": f.status,
        "source": f.source,
        "replaces": (by_id or {}).get(f.replaces_id) if f.replaces_id else None,
        "retired_at": f.retired_at,
    }


def _service(session: DbSession, user: CurrentUser) -> ComplianceService:
    # role_names, not roles: `roles` is the ORM relationship, and passing it
    # would make every role check compare strings against UserRole objects.
    return ComplianceService(session, user.id, user.role_names)


@router.get("/frameworks")
def list_frameworks(session: DbSession, user: CurrentUser, include_retired: bool = False) -> dict[str, Any]:
    svc = _service(session, user)
    everything = svc.frameworks()
    by_id = {f.id: f.framework_id for f in everything}
    return {
        "frameworks": [
            _framework_dict(f, by_id)
            for f in everything
            if include_retired or f.status != "Retired"
        ],
        # Surfaced so the UI can explain an empty catalogue rather than looking
        # broken: a licensed framework ships with no requirements by design.
        "licensed_frameworks": list(governance.licensed_frameworks),
    }


@router.post("/frameworks/{framework_id}/adoption", dependencies=[authz.roles("adopting or dropping a framework", *APPROVER)])
def set_adoption(
    framework_id: str, body: AdoptBody, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _service(session, user)
    f = svc.set_adoption(framework_id, body.adopted)
    return {"framework_id": f.framework_id, "adopted": f.adopted, "status": f.status, **svc.carried}


# -- managing frameworks (CFV-3, CFV-4, ADO-4) -------------------------------------


@router.post("/frameworks", status_code=201, dependencies=[MANAGING])
def create_framework(body: FrameworkCreate, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    return _framework_dict(_manager(session, user).create(**body.model_dump()))


@router.post("/frameworks/import", status_code=201, dependencies=[MANAGING])
def import_framework(body: FrameworkImport, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    data = body.model_dump()
    f = _manager(session, user).import_file(data.pop("format"), data.pop("content"), **data)
    return _framework_dict(f)


@router.patch("/frameworks/{framework_id}", dependencies=[MANAGING])
def update_framework(framework_id: str, body: FrameworkUpdate, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    return _framework_dict(_manager(session, user).update(framework_id, **body.model_dump()))


@router.post("/frameworks/{framework_id}/requirements", status_code=201, dependencies=[MANAGING])
def add_requirement(framework_id: str, body: RequirementCreate, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    r = _manager(session, user).add_requirement(framework_id, **body.model_dump())
    return {"id": r.id, "ref": r.ref, "title": r.title}


@router.post("/frameworks/{framework_id}/requirements/import", dependencies=[MANAGING])
def import_requirements(framework_id: str, body: RequirementsImport, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    return _manager(session, user).import_requirements(framework_id, body.format, body.content)


@router.patch("/requirements/{requirement_id}", dependencies=[MANAGING])
def update_requirement(requirement_id: str, body: RequirementUpdate, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    r = _manager(session, user).update_requirement(requirement_id, **body.model_dump())
    return {"id": r.id, "ref": r.ref, "title": r.title}


@router.delete("/requirements/{requirement_id}", dependencies=[MANAGING])
def delete_requirement(requirement_id: str, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    _manager(session, user).delete_requirement(requirement_id)
    return {"deleted": True}


@router.post("/frameworks/{framework_id}/versions", status_code=201, dependencies=[MANAGING])
def new_version(framework_id: str, body: NewVersion, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    f = _manager(session, user).new_version(
        framework_id, new_framework_id=body.framework_id, version=body.version, name=body.name)
    return _framework_dict(f, {f.replaces_id: framework_id} if f.replaces_id else None)


@router.post("/frameworks/{framework_id}/retire", dependencies=[MANAGING])
def retire_framework(framework_id: str, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    return _manager(session, user).retire(framework_id)


@router.post("/frameworks/{framework_id}/restore", dependencies=[MANAGING])
def restore_framework(framework_id: str, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    return _framework_dict(_manager(session, user).restore(framework_id))


@router.get("/frameworks/{framework_id}/requirements")
def list_requirements(
    framework_id: str, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _service(session, user)
    rows = []
    for r in svc.requirements(framework_id):
        assessment = r.assessment
        rows.append(
            {
                "id": r.id,
                "ref": r.ref,
                "title": r.title,
                "requirement_text": r.requirement_text,
                "category": r.category,
                "state": assessment.lifecycle_state if assessment else "Not_Assessed",
                "rationale": assessment.rationale if assessment else None,
                "gap_reason": assessment.gap_reason if assessment else None,
                "compensating_expiry": (
                    assessment.compensating_expiry.isoformat()
                    if assessment and assessment.compensating_expiry
                    else None
                ),
                "links": [
                    {
                        "link_id": link.id,
                        "objective_id": link.objective_id,
                        "reference": link.objective.reference if link.objective else None,
                        "title": link.objective.title if link.objective else None,
                        "lifecycle_state": (
                            link.objective.lifecycle_state if link.objective else None
                        ),
                        "coverage_level": link.coverage_level,
                        "satisfies": link.satisfies,
                        "rationale": link.rationale,
                    }
                    for link in r.control_links
                ],
            }
        )
    return {"requirements": rows}


@router.get("/requirements/{requirement_id}/gates")
def requirement_gates(
    requirement_id: str, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _service(session, user)
    assessment = svc.assessment_for(requirement_id)
    session.commit()
    return {
        "state": assessment.lifecycle_state,
        "gates": svc.gate_report(assessment),
        "invariants": svc.invariant_report(assessment),
    }


@router.post("/requirements/{requirement_id}/assess", dependencies=[authz.gate(REQUIREMENT_ASSESSMENT_MACHINE)])
def assess(
    requirement_id: str, body: AssessBody, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _service(session, user)
    payload = body.model_dump(exclude_none=True)
    target = payload.pop("target")
    return svc.assess(requirement_id, target, **payload)


@router.post("/requirements/{requirement_id}/controls", dependencies=[authz.roles("asserting which controls cover a requirement", *ASSESSOR)])
def link_control(
    requirement_id: str, body: LinkBody, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _service(session, user)
    link = svc.link_control(
        requirement_id, body.objective_id, body.coverage_level, body.rationale
    )
    return {"link_id": link.id, "coverage_level": link.coverage_level}


@router.patch("/links/{link_id}", dependencies=[authz.roles("asserting which controls cover a requirement", *ASSESSOR)])
def set_coverage(
    link_id: str, body: CoverageBody, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _service(session, user)
    link = svc.set_coverage_level(link_id, body.coverage_level)
    return {"link_id": link.id, "coverage_level": link.coverage_level}


@router.delete("/links/{link_id}", dependencies=[authz.roles("asserting which controls cover a requirement", *ASSESSOR)])
def unlink(link_id: str, session: DbSession, user: CurrentUser) -> dict[str, Any]:
    _service(session, user).unlink_control(link_id)
    return {"unlinked": link_id}


@router.post("/assets/{asset_id}/scopes", dependencies=[authz.editors("asset", "System_Owner", what="changing an asset's compliance scope")])
def set_asset_scopes(
    asset_id: str, body: ScopeBody, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    svc = _service(session, user)
    asset = svc.set_asset_scopes(asset_id, body.compliance_scopes)
    return {"asset_id": asset.id, "compliance_scopes": asset.compliance_scopes}


@router.get("/posture")
def posture(
    session: DbSession, user: CurrentUser, framework_id: str | None = None
) -> dict[str, Any]:
    return _service(session, user).posture(framework_id)


@router.get("/gaps")
def gaps(
    session: DbSession, user: CurrentUser, framework_id: str | None = None
) -> dict[str, Any]:
    return {"gaps": _service(session, user).gaps(framework_id)}


@router.get("/controls/{objective_id}/requirements")
def requirements_for_control(
    objective_id: str, session: DbSession, user: CurrentUser
) -> dict[str, Any]:
    return {"requirements": _service(session, user).requirements_for_control(objective_id)}


@router.get("/machine")
def machine(user: CurrentUser) -> dict[str, Any]:
    return REQUIREMENT_ASSESSMENT_MACHINE.describe()


@router.get("/taxonomy")
def taxonomy(user: CurrentUser) -> dict[str, Any]:
    return {
        "coverage_levels": governance.coverage_level_detail,
        "satisfying": list(governance.satisfying_coverage_levels),
        "compensating_max_days": governance.compensating_max_days,
        "assessment_states": list(REQUIREMENT_ASSESSMENT_MACHINE.states),
    }
