"""Managing frameworks in the platform: create, import, version, retire.

Frameworks used to arrive only as YAML files in config/frameworks, loaded at
boot. That suits the frameworks this repository ships. It does not suit an
organisation's own control set, a framework nobody has written a file for, or
the move from one version to the next. These are the rules that make doing
those things in the platform safe (codified-rules section 21):

- CFV-3. A framework made here is a Draft until it is adopted. Its requirements
  can be added, edited and removed while it is a Draft. Adopting it publishes
  it, and a published framework's requirements are frozen (AINV-7), because a
  coverage claim must not change meaning underneath the person who made it.
- CFV-4. A new version starts as a Draft copy of the one it replaces. When it
  is adopted, the control links on requirements whose ref is unchanged are
  carried across, every position starts again at Not Assessed, the assets in
  the old version's scope move to the new one, and the old version is dropped
  and retired. A position is a judgement about specific wording, so it is not
  carried; a link is a fact about which control does the work, so it is.
- ADO-4. A framework that anything refers to is retired, not deleted: it stays
  readable, keeps its history and cannot be adopted again. One nothing refers
  to is deleted. A catalogue file's framework is always retired, since deleting
  it would only see it loaded again at the next restart.

Licensed text (AINV-6) may be imported here: it goes into the database, never
into the repository, which is what LIC-4 asks of it.
"""

from __future__ import annotations

import csv
import io
import re
from typing import Any

import yaml
from sqlalchemy import func, select

from app.core.errors import Conflict, Forbidden, NotFound
from app.core.model_base import utcnow
from app.engine import AuditTrail
from app.modules.compliance.machine import APPROVER
from app.modules.compliance.models import (
    ComplianceFramework,
    ComplianceRequirement,
    ControlRequirementLink,
    RequirementAssessment,
)

MAX_IMPORT_BYTES = 2_000_000
MAX_REQUIREMENTS = 5_000
FRAMEWORK_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")

# The same column names tools/import_framework.py accepts, so a spreadsheet
# exported for one works for the other.
CSV_ALIASES = {
    "ref": {"ref", "reference", "id", "control", "control_id", "clause"},
    "title": {"title", "name", "control_name", "summary"},
    "text": {"text", "requirement_text", "description", "requirement", "detail"},
    "category": {"category", "group", "theme", "section", "domain"},
}


# -- parsing --------------------------------------------------------------------


def _clean_rows(rows: list[dict[str, Any]], where: str) -> list[dict[str, Any]]:
    seen: set[str] = set()
    out = []
    for n, row in enumerate(rows, 1):
        ref = str(row.get("ref") or "").strip()
        if not ref:
            raise Conflict(where + ": row " + str(n) + " has no ref")
        if len(ref) > 64:
            raise Conflict(where + ": ref " + ref[:20] + "... is longer than 64 characters")
        if ref in seen:
            raise Conflict(where + ": ref " + ref + " appears more than once")
        seen.add(ref)
        text = row.get("requirement_text", row.get("text"))
        out.append({
            "ref": ref,
            "title": str(row.get("title") or ref).strip(),
            "requirement_text": (str(text).strip() or None) if text is not None else None,
            "category": (str(row["category"]).strip()[:200] or None) if row.get("category") else None,
        })
    if len(out) > MAX_REQUIREMENTS:
        raise Conflict(where + ": " + str(len(out)) + " requirements is more than the " + str(MAX_REQUIREMENTS) + " allowed")
    return out


def parse_csv(content: str) -> list[dict[str, Any]]:
    reader = csv.DictReader(io.StringIO(content.lstrip("﻿")))
    if not reader.fieldnames:
        raise Conflict("the CSV has no header row")
    columns: dict[str, str] = {}
    for column in reader.fieldnames:
        key = column.strip().lower().replace(" ", "_")
        for canonical, names in CSV_ALIASES.items():
            if key in names and canonical not in columns:
                columns[canonical] = column
    missing = [c for c in ("ref", "title") if c not in columns]
    if missing:
        raise Conflict(
            "the CSV needs a column for: " + ", ".join(missing)
            + ". Its header was: " + ", ".join(reader.fieldnames)
        )
    rows = [{k: row.get(col) for k, col in columns.items()} for row in reader]
    return _clean_rows([r for r in rows if (r.get("ref") or "").strip()], "CSV")


def parse_yaml(content: str) -> dict[str, Any]:
    """A catalogue file, in the same shape as config/frameworks/*.yml."""
    try:
        data = yaml.safe_load(content) or {}
    except yaml.YAMLError as exc:
        raise Conflict("the YAML could not be read: " + str(exc).splitlines()[0]) from exc
    if not isinstance(data, dict):
        raise Conflict("the YAML must be a mapping with id, name, version and requirements")
    rows = data.get("requirements") or []
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        raise Conflict("requirements must be a list of mappings with ref and title")
    return {
        "framework_id": data.get("id"),
        "name": data.get("name"),
        "version": None if data.get("version") is None else str(data["version"]),
        "authority": data.get("authority"),
        "source_url": data.get("source_url"),
        "licence_note": data.get("licence_note"),
        "requirements": _clean_rows(rows, "YAML"),
    }


def parse(fmt: str, content: str) -> dict[str, Any]:
    if len(content.encode("utf-8")) > MAX_IMPORT_BYTES:
        raise Conflict("the file is larger than 2 MB")
    if fmt == "csv":
        return {"requirements": parse_csv(content)}
    if fmt == "yaml":
        return parse_yaml(content)
    raise Conflict("format must be csv or yaml")


# -- the manager ----------------------------------------------------------------


class FrameworkManager:
    def __init__(self, session, actor_id: str, actor_roles: tuple[str, ...]) -> None:
        self.session = session
        self.actor_id = actor_id
        self.actor_roles = actor_roles

    # -- helpers

    def _require(self) -> None:
        if not any(r in self.actor_roles for r in APPROVER):
            raise Forbidden(
                "PERM-6: managing frameworks requires one of: " + ", ".join(APPROVER) + ".",
                detail={"rule": "PERM-6", "allowed": list(APPROVER)},
            )

    def get(self, framework_id: str) -> ComplianceFramework:
        f = self.session.get(ComplianceFramework, framework_id)
        if f is None:
            f = self.session.execute(
                select(ComplianceFramework).where(ComplianceFramework.framework_id == framework_id)
            ).scalar_one_or_none()
        if f is None:
            raise NotFound("framework " + framework_id + " not found")
        return f

    def _requirement(self, requirement_id: str) -> ComplianceRequirement:
        r = self.session.get(ComplianceRequirement, requirement_id)
        if r is None:
            raise NotFound("requirement " + requirement_id + " not found")
        return r

    def _draft(self, f: ComplianceFramework, what: str) -> None:
        if f.status != "Draft":
            raise Conflict(
                "CFV-3: " + f.name + " v" + f.version + " is " + f.status.lower()
                + ", so its requirements are frozen and " + what + " is refused. "
                "Create a new version to change it.",
                detail={"rule": "CFV-3", "status": f.status},
            )

    def _audit(self, entity_type: str, entity_id: str, action: str, changes: dict[str, Any]) -> None:
        AuditTrail.record(self.session, actor_id=self.actor_id, entity_type=entity_type,
                          entity_id=entity_id, action=action, changed_fields=changes)

    def _unique_id(self, framework_id: str) -> str:
        framework_id = str(framework_id or "").strip()
        if not FRAMEWORK_ID.match(framework_id):
            raise Conflict(
                "a framework id is 2 to 64 letters, digits, dots, dashes or underscores, "
                "e.g. ACME-CONTROLS-1.0"
            )
        taken = self.session.execute(
            select(ComplianceFramework.id).where(func.lower(ComplianceFramework.framework_id) == framework_id.lower())
        ).first()
        if taken:
            raise Conflict("a framework with the id " + framework_id + " already exists")
        return framework_id

    def _add_rows(self, f: ComplianceFramework, rows: list[dict[str, Any]], *, upsert: bool) -> dict[str, int]:
        existing = {r.ref: r for r in f.requirements}
        added = updated = 0
        order = max((r.sort_order for r in f.requirements), default=-1)
        for row in rows:
            requirement = existing.get(row["ref"])
            if requirement is None:
                order += 1
                requirement = ComplianceRequirement(framework_id=f.id, ref=row["ref"], sort_order=order)
                self.session.add(requirement)
                f.requirements.append(requirement)
                existing[row["ref"]] = requirement
                added += 1
            elif not upsert:
                raise Conflict(f.framework_id + " already has a requirement " + row["ref"])
            else:
                updated += 1
            requirement.title = row["title"]
            requirement.requirement_text = row["requirement_text"]
            requirement.category = row["category"]
        if len(f.requirements) > MAX_REQUIREMENTS:
            raise Conflict("a framework holds at most " + str(MAX_REQUIREMENTS) + " requirements")
        self.session.flush()
        return {"added": added, "updated": updated}

    # -- creating

    def create(self, *, framework_id: str, name: str, version: str, authority: str | None = None,
               source_url: str | None = None, licence_note: str | None = None,
               requirements: list[dict[str, Any]] | None = None, via: str = "created") -> ComplianceFramework:
        self._require()
        if not str(name or "").strip() or not str(version or "").strip():
            raise Conflict("a framework needs a name and a version")
        f = ComplianceFramework(
            framework_id=self._unique_id(framework_id), name=str(name).strip()[:200],
            version=str(version).strip()[:32], authority=(authority or None),
            source_url=(source_url or None), licence_note=(licence_note or None),
            # Text imported here lives only in this database (LIC-4), so the
            # flag that guards what the repository may ship does not apply.
            redistributable=False, adopted=False, status="Draft", source="platform",
        )
        self.session.add(f)
        self.session.flush()
        counts = self._add_rows(f, requirements or [], upsert=False)
        self._audit("compliance_framework", f.id, "CREATE",
                    {"framework_id": f.framework_id, "version": f.version, "via": via,
                     "requirements": counts["added"], "rule": "CFV-3"})
        self.session.commit()
        return f

    def import_file(self, fmt: str, content: str, *, framework_id: str | None = None,
                    name: str | None = None, version: str | None = None,
                    authority: str | None = None) -> ComplianceFramework:
        """A whole framework from a file: YAML in the catalogue format, or a CSV
        of requirements with the framework's details given alongside."""
        self._require()
        parsed = parse(fmt, content)
        return self.create(
            framework_id=framework_id or parsed.get("framework_id") or "",
            name=name or parsed.get("name") or "",
            version=version or parsed.get("version") or "",
            authority=authority or parsed.get("authority"),
            source_url=parsed.get("source_url"),
            licence_note=parsed.get("licence_note"),
            requirements=parsed["requirements"],
            via="imported from " + fmt.upper(),
        )

    # -- editing a draft

    def update(self, framework_id: str, **fields: Any) -> ComplianceFramework:
        self._require()
        f = self.get(framework_id)
        self._draft(f, "changing its details")
        changes = {}
        for key in ("name", "version", "authority", "source_url", "licence_note"):
            if key in fields and fields[key] is not None:
                value = str(fields[key]).strip() or None
                if key in ("name", "version") and not value:
                    raise Conflict("a framework needs a " + key)
                if getattr(f, key) != value:
                    changes[key] = {"from": getattr(f, key), "to": value}
                    setattr(f, key, value)
        if changes:
            self._audit("compliance_framework", f.id, "UPDATE", changes)
        self.session.commit()
        return f

    def add_requirement(self, framework_id: str, **row: Any) -> ComplianceRequirement:
        self._require()
        f = self.get(framework_id)
        self._draft(f, "adding a requirement")
        clean = _clean_rows([row], "requirement")[0]
        self._add_rows(f, [clean], upsert=False)
        requirement = next(r for r in f.requirements if r.ref == clean["ref"])
        self._audit("compliance_requirement", requirement.id, "CREATE",
                    {"framework": f.framework_id, "ref": clean["ref"]})
        self.session.commit()
        return requirement

    def update_requirement(self, requirement_id: str, **fields: Any) -> ComplianceRequirement:
        self._require()
        r = self._requirement(requirement_id)
        self._draft(r.framework, "editing a requirement")
        changes = {}
        if fields.get("ref") is not None:
            ref = str(fields["ref"]).strip()
            if not ref or len(ref) > 64:
                raise Conflict("a ref is 1 to 64 characters")
            if ref != r.ref and any(o.ref == ref for o in r.framework.requirements):
                raise Conflict(r.framework.framework_id + " already has a requirement " + ref)
            fields["ref"] = ref
        for key in ("ref", "title", "requirement_text", "category"):
            if key in fields and fields[key] is not None:
                value = str(fields[key]).strip() or (None if key in ("requirement_text", "category") else "")
                if key == "title" and not value:
                    raise Conflict("a requirement needs a title")
                if getattr(r, key) != value:
                    changes[key] = {"from": getattr(r, key), "to": value}
                    setattr(r, key, value)
        if changes:
            self._audit("compliance_requirement", r.id, "UPDATE", changes)
        self.session.commit()
        return r

    def delete_requirement(self, requirement_id: str) -> None:
        self._require()
        r = self._requirement(requirement_id)
        self._draft(r.framework, "removing a requirement")
        self._audit("compliance_requirement", r.id, "DELETE",
                    {"framework": r.framework.framework_id, "ref": r.ref})
        r.framework.requirements.remove(r)
        self.session.delete(r)
        self.session.commit()

    def import_requirements(self, framework_id: str, fmt: str, content: str) -> dict[str, int]:
        """Into a draft, adding new refs and updating existing ones. Also into a
        licensed catalogue framework that shipped empty (AINV-6), which is
        what tools/import_framework.py does from the command line."""
        self._require()
        f = self.get(framework_id)
        if f.status != "Draft" and not (f.source == "catalogue" and f.requirement_count == 0
                                        and f.status == "Published"):
            self._draft(f, "importing requirements")
        rows = parse(fmt, content)["requirements"]
        if not rows:
            raise Conflict("the file holds no requirements")
        counts = self._add_rows(f, rows, upsert=True)
        self._audit("compliance_framework", f.id, "IMPORT_REQUIREMENTS",
                    {"format": fmt, **counts, "rule": "LIC-4" if f.source == "catalogue" else "CFV-3"})
        self.session.commit()
        return counts

    # -- versions

    def new_version(self, framework_id: str, *, new_framework_id: str, version: str,
                    name: str | None = None) -> ComplianceFramework:
        """CFV-4: a Draft copy, to be edited and then adopted in place of this one."""
        self._require()
        old = self.get(framework_id)
        if old.status == "Draft":
            raise Conflict("CFV-4: " + old.framework_id + " is still a draft. Edit it rather than versioning it.")
        pending = self.session.execute(
            select(ComplianceFramework).where(ComplianceFramework.replaces_id == old.id,
                                              ComplianceFramework.status == "Draft")
        ).scalar_one_or_none()
        if pending is not None:
            raise Conflict(
                "CFV-4: " + pending.framework_id + " is already a draft new version of "
                + old.framework_id + ". Finish or delete it first.",
                detail={"rule": "CFV-4", "draft": pending.framework_id},
            )
        rows = [
            {"ref": r.ref, "title": r.title, "requirement_text": r.requirement_text, "category": r.category}
            for r in sorted(old.requirements, key=lambda r: (r.sort_order, r.ref))
        ]
        new = self.create(
            framework_id=new_framework_id, name=name or old.name, version=version,
            authority=old.authority, source_url=old.source_url, licence_note=old.licence_note,
            requirements=rows, via="new version of " + old.framework_id,
        )
        new.replaces_id = old.id
        self._audit("compliance_framework", new.id, "VERSION",
                    {"replaces": old.framework_id, "rule": "CFV-4"})
        self.session.commit()
        return new

    def publish_and_carry(self, f: ComplianceFramework) -> dict[str, Any]:
        """Adopting a draft publishes it; adopting a new version also takes over
        from the one it replaces (CFV-4). Called by set_adoption, in its
        transaction, before the adoption itself is recorded."""
        summary: dict[str, Any] = {}
        if f.status == "Draft":
            if f.requirement_count == 0:
                raise Conflict("CFV-3: " + f.framework_id + " has no requirements to adopt yet.")
            f.status = "Published"
            self._audit("compliance_framework", f.id, "PUBLISH", {"rule": "CFV-3", "requirements": f.requirement_count})
            summary["published"] = True
        old = self.session.get(ComplianceFramework, f.replaces_id) if f.replaces_id else None
        if old is None or old.status == "Retired":
            return summary

        by_ref = {r.ref: r for r in f.requirements}
        carried = 0
        for old_req in old.requirements:
            new_req = by_ref.get(old_req.ref)
            if new_req is None:
                continue
            linked = {link.objective_id for link in new_req.control_links}
            for link in old_req.control_links:
                if link.objective_id in linked:
                    continue
                self.session.add(ControlRequirementLink(
                    requirement_id=new_req.id, objective_id=link.objective_id,
                    coverage_level=link.coverage_level,
                    rationale=((link.rationale + " ") if link.rationale else "")
                    + "(Carried from " + old.framework_id + " " + old_req.ref + ".)",
                    asserted_by=self.actor_id,
                ))
                linked.add(link.objective_id)
                carried += 1

        # The assets that declared the old version in scope declare this one now,
        # or the new version would start with no scope and nothing could be
        # covered (AINV-9).
        from app.modules.control.models import AttackSurface

        moved = []
        for asset in self.session.execute(select(AttackSurface)).scalars():
            scopes = list(asset.compliance_scopes or [])
            if old.framework_id in scopes:
                swapped: list[str] = []
                for s in scopes:
                    s = f.framework_id if s == old.framework_id else s
                    if s not in swapped:
                        swapped.append(s)
                asset.compliance_scopes = swapped
                moved.append(asset.name)
                self._audit("attack_surface", asset.id, "SCOPE",
                            {"compliance_scopes": {"from": scopes, "to": asset.compliance_scopes},
                             "rule": "CFV-4"})

        was_adopted = old.adopted
        old.adopted = False
        old.adopted_at = None
        old.status = "Retired"
        old.retired_at = utcnow()
        self._audit("compliance_framework", old.id, "RETIRE",
                    {"replaced_by": f.framework_id, "was_adopted": was_adopted, "rule": "CFV-4"})
        self._audit("compliance_framework", f.id, "CARRY_OVER",
                    {"from": old.framework_id, "links": carried, "assets": moved, "rule": "CFV-4"})
        self.session.flush()
        summary.update(replaced=old.framework_id, links_carried=carried, assets_moved=moved)
        return summary

    # -- retiring

    def _has_trace(self, f: ComplianceFramework) -> bool:
        if f.source == "catalogue" or f.adopted_at is not None:
            return True
        ids = [r.id for r in f.requirements]
        if ids:
            if self.session.execute(select(ControlRequirementLink.id).where(
                    ControlRequirementLink.requirement_id.in_(ids)).limit(1)).first():
                return True
            if self.session.execute(select(RequirementAssessment.id).where(
                    RequirementAssessment.requirement_id.in_(ids),
                    RequirementAssessment.lifecycle_state != "Not_Assessed").limit(1)).first():
                return True
        from app.modules.identity.models import AuditLog

        if self.session.execute(select(AuditLog.id).where(
                AuditLog.entity_id == f.id, AuditLog.action.in_(("ADOPT", "PUBLISH"))).limit(1)).first():
            return True
        from app.modules.control.models import AttackSurface

        return any(f.framework_id in (a.compliance_scopes or [])
                   for a in self.session.execute(select(AttackSurface)).scalars())

    def retire(self, framework_id: str) -> dict[str, Any]:
        """ADO-4: retired if anything refers to it, deleted if nothing does."""
        self._require()
        f = self.get(framework_id)
        if f.adopted:
            raise Conflict(
                "ADO-4: " + f.framework_id + " is adopted. Drop it first: retiring a framework "
                "the organisation is held to would remove claims without anyone deciding to.",
                detail={"rule": "ADO-4"},
            )
        if f.status == "Retired":
            return {"framework_id": f.framework_id, "deleted": False, "status": "Retired"}
        if not self._has_trace(f):
            self._audit("compliance_framework", f.id, "DELETE",
                        {"framework_id": f.framework_id, "version": f.version, "rule": "ADO-4"})
            self.session.delete(f)
            self.session.commit()
            return {"framework_id": framework_id, "deleted": True}
        f.status = "Retired"
        f.retired_at = utcnow()
        self._audit("compliance_framework", f.id, "RETIRE", {"rule": "ADO-4"})
        self.session.commit()
        return {"framework_id": f.framework_id, "deleted": False, "status": "Retired"}

    def restore(self, framework_id: str) -> ComplianceFramework:
        self._require()
        f = self.get(framework_id)
        if f.status != "Retired":
            raise Conflict(f.framework_id + " is not retired")
        successor = self.session.execute(
            select(ComplianceFramework).where(ComplianceFramework.replaces_id == f.id,
                                              ComplianceFramework.status != "Retired")
        ).scalar_one_or_none()
        if successor is not None and successor.status == "Published":
            raise Conflict(
                "ADO-4: " + f.framework_id + " was replaced by " + successor.framework_id
                + ". Restoring it would put two versions in use at once.",
                detail={"rule": "ADO-4", "replaced_by": successor.framework_id},
            )
        f.status = "Published"
        f.retired_at = None
        self._audit("compliance_framework", f.id, "RESTORE", {})
        self.session.commit()
        return f
