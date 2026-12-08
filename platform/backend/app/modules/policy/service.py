"""Policy and policy exception services."""

from __future__ import annotations

from datetime import date
from typing import Any

from app.core import profile
from app.core.errors import Conflict, Forbidden, NotFound
from app.core.governance import governance
from app.core.model_base import utcnow
from app.core.service import LifecycleService
from app.engine import AuditTrail
from app.modules.policy.invariants import POLICY_OWNER_ROLES
from app.modules.policy.machine import POLICY_EXCEPTION_MACHINE, POLICY_MACHINE, expiry_window
from app.modules.policy.models import (
    ANNUAL_AUDIT_FRAMEWORKS,
    Policy,
    PolicyControlLink,
    PolicyException,
    PolicyVersion,
    Standard,
)


class PolicyService(LifecycleService[Policy]):
    model = Policy
    machine = POLICY_MACHINE
    edit_kind = "policy"
    owner_roles = POLICY_OWNER_ROLES
    entity_name = "policy"
    reference_prefix = "POL"
    taxonomy = {"policy_type": "policy_types", "review_cycle": "review_cycles"}

    # PL-6: what the approver read and signed. These change only while the
    # policy is being written. Who owns it, when it takes effect and which
    # controls enforce it are administration, and stay open until Deprecated.
    CONTENT_FIELDS = (
        "title",
        "policy_type",
        "scope",
        "purpose",
        "body",
        "version",
        "review_cycle",
        "compliance_mappings",
        "change_summary",
    )
    DRAFTING_STATES = ("Draft", "Under_Review", "Under_Revision")
    # The revision gate (PL-3) and the deprecation gate (PC-2) both read the
    # change summary of an Active policy. Freezing it there would leave a
    # policy that was never revised with no way to record a re-mapping plan,
    # so it could never be deprecated.
    OPEN_WHILE_ACTIVE = ("change_summary",)
    # PINV-5: an approval is given to the text in front of the approver, so it
    # is recorded only while that text is up for approval.
    APPROVAL_STATES = ("Under_Review", "Under_Revision")

    def content_frozen(self, policy: Policy) -> bool:
        return policy.lifecycle_state not in self.DRAFTING_STATES

    def _content_open(self, state: str, field: str) -> bool:
        if state in self.DRAFTING_STATES:
            return True
        return state == "Active" and field in self.OPEN_WHILE_ACTIVE

    def create_policy(self, data: dict[str, Any]) -> Policy:
        self.require_edit()
        policy = Policy(reference=self.next_reference(), created_by=self.actor_id, **data)
        self.create(policy)
        self._capture_version(policy, "initial draft")
        self.session.commit()
        return policy

    def update_policy(self, policy: Policy, changes: dict[str, Any]) -> Policy:
        """A body change on a policy that has ever been Active captures an
        immutable version first, so the prior text is always recoverable.

        PERM-1 and PERM-7 first: only the policy edit roles, and never a
        Deprecated policy. Then PL-6: any signed-in user used to be able to
        rewrite the body of an Active policy, so what was in force was not
        what the CISO had approved.
        """
        self.require_edit(entity=policy)
        state = policy.lifecycle_state
        # An empty value replacing an empty value is not a change: the form
        # sends "" for a field that was never filled in.
        edited = [
            f
            for f in self.CONTENT_FIELDS
            if f in changes and (changes[f] or None) != (getattr(policy, f) or None)
        ]
        frozen = [f for f in edited if not self._content_open(state, f)]
        if frozen:
            raise Conflict(
                "PL-6: " + policy.reference + " is " + state.replace("_", " ")
                + "; its text is what was approved. Open a revision to change it."
                + (
                    " A revision opens once the policy is Active."
                    if state == "Approved"
                    else ""
                ),
                detail={"rule": "PL-6", "state": state, "fields": frozen},
            )
        if self.content_frozen(policy):
            # Nothing in the request differs from the approved text, so leave
            # the frozen fields out rather than write them back.
            changes = {
                k: v for k, v in changes.items() if k not in self.CONTENT_FIELDS or k in edited
            }

        # PINV-5: an approval covers the text that was approved. A policy
        # could be approved while Under_Review, edited, and then moved to
        # Approved on a sign-off given to different words. Editing the text
        # voids the approval, and the approver is asked again.
        void = bool(edited) and state in self.DRAFTING_STATES and bool(policy.approved_by)
        voided = {"approved_by": policy.approved_by, "approved_at": policy.approved_at}
        if void:
            changes = {**changes, "approved_by": None, "approved_at": None}

        body_changed = "body" in changes and changes["body"] != policy.body
        if body_changed and policy.lifecycle_state in ("Active", "Under_Revision"):
            self._capture_version(policy, changes.get("change_summary") or "content revision")

        # Compliance mappings must name frameworks the organisation has configured.
        for framework in changes.get("compliance_mappings") or []:
            if framework not in governance.compliance_frameworks:
                raise Conflict(
                    framework
                    + " is not a configured compliance framework. Add it to "
                    + "policy.compliance_frameworks in config/governance.yml."
                )

        # PINV-4 evaluated before the write rather than after.
        mappings = changes.get("compliance_mappings", policy.compliance_mappings) or []
        cycle = changes.get("review_cycle", policy.review_cycle)
        if any(m in ANNUAL_AUDIT_FRAMEWORKS for m in mappings) and cycle != "Annual":
            raise Conflict(
                "PINV-4: this policy is mapped to an annual-audit framework "
                "(" + ", ".join(m for m in mappings if m in ANNUAL_AUDIT_FRAMEWORKS) + ") "
                "and must carry an Annual review cycle."
            )

        self.apply(policy, changes)
        if void:
            AuditTrail.record(
                self.session,
                actor_id=self.actor_id,
                entity_type="policy",
                entity_id=policy.id,
                action="APPROVAL_VOIDED",
                changed_fields={
                    "reason": "the policy text was edited after it was approved (PINV-5)",
                    "fields": edited,
                    "approved_by": AuditTrail.jsonable(voided["approved_by"]),
                    "approved_at": AuditTrail.jsonable(voided["approved_at"]),
                    "version": policy.version,
                },
            )
        self.session.commit()
        return policy

    def approve(self, policy: Policy, approver_id: str) -> Policy:
        """PINV-5 checked here so the failure message names the rule.

        The approver records their own approval. This endpoint used to take
        anyone's id and check that person's role, so the policy owner could put
        the CISO's name on an approval the CISO never gave.
        """
        from app.modules.identity.models import ROLE_LEVELS, User

        if approver_id != self.actor_id:
            raise Conflict(
                "PINV-5: an approval is recorded by the approver. Ask a CISO to "
                "approve this policy themselves."
            )

        if approver_id == policy.policy_owner_id and not profile.relaxed("PINV-5.2"):
            raise Conflict(
                "PINV-5: a policy owner cannot approve their own policy. "
                "Approval requires CISO or above."
            )
        approver = self.session.get(User, approver_id)
        if approver is None:
            raise NotFound("approver not found")
        if approver.max_role_level < ROLE_LEVELS["CISO"]:
            raise Conflict(
                "PINV-5: policy approval requires CISO or above. "
                + approver.full_name
                + " does not hold a sufficient role."
            )
        # Approving an Approved or Active policy would overwrite who signed
        # the text in force, and a Draft has not been submitted to anyone.
        if policy.lifecycle_state not in self.APPROVAL_STATES:
            raise Conflict(
                "PINV-5: " + policy.reference + " is "
                + policy.lifecycle_state.replace("_", " ")
                + "; a policy is approved while it is Under Review or Under Revision. "
                + "Submit it for review, or open a revision, first.",
                detail={"rule": "PINV-5", "state": policy.lifecycle_state},
            )
        self.apply(
            policy,
            {"approved_by": approver_id, "approved_at": utcnow()},
            action="POLICY_APPROVED",
        )
        self.session.commit()
        return policy

    def link_control(self, policy: Policy, objective_id: str) -> PolicyControlLink:
        """PERM-1. Which controls enforce a policy is not its text, so PL-6
        does not apply: an Active policy is re-mapped without a revision. A
        Deprecated one is not (PERM-7).

        This used to add the row and commit, with no role check and no audit
        entry, so anybody could make an unenforced policy look enforced.
        """
        self.require_edit(entity=policy)
        from app.modules.control.models import ControlObjective

        if any(link.objective_id == objective_id for link in policy.control_links):
            raise Conflict("control already linked to this policy")
        objective = self.session.get(ControlObjective, objective_id)
        if objective is None:
            raise NotFound("control objective " + objective_id + " not found")
        link = PolicyControlLink(
            policy_id=policy.id, objective_id=objective_id, linked_by=self.actor_id
        )
        self.session.add(link)
        self.session.flush()
        self.session.refresh(policy)
        self.enforce(policy)
        AuditTrail.record(
            self.session,
            actor_id=self.actor_id,
            entity_type="policy",
            entity_id=policy.id,
            action="POLICY_CONTROL_LINKED",
            changed_fields={
                "link_id": link.id,
                "objective_id": objective_id,
                "objective": objective.reference,
            },
        )
        self.session.commit()
        self.session.refresh(policy)
        return link

    def unlink_control(self, policy: Policy, link_id: str) -> None:
        self.require_edit(entity=policy)
        link = self.session.get(PolicyControlLink, link_id)
        if link is None or link.policy_id != policy.id:
            raise NotFound("link not found on this policy")
        # PINV-1 checked at the point of removal, not just at activation.
        if policy.lifecycle_state in ("Active", "Under_Revision") and len(policy.control_links) <= 1:
            raise Conflict(
                "PINV-1: an Active policy must retain at least one linked control objective. "
                "Link a replacement before removing this one."
            )
        objective_id = link.objective_id
        self.session.delete(link)
        self.session.flush()
        self.session.refresh(policy)
        # PINV-1 again, as the invariant: the check above is the readable
        # refusal, this is the one that cannot be bypassed by a stale count.
        self.enforce(policy)
        AuditTrail.record(
            self.session,
            actor_id=self.actor_id,
            entity_type="policy",
            entity_id=policy.id,
            action="POLICY_CONTROL_UNLINKED",
            changed_fields={"link_id": link_id, "objective_id": objective_id, "removed": True},
        )
        self.session.commit()
        self.session.refresh(policy)

    def _void_approval(self, policy: Policy, reason: str) -> None:
        """Clear the recorded approval, and say in the audit trail whose it was.

        The policy row holds one approval. policy_versions does not record an
        approver, so once the row is cleared the audit trail is where the
        previous version's approver is found.
        """
        if not policy.approved_by and policy.approved_at is None:
            return
        AuditTrail.record(
            self.session,
            actor_id=self.actor_id,
            entity_type="policy",
            entity_id=policy.id,
            action="APPROVAL_VOIDED",
            changed_fields={
                "reason": reason,
                "approved_by": AuditTrail.jsonable(policy.approved_by),
                "approved_at": AuditTrail.jsonable(policy.approved_at),
                "version": policy.version,
            },
        )
        policy.approved_by = None
        policy.approved_at = None

    def _capture_version(self, policy: Policy, summary: str) -> None:
        self.session.add(
            PolicyVersion(
                policy_id=policy.id,
                version=policy.version,
                body=policy.body,
                change_summary=summary,
                lifecycle_state_at_capture=policy.lifecycle_state,
                edited_by=self.actor_id,
            )
        )

    def on_transition(self, entity: Policy, result, transition, payload: dict) -> None:
        if result.gate == "GATE_POLICY_REVISION":
            # PL-3: capture the enforceable version before drafting forward.
            self._capture_version(entity, payload.get("reason") or "revision opened")
            # PINV-5: the approval belongs to the version just captured. Left
            # in place, it satisfied the approval check on the next version,
            # which nobody had approved. Cleared after the capture, so the new
            # version needs its own.
            self._void_approval(
                entity, "revision opened; the new version needs its own approval (PINV-5)"
            )
        if result.gate == "GATE_POLICY_REINSTATE":
            # Reinstatement takes the full approval workflow, so the approval
            # the policy was retired with does not carry it back through.
            self._void_approval(
                entity, "policy reinstated; it is approved again before it returns (PINV-5)"
            )
        if result.gate == "GATE_POLICY_REVISION_APPROVED":
            new_version = payload.get("version")
            if new_version:
                entity.version = new_version

    def detail(self, policy: Policy) -> dict[str, Any]:
        return {
            **summarise_policy(policy),
            "scope": policy.scope,
            "purpose": policy.purpose,
            "body": policy.body,
            "change_summary": policy.change_summary,
            # PERM-1 and PERM-7, so the interface can disable what the API
            # would refuse. content_frozen is PL-6: the text fields only.
            "can_edit": self.can_edit()
            and policy.lifecycle_state not in self.machine.terminal,
            "content_frozen": self.content_frozen(policy),
            "controls": [
                {
                    "link_id": l.id,
                    "objective_id": l.objective_id,
                    "reference": l.objective.reference if l.objective else None,
                    "title": l.objective.title if l.objective else None,
                    "lifecycle_state": l.objective.lifecycle_state if l.objective else None,
                    "realignment_required": l.realignment_required,
                    "realignment_due": l.realignment_due,
                }
                for l in policy.control_links
            ],
            "exceptions": [summarise_exception(e) for e in policy.exceptions],
            "standards": [
                {
                    "id": s.id,
                    "reference": s.reference,
                    "title": s.title,
                    "version": s.version,
                    "lifecycle_state": s.lifecycle_state,
                }
                for s in policy.standards
            ],
            "versions": [
                {
                    "id": v.id,
                    "version": v.version,
                    "change_summary": v.change_summary,
                    "lifecycle_state_at_capture": v.lifecycle_state_at_capture,
                    "edited_by": v.edited_by,
                    "created_at": v.created_at,
                }
                for v in policy.versions
            ],
            "gates": self.gate_report(policy),
            "invariants": self.invariant_report(policy),
        }


class ExceptionService(LifecycleService[PolicyException]):
    model = PolicyException
    machine = POLICY_EXCEPTION_MACHINE
    entity_name = "policy_exception"
    reference_prefix = "EXC"

    def _valid_expiry(self, expiry: Any) -> date:
        """PINV-2 and PE-1, on every write that sets an expiry.

        PE-1 was checked only at the approval gate, so a request could sit
        with an expiry no approver could ever accept, and an approved one
        could have its expiry moved out afterwards. The longer window needs
        the CISO, and that is still decided at the gate, by who approves.
        """
        if isinstance(expiry, str):
            expiry = date.fromisoformat(expiry)
        if expiry is None:
            raise Conflict("PINV-2: an exception must carry an expiry date")
        if expiry <= date.today():
            raise Conflict("PINV-2: the expiry date must be in the future")
        if expiry_window(expiry) is None:
            raise Conflict(
                "PE-1: an exception runs for at most "
                + str(governance.exception_max_days)
                + " days, or "
                + str(governance.exception_extended_max_days)
                + " with CISO approval. Choose an earlier expiry date.",
                detail={
                    "rule": "PE-1",
                    "max_days": governance.exception_max_days,
                    "extended_max_days": governance.exception_extended_max_days,
                },
            )
        return expiry

    def may_correct(self, exc: PolicyException) -> bool:
        """PE-6: the requester, and only until somebody has decided it."""
        return (
            bool(self.actor_id)
            and exc.requested_by == self.actor_id
            and exc.lifecycle_state == "Requested"
        )

    def create_exception(self, data: dict[str, Any]) -> PolicyException:
        data["expiry_date"] = self._valid_expiry(data.get("expiry_date"))
        if self.session.get(Policy, data.get("policy_id")) is None:
            raise NotFound("policy " + str(data.get("policy_id")) + " not found")
        exc = PolicyException(
            reference=self.next_reference(), requested_by=self.actor_id, **data
        )
        self.create(exc)
        self.session.commit()
        return exc

    def update_exception(self, exc: PolicyException, changes: dict[str, Any]) -> PolicyException:
        """PE-6: a request is corrected by whoever made it, until it is decided.

        Any signed-in user could edit any exception in any state, so the
        expiry of an approved exception could be pushed out after the
        approver had agreed to a shorter one.
        """
        if not self.actor_id or exc.requested_by != self.actor_id:
            raise Forbidden(
                "PE-6: an exception request is corrected by the person who made it.",
                detail={"rule": "PE-6", "requested_by": exc.requested_by},
            )
        if exc.lifecycle_state != "Requested":
            raise Conflict(
                "PE-6: " + exc.reference + " is " + exc.lifecycle_state
                + "; what was decided is not edited afterwards.",
                detail={"rule": "PE-6", "state": exc.lifecycle_state},
            )
        # The rationale for a rejection is the rejecter's, given as the reason
        # on the transition. The requester does not write it for them.
        if "rejection_rationale" in changes and (
            (changes["rejection_rationale"] or None) != (exc.rejection_rationale or None)
        ):
            raise Conflict(
                "PE-6: the rejection rationale is recorded by the person rejecting the "
                "request, as the reason given when they reject it.",
                detail={"rule": "PE-6", "field": "rejection_rationale"},
            )
        if "expiry_date" in changes:
            changes["expiry_date"] = self._valid_expiry(changes["expiry_date"])
        self.apply(exc, changes)
        self.session.commit()
        return exc

    def on_transition(self, entity: PolicyException, result, transition, payload: dict) -> None:
        """Record who approved an exception, from the act of approving it.

        approved_by was only ever set by a PATCH, so every exception approved
        through the lifecycle was anonymous on the record, and the requester
        could write any approver's id onto their own exception.
        """
        if result.target == "Approved":
            entity.approved_by = self.actor_id
        if result.target == "Rejected" and payload.get("reason") and not entity.rejection_rationale:
            entity.rejection_rationale = payload["reason"]

    def detail(self, exc: PolicyException) -> dict[str, Any]:
        return {
            **summarise_exception(exc),
            "business_justification": exc.business_justification,
            "risk_statement": exc.risk_statement,
            "compensating_controls": exc.compensating_controls,
            "rejection_rationale": exc.rejection_rationale,
            # PE-6, so the interface offers the edit only to the requester.
            "can_edit": self.may_correct(exc),
            "gates": self.gate_report(exc),
            "invariants": self.invariant_report(exc),
        }


class StandardService(LifecycleService[Standard]):
    model = Standard
    machine = POLICY_MACHINE
    edit_kind = "policy"
    entity_name = "standard"
    reference_prefix = "STD"

    def create_standard(self, data: dict[str, Any]) -> Standard:
        """PERM-1: a standard is written by the people who write policies. Under
        a parent policy, PERM-7 as well: nothing is added to a Deprecated one."""
        parent = None
        if data.get("parent_policy_id"):
            parent = self.session.get(Policy, data["parent_policy_id"])
            if parent is None:
                raise NotFound("policy " + str(data["parent_policy_id"]) + " not found")
        self.require_edit(entity=parent)
        std = Standard(reference=self.next_reference(), created_by=self.actor_id, **data)
        self.session.add(std)
        self.session.flush()
        self.enforce(std)
        AuditTrail.record(
            self.session,
            actor_id=self.actor_id,
            entity_type="standard",
            entity_id=std.id,
            action="STANDARD_CREATED",
            changed_fields={
                "standard_id": std.id,
                "reference": std.reference,
                "parent_policy_id": std.parent_policy_id,
            },
        )
        self.session.commit()
        return std


def summarise_policy(policy: Policy) -> dict[str, Any]:
    return {
        "id": policy.id,
        "reference": policy.reference,
        "title": policy.title,
        "policy_type": policy.policy_type,
        "version": policy.version,
        "lifecycle_state": policy.lifecycle_state,
        "review_cycle": policy.review_cycle,
        "requires_annual_review": policy.requires_annual_review,
        "effective_date": policy.effective_date,
        "next_review_date": policy.next_review_date,
        "compliance_mappings": policy.compliance_mappings,
        "control_count": len(policy.control_links),
        "exception_count": policy.active_exception_count,
        "realignment_pending": policy.realignment_pending,
        "realignment_due": policy.realignment_due,
        "policy_owner_id": policy.policy_owner_id,
        "approved_by": policy.approved_by,
        "approved_at": policy.approved_at,
        "created_at": policy.created_at,
        "updated_at": policy.updated_at,
    }


def summarise_exception(exc: PolicyException) -> dict[str, Any]:
    return {
        "id": exc.id,
        "reference": exc.reference,
        "policy_id": exc.policy_id,
        "title": exc.title,
        "lifecycle_state": exc.lifecycle_state,
        "expiry_date": exc.expiry_date,
        "days_to_expiry": exc.days_to_expiry,
        "expiring_soon": 0 <= exc.days_to_expiry <= 30,
        "overdue": exc.lifecycle_state == "Approved" and exc.days_to_expiry < 0,
        "has_compensating_controls": bool(exc.compensating_controls),
        "requested_by": exc.requested_by,
        "approved_by": exc.approved_by,
        "promoted_risk_id": exc.promoted_risk_id,
    }
