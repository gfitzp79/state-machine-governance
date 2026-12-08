"""Treatment service."""

from __future__ import annotations

from datetime import date, timedelta
from decimal import Decimal
from typing import Any

from app.core import profile
from app.core.errors import Conflict, Forbidden, NotFound
from app.core.model_base import utcnow
from app.core.service import LifecycleService
from app.engine import AuditTrail
from app.modules.treatment.invariants import TREATMENT_OWNER_ROLES
from app.modules.treatment.machine import TREATMENT_MACHINE
from app.modules.treatment.models import (
    APPROVAL_TYPES,
    DATE_EXTENSION,
    TREATMENT_APPROVAL,
    Treatment,
    TreatmentApproval,
    TreatmentCheckin,
)

CHECKIN_INTERVAL_DAYS = {"Weekly": 7, "Fortnightly": 14, "Monthly": 30, "Quarterly": 90}

# TRT-8: the roles whose holders decide a treatment approval. The last two may
# decide a request assigned to somebody else; the first two only their own.
APPROVER_ROLES = ("Risk_Owner", "Risk_Stakeholder", "CISO", "Admin")
SENIOR_APPROVER_ROLES = ("CISO", "Admin")

# TRT-6: what the treatment's named owner may change besides the configured
# editors. Every other field except treatment_owner_id is the plan, so a field
# added to the model later is frozen with the plan until somebody decides
# otherwise.
DELIVERY_FIELDS = ("evidence_ref", "check_in_frequency")
OWNER_FIELD = "treatment_owner_id"


def _same(stored: Any, sent: Any) -> bool:
    """Whether a value in a request is the one already stored. Money comes back
    from the database as Decimal and arrives as float."""
    if stored is None or sent is None:
        return stored is None and sent is None
    if isinstance(stored, Decimal) and isinstance(sent, (int, float)):
        return float(stored) == float(sent)
    return stored == sent


class TreatmentService(LifecycleService[Treatment]):
    model = Treatment
    machine = TREATMENT_MACHINE
    entity_name = "treatment"
    reference_prefix = "TRT"
    taxonomy = {"loe": "loe_bands", "check_in_frequency": "checkin_frequencies"}
    edit_kind = "treatment"
    owner_roles = TREATMENT_OWNER_ROLES

    def create_treatment(self, data: dict[str, Any]) -> Treatment:
        # PERM-1: proposing a treatment is an edit. It used to be open to
        # anyone signed in.
        self.require_edit()
        treatment = Treatment(
            reference=self.next_reference(), created_by=self.actor_id, **data
        )
        self.create(treatment)
        self.session.commit()
        return treatment

    def can_report(self, treatment: Treatment) -> bool:
        """TRT-7: progress is reported by the person delivering the work."""
        return "Admin" in self.actor_roles or (
            self.actor_id is not None and self.actor_id == treatment.treatment_owner_id
        )

    def update(self, treatment: Treatment, changes: dict[str, Any]) -> Treatment:
        """TRT-6: who edits what, and when.

        This route used to apply whatever it was sent, from anyone signed in,
        in any state. The owner of a late treatment could move its deadline,
        and an auditor could rewrite a completed one. The request is now split
        three ways:

        The plan (title, description, dates, effort, cost, expected deltas) is
        changed by the configured editors and only while Proposed. After that
        it is what the GRC Engineer validated and the owner committed to, and a
        new deadline goes through a date extension, which somebody approves.

        The named owner is changed by the configured editors at any time before
        a final state, because people move on mid-delivery. The new owner has
        committed to nothing, so the commitment is cleared.

        Evidence and the check-in frequency belong to delivery, so the named
        owner may set them as well as the editors.

        Only fields that actually differ from what is stored are judged, so a
        client that sends the whole form back is refused only for what it
        changed.
        """
        owner_id = treatment.treatment_owner_id
        changed = {
            k: v for k, v in changes.items() if not _same(getattr(treatment, k, None), v)
        }
        if not changed:
            self.require_edit(also_user=owner_id)
            return treatment
        reassigned = OWNER_FIELD in changed
        plan = [k for k in changed if k not in DELIVERY_FIELDS and k != OWNER_FIELD]

        # Who, then when: a person with no business here is told so (403)
        # whatever state the record is in. PERM-7 refuses a final state.
        if plan or reassigned:
            self.require_edit(entity=treatment)
        else:
            self.require_edit(also_user=owner_id, entity=treatment)

        if plan and treatment.lifecycle_state != "Proposed":
            raise Conflict(
                "TRT-6: " + treatment.reference + " is "
                + treatment.lifecycle_state.replace("_", " ")
                + ". The plan is what was validated and committed to: cancel it and "
                "propose again, or request a date extension for a new deadline.",
                detail={"rule": "TRT-6", "state": treatment.lifecycle_state, "fields": plan},
            )

        if plan:
            # A validation and a commitment are about the plan as it stood. If
            # the plan changes before the lifecycle moves on, both are sought
            # again, so nobody is held to something they never saw.
            if treatment.grc_eng_validated:
                changed["grc_eng_validated"] = False
                changed["grc_eng_validated_by"] = None
            if treatment.owner_committed:
                changed["owner_committed"] = False
                changed["owner_committed_at"] = None
        if reassigned:
            self._check_new_owner(treatment, changed[OWNER_FIELD])
            # The commitment is a named person's promise (RINV-12). It does not
            # pass to their successor, so the approval gate waits for the new
            # owner to make their own.
            changed["owner_committed"] = False
            changed["owner_committed_at"] = None
        return self.apply(treatment, changed)

    def _check_new_owner(self, treatment: Treatment, new_owner_id: str | None) -> None:
        """Separation of duties, re-checked when the owner changes. Both rules
        were only checked at one moment (SEP-2 when a risk was linked, SEP-5
        when feasibility was validated), so naming the owner afterwards walked
        round them."""
        if not new_owner_id:
            return
        from app.modules.risk.models import Risk, RiskTreatmentLink

        if (
            treatment.grc_eng_validated
            and treatment.grc_eng_validated_by == new_owner_id
            and not profile.relaxed("SEP-5")
        ):
            raise Conflict(
                "SEP-5: the GRC Engineer who validated feasibility cannot be the "
                "treatment owner. Name a different owner.",
                detail={"rule": "SEP-5"},
            )
        risk_ids = [
            link.risk_id
            for link in self.session.query(RiskTreatmentLink)
            .filter(RiskTreatmentLink.treatment_id == treatment.id)
            .all()
        ]
        if not risk_ids or profile.relaxed("SEP-2"):
            return
        for risk in self.session.query(Risk).filter(Risk.id.in_(risk_ids)).all():
            if risk.risk_owner_id == new_owner_id:
                raise Conflict(
                    "SEP-2: the Risk Owner cannot also own the treatment. The decision "
                    "maker and the executor must be different people. "
                    + risk.reference + " is owned by this person: name a different "
                    "treatment owner.",
                    detail={"rule": "SEP-2", "risk": risk.reference},
                )

    def validate_feasibility(self, treatment: Treatment, notes: str | None) -> Treatment:
        """RINV-12 half one. Recorded against the named GRC Engineer, and refused
        if that person is also on the hook for delivery (SEP-5)."""
        if not self.actor_roles or not any(
            r in self.actor_roles for r in ("GRC_Engineer", "CISO", "Admin")
        ):
            raise Conflict(
                "RINV-12: feasibility validation must be performed by a GRC Engineer"
            )
        if self.actor_id == treatment.treatment_owner_id and not profile.relaxed("SEP-5"):
            raise Conflict(
                "SEP-5: the GRC Engineer validating feasibility cannot be the treatment owner"
            )
        # PERM-7: a completed or cancelled treatment is not re-validated.
        self.require_open(treatment)
        self.apply(
            treatment,
            {
                "grc_eng_validated": True,
                "grc_eng_validated_by": self.actor_id,
                "grc_eng_validation_notes": notes,
            },
            action="GRC_VALIDATION",
        )
        self.session.commit()
        return treatment

    def commit_owner(self, treatment: Treatment) -> Treatment:
        """RINV-12 half two. Only the named treatment owner can commit."""
        if treatment.treatment_owner_id is None:
            raise Conflict("assign a treatment owner before recording a commitment")
        if self.actor_id != treatment.treatment_owner_id and not any(
            r in self.actor_roles for r in ("Admin",)
        ):
            raise Conflict(
                "RINV-12: only the named treatment owner can record their own commitment"
            )
        self.require_open(treatment)
        self.apply(
            treatment,
            {"owner_committed": True, "owner_committed_at": utcnow()},
            action="OWNER_COMMITMENT",
        )
        self.session.commit()
        return treatment

    def add_checkin(self, treatment: Treatment, data: dict[str, Any]) -> TreatmentCheckin:
        """TRT-7: progress is reported by the treatment's own owner.

        Anyone signed in could post a check-in on anyone's treatment. One
        check-in satisfies residual gate condition 5 and resets the next due
        date, so a stranger's "On Track" could both open the completion gate
        and hide that the owner had gone quiet.
        """
        from app.core.governance import governance

        if not self.can_report(treatment):
            raise Forbidden(
                "TRT-7: progress on " + treatment.reference + " is reported by its owner.",
                detail={"rule": "TRT-7", "treatment_owner_id": treatment.treatment_owner_id},
            )
        self.require_open(treatment)
        statuses = governance.checkin_statuses
        if data["status"] not in statuses:
            raise Conflict(
                "TRT-7: " + str(data["status"]) + " is not a check-in status. Use one of: "
                + ", ".join(statuses) + ".",
                detail={"rule": "TRT-7", "allowed": list(statuses)},
            )
        checkin = TreatmentCheckin(
            treatment_id=treatment.id,
            status=data["status"],
            notes=data["notes"],
            blockers=data.get("blockers"),
            submitted_by=self.actor_id,
        )
        self.session.add(checkin)
        interval = CHECKIN_INTERVAL_DAYS.get(treatment.check_in_frequency or "Monthly", 30)
        treatment.last_checkin_at = utcnow()
        treatment.next_checkin_due = date.today() + timedelta(days=interval)
        self.session.commit()
        return checkin

    def request_approval(self, treatment: Treatment, data: dict[str, Any]) -> TreatmentApproval:
        """TRT-8: the requester does not pick an approver who has no authority.

        The request used to accept any user id as the approver, and the
        decision only checked that the decider was the person named. So the
        requester chose who approved: a colleague with no risk role could be
        named and their yes would open the approval gate or move the deadline.
        The approver is now checked when named (ROLE-1's shape) and again when
        deciding (ROLE-4).
        """
        from app.modules.identity.models import User

        # Asked for by the people who run the treatment: its named owner, or
        # the configured editors. Not on a completed or cancelled one (PERM-7).
        self.require_edit(also_user=treatment.treatment_owner_id, entity=treatment)

        approval_type = data.get("approval_type", TREATMENT_APPROVAL)
        if approval_type not in APPROVAL_TYPES:
            raise Conflict(
                "TRT-8: " + str(approval_type) + " is not a kind of treatment approval. "
                "Use one of: " + ", ".join(APPROVAL_TYPES) + ".",
                detail={"rule": "TRT-8", "allowed": list(APPROVAL_TYPES)},
            )
        proposed = data.get("proposed_new_date")
        if approval_type == DATE_EXTENSION and proposed is None:
            raise Conflict(
                "TRT-8: a date extension proposes the new target date. Send "
                "proposed_new_date with the request.",
                detail={"rule": "TRT-8"},
            )
        if approval_type != DATE_EXTENSION and proposed is not None:
            raise Conflict(
                "TRT-8: only a date extension proposes a new target date. Request a "
                "date_extension to move the deadline.",
                detail={"rule": "TRT-8"},
            )

        assigned_to = data.get("assigned_to")
        if not assigned_to:
            raise Conflict(
                "TRT-8: name who is to decide this request. A treatment approval is "
                "decided by a risk owner, a risk stakeholder or the CISO.",
                detail={"rule": "TRT-8", "allowed": list(APPROVER_ROLES)},
            )
        approver = self.session.get(User, assigned_to)
        if approver is None:
            raise Conflict(
                "TRT-8: the person named to decide this request is not a user. "
                "Choose a risk owner, a risk stakeholder or the CISO.",
                detail={"rule": "TRT-8"},
            )
        if not approver.is_active:
            raise Conflict(
                "TRT-8: " + approver.full_name + " is deactivated and cannot decide "
                "this request. Choose someone else.",
                detail={"rule": "TRT-8"},
            )
        if not any(r in APPROVER_ROLES for r in approver.role_names):
            raise Conflict(
                "TRT-8: a treatment approval is decided by a risk owner, a risk "
                "stakeholder or the CISO. " + approver.full_name
                + " holds none of those roles.",
                detail={"rule": "TRT-8", "allowed": list(APPROVER_ROLES)},
            )
        # Refused here, not only at the decision, so a request is never parked
        # with someone who can never decide it.
        if approver.id == self.actor_id and not profile.relaxed("SEP-4"):
            raise Conflict(
                "SEP-4: the requester cannot approve their own request. Assign it to "
                "someone else.",
                detail={"rule": "SEP-4"},
            )
        if approver.id == treatment.treatment_owner_id and not profile.relaxed("SEP-2"):
            raise Conflict(
                "SEP-2: the treatment owner cannot decide approvals on their own "
                "treatment. Assign it to someone else.",
                detail={"rule": "SEP-2"},
            )

        approval = TreatmentApproval(
            treatment_id=treatment.id,
            approval_type=approval_type,
            requested_by=self.actor_id,
            assigned_to=approver.id,
            proposed_new_date=proposed,
        )
        self.session.add(approval)
        self.session.flush()
        AuditTrail.record(
            self.session,
            actor_id=self.actor_id,
            entity_type="treatment",
            entity_id=treatment.id,
            action="APPROVAL_REQUESTED",
            changed_fields={
                "approval_id": approval.id,
                "approval_type": approval_type,
                "assigned_to": approver.id,
                "proposed_new_date": proposed.isoformat() if proposed else None,
            },
        )
        self.session.commit()
        # Without this the response lists the treatment's approvals as they
        # were before the request, so the caller cannot find the id it needs.
        self.session.refresh(treatment)
        return approval

    def decide_approval(
        self, approval_id: str, decision: str, notes: str | None,
        treatment: Treatment | None = None,
    ) -> TreatmentApproval:
        """Who may decide, and only once.

        The only check used to be that the decider was not the requester. The
        treatment owner could therefore approve a request assigned to the risk
        owner, which satisfies the approval gate on their own work and can
        extend their own deadline. A decision could also be overwritten with no
        trace, and an approval id from one treatment could be decided through
        another treatment's URL.

        Being the person the requester named was then enough, whatever roles
        that person held. The decider now holds an approving role as well
        (TRT-8), and records the decision themselves (ROLE-4).
        """
        approval = self.session.get(TreatmentApproval, approval_id)
        if approval is None or (treatment is not None and approval.treatment_id != treatment.id):
            raise NotFound("approval request not found on this treatment")
        if decision not in ("Approved", "Rejected"):
            raise Conflict("decision must be Approved or Rejected")
        if approval.decision not in (None, "", "Pending"):
            raise Conflict(
                "This request was already decided (" + approval.decision + "). "
                "Raise a new request rather than changing a recorded decision."
            )
        if approval.requested_by == self.actor_id and not profile.relaxed("SEP-4"):
            raise Conflict("SEP-4: the requester cannot approve their own request")
        owner = self.session.get(Treatment, approval.treatment_id)
        if (
            owner is not None
            and owner.treatment_owner_id == self.actor_id
            and not profile.relaxed("SEP-2")
        ):
            raise Conflict(
                "SEP-2: the treatment owner cannot decide approvals on their own treatment"
            )
        if not any(r in APPROVER_ROLES for r in self.actor_roles):
            raise Forbidden(
                "TRT-8: a treatment approval is decided by a risk owner, a risk "
                "stakeholder or the CISO. Ask the assigned approver to record the decision.",
                detail={"rule": "TRT-8", "allowed": list(APPROVER_ROLES)},
            )
        senior = any(r in SENIOR_APPROVER_ROLES for r in self.actor_roles)
        if approval.assigned_to and approval.assigned_to != self.actor_id and not senior:
            raise Conflict("This request is assigned to someone else to decide")
        if not approval.assigned_to and not (senior or "Risk_Owner" in self.actor_roles):
            raise Conflict("An unassigned request is decided by a Risk Owner, CISO or Admin")
        # PERM-7: a decision left pending when the treatment completed or was
        # cancelled does not change it afterwards.
        if owner is not None:
            self.require_open(owner)
        approval.decision = decision
        approval.decision_by = self.actor_id
        approval.decision_at = utcnow()
        approval.decision_notes = notes

        # TRT-8: a date extension moves the target date and does nothing else,
        # and no other kind of approval moves it.
        if (
            decision == "Approved"
            and approval.approval_type == DATE_EXTENSION
            and approval.proposed_new_date
            and owner is not None
        ):
            owner.target_date = approval.proposed_new_date
        AuditTrail.record(
            self.session,
            actor_id=self.actor_id,
            entity_type="treatment",
            entity_id=approval.treatment_id,
            action="APPROVAL_DECIDED",
            changed_fields={
                "approval_id": approval.id,
                "approval_type": approval.approval_type,
                "decision": decision,
                "proposed_new_date": (
                    approval.proposed_new_date.isoformat() if approval.proposed_new_date else None
                ),
            },
        )
        self.session.commit()
        return approval

    def detail(self, treatment: Treatment) -> dict[str, Any]:
        return {
            **summarise_treatment(treatment),
            "description": treatment.description,
            "grc_eng_validated_by": treatment.grc_eng_validated_by,
            "grc_eng_validation_notes": treatment.grc_eng_validation_notes,
            "evidence_ref": treatment.evidence_ref,
            "loe_implementation_hours": treatment.loe_implementation_hours,
            "loe_operational_hours_pa": treatment.loe_operational_hours_pa,
            "cost_implementation": (
                float(treatment.cost_implementation)
                if treatment.cost_implementation is not None
                else None
            ),
            "cost_operational_pa": (
                float(treatment.cost_operational_pa)
                if treatment.cost_operational_pa is not None
                else None
            ),
            "checkins": [
                {
                    "id": c.id,
                    "status": c.status,
                    "notes": c.notes,
                    "blockers": c.blockers,
                    "submitted_by": c.submitted_by,
                    "created_at": c.created_at,
                }
                for c in treatment.checkins
            ],
            "approvals": [
                {
                    "id": a.id,
                    "approval_type": a.approval_type,
                    "requested_by": a.requested_by,
                    "assigned_to": a.assigned_to,
                    "proposed_new_date": a.proposed_new_date,
                    "decision": a.decision,
                    "decision_by": a.decision_by,
                    "decision_at": a.decision_at,
                    "decision_notes": a.decision_notes,
                }
                for a in treatment.approvals
            ],
            "linked_risks": self._linked_risks(treatment),
            "gates": self.gate_report(treatment),
            # So the interface can disable what the API would refuse (TRT-6, TRT-7).
            "can_edit": self.can_edit(),
            "can_report": self.can_report(treatment),
            "plan_frozen": treatment.lifecycle_state != "Proposed",
        }

    def _linked_risks(self, treatment: Treatment) -> list[dict[str, Any]]:
        from app.modules.risk.models import Risk, RiskTreatmentLink

        links = (
            self.session.query(RiskTreatmentLink)
            .filter(RiskTreatmentLink.treatment_id == treatment.id)
            .all()
        )
        if not links:
            return []
        risks = self.session.query(Risk).filter(Risk.id.in_([l.risk_id for l in links])).all()
        return [
            {
                "id": r.id,
                "reference": r.reference,
                "title": r.title,
                "reported_rating": r.reported_rating,
                "lifecycle_state": r.lifecycle_state,
            }
            for r in risks
        ]


def summarise_treatment(t: Treatment) -> dict[str, Any]:
    overdue = bool(
        t.target_date and t.target_date < date.today() and t.lifecycle_state != "Complete"
    )
    return {
        "id": t.id,
        "reference": t.reference,
        "title": t.title,
        "treatment_type": t.treatment_type,
        "lifecycle_state": t.lifecycle_state,
        "grc_eng_validated": t.grc_eng_validated,
        "owner_committed": t.owner_committed,
        "readout_ready": t.readout_ready,
        "treatment_owner_id": t.treatment_owner_id,
        "target_date": t.target_date,
        "completed_at": t.completed_at,
        "overdue": overdue,
        "loe": t.loe,
        "expected_impact_delta": t.expected_impact_delta,
        "expected_likelihood_delta": t.expected_likelihood_delta,
        "check_in_frequency": t.check_in_frequency,
        "last_checkin_at": t.last_checkin_at,
        "next_checkin_due": t.next_checkin_due,
        "checkin_count": len(t.checkins),
        "created_at": t.created_at,
        "updated_at": t.updated_at,
    }
