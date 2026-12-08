"""Scheduled governance jobs.

These implement the time-based invariants, the ones that cannot be enforced
per-transaction because nothing happens at the moment they become true. An
acceptance does not expire because someone saved a record; it expires because a
date passed.

RINV-11  expired acceptances escalate; no silent expiry
CINV-10  expired control effectiveness auto-downgrades to CE-Unvalidated
PE-4     exceptions within 30 days of expiry notify the owner
PE-5     exceptions past expiry are flagged as governance gaps
CINV-5   controls in Failure beyond the escalation window escalate to the CISO
OL-5     three or more controls failing in one family in one quarter is systemic
TM-20.2  an unaddressed threat above the promotion threshold promotes itself
PINV-3/7 policy re-alignment and re-mapping windows are tracked to breach
"""

from __future__ import annotations

import logging
from datetime import date, datetime, timedelta, timezone
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.governance import governance
from app.engine import AuditTrail, cascades
from app.engine.scoring import ScoringEngine
from app.modules.control.models import ControlDeployment, ControlObjective
from app.core.errors import Conflict, DomainError
from app.modules.policy.models import PolicyException
from app.modules.policy.service import ExceptionService
from app.modules.risk.models import Risk, RiskControlLink

logger = logging.getLogger("grc.jobs")

# OL-5: controls failing in one family in one quarter before it is systemic.
SYSTEMIC_FAILURE_THRESHOLD = 3


def expire_control_effectiveness(session: Session, actor_id: str | None = None) -> list[str]:
    """CINV-10. No manual override exists, by design."""
    downgraded: list[str] = []
    deployments = session.execute(select(ControlDeployment)).scalars().all()
    for dep in deployments:
        if dep.ce_rating == "CE-Unvalidated":
            continue
        if dep.deployment_status not in ("Active", "Degraded"):
            continue
        if not ScoringEngine.ce_expired(dep.ce_assessed_at, dep.test_frequency):
            continue
        previous = dep.ce_rating
        dep.ce_rating = "CE-Unvalidated"
        dep.ce_notes = (
            "Auto-downgraded from " + previous + " on " + date.today().isoformat()
            + ": evidence expired per the "
            + dep.test_frequency
            + " cadence (CINV-10)."
        )
        AuditTrail.record(
            session,
            actor_id=None,
            entity_type="control_deployment",
            entity_id=dep.id,
            action="CE_EXPIRED",
            changed_fields={"from": previous, "to": "CE-Unvalidated", "invariant": "CINV-10"},
        )
        cascades.emit("deployment.degraded", session, "control_deployment", dep.id, actor_id)
        downgraded.append(dep.reference)
    return downgraded


def escalate_expired_acceptances(session: Session, actor_id: str | None = None) -> list[str]:
    """RINV-11."""
    escalated: list[str] = []
    risks = (
        session.execute(
            select(Risk)
            .where(Risk.treatment_strategy == "Accept")
            .where(Risk.lifecycle_state != "Closed")
        )
        .scalars()
        .all()
    )
    for risk in risks:
        if risk.acceptance_expiry_date is None:
            continue
        if risk.acceptance_expiry_date >= date.today():
            continue
        # Once per expiry. This used to skip any risk already carrying the
        # escalation flag, which a failing control also sets, so an acceptance
        # that lapsed on a risk flagged for another reason was never recorded.
        if AuditTrail.recorded(
            session, entity_type="risk", entity_id=risk.id, action="ACCEPTANCE_EXPIRED",
            where={"expiry": risk.acceptance_expiry_date.isoformat()},
        ):
            continue
        risk.escalation_flag = True
        risk.sla_status = "Breached"
        risk.escalation_reason = (
            "Acceptance expired on "
            + risk.acceptance_expiry_date.isoformat()
            + ". Escalation path: Risk Owner, then Risk Stakeholder, then CISO (RINV-11)."
        )
        risk.acceptance_reassessment_count += 1
        risk.residual_score_locked = True
        for recipient in {risk.risk_owner_id, risk.risk_stakeholder_id, risk.risk_analyst_id}:
            AuditTrail.notify(
                session,
                recipient_id=recipient,
                entity_type="risk",
                entity_id=risk.id,
                event_type="acceptance_expired",
                title="Acceptance expired on " + risk.reference,
                body="The risk is now above appetite and requires re-assessment.",
            )
        AuditTrail.record(
            session,
            actor_id=None,
            entity_type="risk",
            entity_id=risk.id,
            action="ACCEPTANCE_EXPIRED",
            changed_fields={
                "expiry": risk.acceptance_expiry_date.isoformat(),
                "invariant": "RINV-11",
            },
        )
        escalated.append(risk.reference)
    return escalated


def expire_policy_exceptions(session: Session, actor_id: str | None = None) -> dict[str, list[str]]:
    """PE-4 and PE-5."""
    expired: list[str] = []
    notified: list[str] = []
    exceptions = (
        session.execute(
            select(PolicyException).where(PolicyException.lifecycle_state == "Approved")
        )
        .scalars()
        .all()
    )
    for exc in exceptions:
        days = exc.days_to_expiry
        if days < 0:
            # Through the state machine, as the platform (PE-7): the state used
            # to be written directly, which skipped the invariants and left no
            # transition in the audit trail.
            AuditTrail.record(
                session,
                actor_id=None,
                entity_type="policy_exception",
                entity_id=exc.id,
                action="EXCEPTION_EXPIRED",
                changed_fields={"expiry": exc.expiry_date.isoformat(), "invariant": "PE-5"},
            )
            ExceptionService(session, None, ()).transition(exc, "Expired", system=True)
            expired.append(exc.reference)
        elif days <= governance.exception_expiry_warning_days:
            # PE-4 names the Policy_Owner and the requestor. Only the requestor
            # was told, so the person accountable for the policy learned of an
            # expiring deviation from it only once it had lapsed.
            owner = exc.policy.policy_owner_id if exc.policy else None
            for recipient in dict.fromkeys(r for r in (exc.requested_by, owner) if r):
                AuditTrail.notify_once(
                    session,
                    within_hours=24 * 7,
                    recipient_id=recipient,
                    entity_type="policy_exception",
                    entity_id=exc.id,
                    event_type="exception_expiring",
                    title=exc.reference + " expires in " + str(days) + " days",
                    body="Renew or allow it to lapse. An unrenewed expiry is a governance gap.",
                )
            notified.append(exc.reference)
    return {"expired": expired, "notified": notified}


def escalate_prolonged_control_failures(
    session: Session, actor_id: str | None = None
) -> list[str]:
    """CINV-5 cascade step 4: failure persisting beyond 15 business days."""
    escalated: list[str] = []
    cutoff = date.today() - timedelta(days=governance.control_failure_escalation_days)
    objectives = (
        session.execute(
            select(ControlObjective).where(ControlObjective.lifecycle_state == "Failure")
        )
        .scalars()
        .all()
    )
    for obj in objectives:
        if obj.failure_declared_at is None:
            continue
        if obj.failure_declared_at.date() > cutoff:
            continue
        if obj.remediation_plan:
            continue
        if AuditTrail.recorded(
            session, entity_type="control_objective", entity_id=obj.id,
            action="FAILURE_ESCALATED", since=obj.failure_declared_at,
        ):
            continue
        links = (
            session.execute(
                select(RiskControlLink).where(RiskControlLink.objective_id == obj.id)
            )
            .scalars()
            .all()
        )
        risk_ids = [link.risk_id for link in links]
        risks = (
            session.execute(select(Risk).where(Risk.id.in_(risk_ids))).scalars().all()
            if risk_ids
            else []
        )
        for risk in risks:
            risk.escalation_flag = True
            risk.escalation_reason = (
                "Linked control " + obj.reference + " has been in Failure for more than "
                + str(governance.control_failure_escalation_days)
                + " days with no remediation plan (CINV-5)."
            )
        AuditTrail.record(
            session,
            actor_id=None,
            entity_type="control_objective",
            entity_id=obj.id,
            action="FAILURE_ESCALATED",
            changed_fields={"invariant": "CINV-5", "linked_risks": len(risks)},
        )
        escalated.append(obj.reference)
    return escalated


def refresh_risk_sla(session: Session, actor_id: str | None = None) -> list[str]:
    """Review cadence tracking for risks in monitoring."""
    breached: list[str] = []
    risks = (
        session.execute(select(Risk).where(Risk.lifecycle_state == "Monitoring"))
        .scalars()
        .all()
    )
    for risk in risks:
        if risk.next_review_date is None:
            risk.next_review_date = ScoringEngine.next_review_date(risk.reported_rating)
            continue
        days_over = (date.today() - risk.next_review_date).days
        lapsed = (
            risk.treatment_strategy == "Accept"
            and risk.acceptance_expiry_date is not None
            and risk.acceptance_expiry_date < date.today()
        )
        if lapsed:
            # A lapsed acceptance is a breach whatever the review date says.
            # This job runs after the expiry job and used to reset it.
            risk.sla_status = "Breached"
        elif days_over > 0:
            risk.sla_status = "Breached"
            breached.append(risk.reference)
        elif days_over > -7:
            risk.sla_status = "At_Risk"
        else:
            risk.sla_status = "On_Track"
    return breached


def escalate_systemic_control_failures(
    session: Session, actor_id: str | None = None
) -> list[dict[str, Any]]:
    """OL-5. Three or more controls in Failure within one family in one quarter.

    A single control failing is an operational event. Three failing in the same
    family in the same quarter is a design problem with the family, and it is
    the pattern that no per-control check can see.
    """
    quarter_start = date.today() - timedelta(days=90)
    failing = (
        session.execute(
            select(ControlObjective).where(ControlObjective.lifecycle_state == "Failure")
        )
        .scalars()
        .all()
    )

    by_family: dict[str, list[ControlObjective]] = {}
    for obj in failing:
        declared = obj.failure_declared_at
        if declared is not None and declared.date() < quarter_start:
            continue
        by_family.setdefault(obj.family, []).append(obj)

    systemic: list[dict[str, Any]] = []
    for family, objectives in by_family.items():
        if len(objectives) < SYSTEMIC_FAILURE_THRESHOLD:
            continue
        references = sorted(o.reference for o in objectives)
        if AuditTrail.recorded(
            session, entity_type="control_family", entity_id=None,
            action="SYSTEMIC_FAILURE_ESCALATED",
            since=datetime.now(timezone.utc) - timedelta(days=1),
            where={"family": family, "controls": references},
        ):
            continue
        AuditTrail.record(
            session,
            actor_id=None,
            entity_type="control_family",
            entity_id=None,
            action="SYSTEMIC_FAILURE_ESCALATED",
            changed_fields={
                "family": family,
                "controls": references,
                "rule": "OL-5",
                "window_days": 90,
            },
        )
        # Every risk relying on any of them inherits the systemic flag.
        links = (
            session.execute(
                select(RiskControlLink).where(
                    RiskControlLink.objective_id.in_([o.id for o in objectives])
                )
            )
            .scalars()
            .all()
        )
        risk_ids = {link.risk_id for link in links}
        if risk_ids:
            for risk in (
                session.execute(select(Risk).where(Risk.id.in_(risk_ids))).scalars().all()
            ):
                risk.escalation_flag = True
                risk.escalation_reason = (
                    str(len(objectives)) + " controls in the " + family
                    + " family are in Failure this quarter ("
                    + ", ".join(references)
                    + "). Escalated as a systemic control weakness (OL-5)."
                )
        systemic.append(
            {"family": family, "controls": references, "linked_risks": len(risk_ids)}
        )
    return systemic


def promote_stale_threat_scenarios(
    session: Session, actor_id: str | None = None
) -> list[str]:
    """codified-rules section 20.2 / 20.1.

    A scenario at or above the promotion threshold that has sat unaddressed
    beyond the configured window promotes itself into the register. Local
    acceptance is not available to it (TINV-3), so leaving it Identified
    indefinitely is the one outcome the framework does not permit.
    """
    from app.modules.threat.models import SEVERITY_ORDER, ThreatModel, ThreatScenario
    from app.modules.threat.service import ThreatModelService

    cutoff = date.today() - timedelta(days=governance.threat_auto_promotion_days)
    promoted: list[str] = []

    scenarios = (
        session.execute(
            select(ThreatScenario).where(ThreatScenario.status == "Identified")
        )
        .scalars()
        .all()
    )
    for scenario in scenarios:
        if SEVERITY_ORDER.get(scenario.inherent_severity, 0) < (
            governance.minimum_promotable_severity_rank
        ):
            continue
        # The clock starts when the scenario was raised, or when it re-opened.
        started = (scenario.reopened_at or scenario.created_at).date()
        if started > cutoff:
            continue
        if scenario.carried_by_register:
            continue

        model = session.get(ThreatModel, scenario.threat_model_id)
        if model is None:
            continue

        # section 20.1: the system owner owns a promoted threat by default.
        service = ThreatModelService(session, actor_id, ("Admin",))
        try:
            # No owner or analyst is passed. The service defaults to the
            # system owner only if they hold Risk_Owner; naming them here
            # regardless made RINV-15 refuse most promotions, and the refusal
            # was swallowed along with every earlier job's work.
            risk = service.promote_to_risk(scenario, {"tier": "Tier_3"}, system=True)
        except DomainError as exc:
            session.rollback()
            logger.warning("auto-promotion of %s refused: %s", scenario.reference, exc.message)
            continue

        AuditTrail.record(
            session,
            actor_id=None,
            entity_type="threat_scenario",
            entity_id=scenario.id,
            action="AUTO_PROMOTED",
            changed_fields={
                "risk": risk.reference,
                "severity": scenario.inherent_severity,
                "unaddressed_days": governance.threat_auto_promotion_days,
                "rule": "codified-rules 20.2",
            },
        )
        promoted.append(scenario.reference + " -> " + risk.reference)
    return promoted


def track_policy_realignment(session: Session, actor_id: str | None = None) -> list[str]:
    """PINV-3 and PINV-7. The windows were being set and never checked.

    An alignment obligation with a due date that nothing watches is a note, not
    an SLA.
    """
    from app.modules.policy.models import Policy, PolicyControlLink

    breached: list[str] = []
    overdue = (
        session.execute(
            select(PolicyControlLink)
            .where(PolicyControlLink.realignment_required.is_(True))
            .where(PolicyControlLink.realignment_due < date.today())
        )
        .scalars()
        .all()
    )
    for link in overdue:
        policy = session.get(Policy, link.policy_id)
        objective = session.get(ControlObjective, link.objective_id)
        if policy is None or objective is None:
            continue
        if AuditTrail.recorded(
            session, entity_type="policy", entity_id=policy.id, action="REALIGNMENT_OVERDUE",
            since=datetime.now(timezone.utc) - timedelta(days=7),
            where={"objective": objective.reference, "due": link.realignment_due.isoformat()},
        ):
            continue
        AuditTrail.notify_once(
            session,
            within_hours=24 * 7,
            recipient_id=objective.control_owner_id,
            entity_type="control_objective",
            entity_id=objective.id,
            event_type="realignment_overdue",
            title="Alignment confirmation overdue on " + objective.reference,
            body=(
                "Policy " + policy.reference + " required alignment confirmation by "
                + link.realignment_due.isoformat()
                + ". Unconfirmed alignment is a governance gap (PINV-7)."
            ),
        )
        AuditTrail.record(
            session,
            actor_id=None,
            entity_type="policy",
            entity_id=policy.id,
            action="REALIGNMENT_OVERDUE",
            changed_fields={
                "objective": objective.reference,
                "due": link.realignment_due.isoformat(),
                "rule": "PINV-7",
            },
        )
        breached.append(policy.reference + " / " + objective.reference)
    return breached


def _escalate_reviews(session: Session, actor_id: str | None) -> list[str]:
    from app.modules.review.service import escalate_overdue_reviews

    return escalate_overdue_reviews(session, actor_id)


def _sweep_automatic_steps(session: Session, actor_id: str | None) -> list[str]:
    from app.core.service import sweep_automatic_steps

    return sweep_automatic_steps(session, actor_id)


# In order. Expiry runs before the SLA refresh, which reads what it sets.
JOBS: tuple[tuple[str, Any], ...] = (
    ("ce_expired", expire_control_effectiveness),
    ("acceptances_escalated", escalate_expired_acceptances),
    ("exceptions", expire_policy_exceptions),
    ("control_failures_escalated", escalate_prolonged_control_failures),
    ("systemic_failures", escalate_systemic_control_failures),
    ("threats_auto_promoted", promote_stale_threat_scenarios),
    ("realignment_overdue", track_policy_realignment),
    ("sla_breached", refresh_risk_sla),
    ("control_reviews_escalated", _escalate_reviews),
    ("automatic_steps", _sweep_automatic_steps),
)

# One run at a time, across every process that might start one: the scheduler,
# a second scheduler somebody started by mistake, and the button in the UI.
_RUN_LOCK = 0x5347_4A4F  # "SGJO"


def run_all(session: Session, actor_id: str | None = None, wait: bool = False) -> dict[str, Any]:
    """Run every job, each in its own transaction.

    They used to share one transaction committed at the end, and one job
    caught its own errors by rolling the session back. So a single refused
    auto-promotion discarded every earlier job's work in the run, while the
    response still listed that work as done. Now a job that fails is rolled
    back alone, logged, and named under `failed`.
    """
    # The lock lives on a connection of its own, held for the whole run. It is
    # a session-level lock, and the working session hands its connection back
    # to the pool at every commit: taken there, the lock could end up held by
    # an idle pooled connection that the unlock never reached, after which no
    # run could start.
    from app.core.db import engine

    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as guard:
        # The scheduler skips its turn if a run is in progress. A person who
        # asked for a run waits for the one in progress to finish, then gets
        # their own: "try again" is a poor answer to somebody who pressed a button.
        if wait:
            guard.execute(text("SET lock_timeout = '60s'"))
            try:
                guard.execute(text("SELECT pg_advisory_lock(:k)"), {"k": _RUN_LOCK})
            except Exception as exc:
                raise Conflict(
                    "the scheduled jobs have been running for over a minute; try again shortly"
                ) from exc
        elif not guard.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": _RUN_LOCK}).scalar():
            raise Conflict("the scheduled jobs are already running; try again when they finish")

        result: dict[str, Any] = {}
        failed: dict[str, str] = {}
        try:
            for name, job in JOBS:
                try:
                    result[name] = job(session, actor_id)
                    session.commit()
                except Exception as exc:  # one job's failure is not the next job's
                    session.rollback()
                    logger.exception("scheduled job %s failed", name)
                    result[name] = None
                    failed[name] = type(exc).__name__ + ": " + str(getattr(exc, "message", exc))[:300]
        finally:
            guard.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _RUN_LOCK})
    result["failed"] = failed
    return result


def main() -> None:
    """`python -m app.modules.jobs [--every MINUTES]`: the scheduler.

    Nothing used to schedule these. They ran when somebody pressed the button,
    so an acceptance could sit expired, and RINV-11 would then refuse every
    write to that risk, until somebody did.
    """
    import argparse
    import time

    from app.core.db import SessionLocal

    # Standing alone, nothing has registered the models, the invariants or the
    # cascade handlers. Importing the application does, exactly as the API has
    # them, without starting a server or touching the schema.
    import app.main  # noqa: F401

    parser = argparse.ArgumentParser(description="Run the scheduled governance jobs.")
    parser.add_argument("--every", type=float, default=0,
                        help="repeat every N minutes; omit to run once and exit")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
    while True:
        try:
            with SessionLocal() as session:
                outcome = run_all(session)
            done = {k: (len(v) if isinstance(v, (list, dict)) else v) for k, v in outcome.items() if k != "failed"}
            logger.info("jobs ran: %s%s", done, " FAILED: " + str(outcome["failed"]) if outcome["failed"] else "")
        except Conflict as exc:
            logger.info("skipped: %s", exc.message)
        except Exception:
            logger.exception("scheduled run could not start; will try again")
        if not args.every:
            return
        time.sleep(args.every * 60)


if __name__ == "__main__":
    main()
