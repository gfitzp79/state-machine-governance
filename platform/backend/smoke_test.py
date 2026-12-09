"""End-to-end smoke test.

Runs against a live API. Walks the behaviour the platform exists to demonstrate:
gates that refuse, invariants that refuse, and a cascade that crosses three
lifecycles in one transaction.

    docker compose down -v && docker compose up -d
    docker compose exec api python smoke_test.py

It mutates state deliberately (failing a control test is the point), so it must
run against a freshly seeded database. It refuses to start otherwise.
"""

from __future__ import annotations

import json
import secrets
import sys
from datetime import date, timedelta
import urllib.error
import urllib.request

BASE = "http://localhost:8000/api"
PASSWORD = "changeme123"


def new_password():
    """A random password for an account this run creates. Nothing about these
    accounts needs to be known in advance, so nothing is written down."""
    return secrets.token_urlsafe(12)


def days_from_now(days):
    """A date relative to today. These used to be literals such as 2026-11-01,
    and the suite began failing the day that date passed: the platform refused
    an acceptance that had already expired (RINV-11), which is the platform
    being right and the test being a calendar."""
    return (date.today() + timedelta(days=days)).isoformat()


# Inside every window the shipped config sets: 180 days for a Moderate
# acceptance, 365 for a threat acceptance and for a policy exception.
IN_30_DAYS = days_from_now(30)
IN_90_DAYS = days_from_now(90)

PASSED: list[str] = []
FAILED: list[str] = []


def call(method, path, body=None, token=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req) as res:
            return res.status, json.loads(res.read() or b"{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        try:
            return exc.code, json.loads(raw or b"{}")
        except json.JSONDecodeError:
            return exc.code, {"raw": raw.decode(errors="replace")}


def login(email):
    status, body = call("POST", "/auth/login", {"email": email, "password": PASSWORD})
    assert status == 200, (email, status, body)
    return body["token"]


def sql(statement, **params):
    """Put a record into a state directly, for a test that is about what
    happens next rather than about how it got there. The business-scenario
    harness is where records reach their states the long way round."""
    from sqlalchemy import text

    from app.core.db import SessionLocal

    with SessionLocal() as session:
        session.execute(text(statement), params)
        session.commit()


def check(name, condition, detail=""):
    if condition:
        PASSED.append(name)
        print("  PASS  " + name)
    else:
        FAILED.append(name + (" :: " + str(detail) if detail else ""))
        print("  FAIL  " + name + ("  ->  " + str(detail) if detail else ""))


def section(title):
    print("\n" + title)
    print("-" * len(title))


def find(rows, reference):
    return next(r for r in rows if r["reference"] == reference)



_USERS_CACHE: dict = {}


def find_user(owner_id: bool = False, ciso_id: bool = False) -> str:
    """Ids of seed users the regression checks need, looked up once."""
    if not _USERS_CACHE:
        token = login("ciso@example.com")
        _, users = call("GET", "/users", token=token)
        for u in users:
            _USERS_CACHE[u["email"]] = u["id"]
    if owner_id:
        return _USERS_CACHE["owner@example.com"]
    return _USERS_CACHE["ciso@example.com"]

def main() -> int:
    analyst = login("analyst@example.com")
    ciso = login("ciso@example.com")
    control_owner = login("control@example.com")
    # Changing a control record, assessing CE and recording tests belong to
    # the Control Analyst (PERM-1). The owner runs the control.
    control_analyst = login("controlanalyst@example.com")
    appsec = login("appsec@example.com")
    grc = login("grc@example.com")
    # Policies are written by the Policy Owner (PERM-1). The CISO approves them
    # and, on purpose, does not edit them.
    policy_editor = login("policy@example.com")

    section("Seed integrity")
    _, risks = call("GET", "/risks", token=analyst)
    if len(risks) != 5:
        print("")
        print("This test mutates state (it fails a control test and promotes a threat")
        print("scenario), so it needs a pristine seeded database.")
        print("Reset first:  docker compose down -v && docker compose up -d")
        print("")
        return 2
    check("5 risks seeded", len(risks) == 5, len(risks))
    _, controls = call("GET", "/controls", token=analyst)
    check("5 control objectives seeded", len(controls) == 5, len(controls))
    _, models = call("GET", "/threat-models", token=analyst)
    check("1 threat model seeded", len(models) == 1, len(models))

    risk1 = find(risks, "RISK-001")
    risk2 = find(risks, "RISK-002")
    risk3 = find(risks, "RISK-003")
    risk4 = find(risks, "RISK-004")
    risk5 = find(risks, "RISK-005")

    section("RINV-1: residual is locked until the gate releases it")
    status, body = call(
        "POST",
        "/risks/" + risk2["id"] + "/score/residual",
        {"residual_impact": 2, "residual_likelihood": 1},
        analyst,
    )
    check("residual write refused while locked", status == 409, (status, body.get("code")))
    check(
        "refusal names RINV-1",
        "RINV-1" in str(body.get("message", "")),
        body.get("message"),
    )
    check(
        "refusal returns the five conditions",
        isinstance(body.get("detail"), dict) and len(body["detail"]) == 5,
        body.get("detail"),
    )

    section("RINV-5: a Critical risk cannot be accepted")
    status, body = call(
        "POST",
        "/risks/" + risk3["id"] + "/treatment-decision",
        {
            "treatment_strategy": "Accept",
            "acceptance_expiry_date": IN_90_DAYS,
            "acceptance_rationale": "business has decided to carry this",
        },
        analyst,
    )
    check("accept refused on Critical", status == 409, (status, body.get("code")))
    check("refusal names RINV-5", "RINV-5" in str(body.get("message", "")), body.get("message"))

    section("RINV-4: acceptance windows are capped by rating")
    status, body = call(
        "POST",
        "/risks/" + risk3["id"] + "/treatment-decision",
        {"treatment_strategy": "Mitigate", "control_framework_mapping": "ISO 27001 A.8.24"},
        analyst,
    )
    check("mitigate accepted on Critical", status == 200, (status, body.get("message")))

    section("Acceptance requires approval at the configured seniority")
    _, all_users = call("GET", "/users", token=ciso)
    vp = next(u for u in all_users if u["seniority"] == "VP")
    manager = next(u for u in all_users if u["seniority"] == "Manager")

    section("DEC-1: the treatment decision is made in the Treatment phase")
    # RISK-002 is past its readout. The decision used to be writable in any
    # phase, which let "all treatments complete" be passed by switching
    # Mitigate to Transfer while the treatment was still running.
    _, before_switch = call("GET", "/risks/" + risk2["id"] + "/gates", token=analyst)
    status, body = call(
        "POST", "/risks/" + risk2["id"] + "/treatment-decision",
        {"treatment_strategy": "Transfer", "transfer_description": "insured"}, analyst,
    )
    check("switching strategy after the readout is refused", status == 409, status)
    check("the refusal names DEC-1 and the way back",
          "DEC-1" in str(body.get("message")) and "GATE_TREATMENT_REVISED" in str(body.get("message")),
          body.get("message"))
    status, body = call("POST", "/risks/" + risk2["id"] + "/transition", {"target": "Treatment"}, analyst)
    check("sending the risk back needs a reason", status == 409, (status, body.get("message")))
    status, body = call(
        "POST", "/risks/" + risk2["id"] + "/transition",
        {"target": "Treatment", "reason": "The owner wants to accept rather than finish TRT-002."}, analyst,
    )
    check("with a reason, the risk returns to Treatment", status == 200, (status, body.get("message")))
    _, revised = call("GET", "/risks/" + risk2["id"], token=analyst)
    check("the readout confirmation is withdrawn", revised.get("readout_confirmed") is False,
          revised.get("readout_confirmed"))
    check("the residual is locked again", revised.get("residual_score_locked") is True)

    # RISK-002 is Moderate, which the shipped config requires a VP or above to accept.
    # The approver records the acceptance themselves: the analyst is a Manager.
    status, body = call(
        "POST",
        "/risks/" + risk2["id"] + "/treatment-decision",
        {
            "treatment_strategy": "Accept",
            "acceptance_expiry_date": IN_30_DAYS,
            "acceptance_rationale": "compensating detection in place pending TRT-002",
        },
        analyst,
    )
    check("an analyst below VP cannot record the acceptance", status == 409, status)
    check(
        "the refusal names the required seniority",
        "VP" in str(body.get("message", "")),
        body.get("message"),
    )
    check(
        "the refusal names the actual seniority",
        "Manager" in str(body.get("message", "")),
        body.get("message"),
    )

    # The approver used to be a field in the analyst's request, and the seniority
    # check ran against the named person, so a risk could be accepted "by" a VP
    # who never saw it.
    status, body = call(
        "POST",
        "/risks/" + risk2["id"] + "/treatment-decision",
        {
            "treatment_strategy": "Accept",
            "acceptance_expiry_date": IN_30_DAYS,
            "acceptance_rationale": "compensating detection in place pending TRT-002",
            "acceptance_approved_by": vp["id"],
        },
        analyst,
    )
    check("naming a VP as approver does not make the VP approve", status == 409, status)
    check(
        "the refusal says the approver records it",
        "recorded by the person approving" in str(body.get("message", "")),
        body.get("message"),
    )

    section("A time-bound acceptance commits and is audited")
    vp_token = login(vp["email"])
    status, body = call(
        "POST",
        "/risks/" + risk2["id"] + "/treatment-decision",
        {
            "treatment_strategy": "Accept",
            "acceptance_expiry_date": IN_30_DAYS,
            "acceptance_rationale": "compensating detection in place pending TRT-002",
        },
        vp_token,
    )
    check("a Moderate risk can be accepted by a VP, in person", status == 200, (status, body.get("message")))
    check("the approver on the record is the VP who acted",
          body.get("acceptance_approved_by") == vp["id"], body.get("acceptance_approved_by"))
    check(
        "the expiry is recorded",
        body.get("acceptance_expiry_date") == IN_30_DAYS,
        body.get("acceptance_expiry_date"),
    )
    status, entries = call(
        "GET", "/audit?entity_type=risk&entity_id=" + risk2["id"], token=analyst
    )
    decisions = [e for e in entries if e["action"] == "TREATMENT_DECISION"]
    check("the decision was audited", len(decisions) >= 1, len(decisions))
    check(
        "the date survived the JSONB write",
        any(
            d["changed_fields"].get("acceptance_expiry_date", {}).get("to") == IN_30_DAYS
            for d in decisions
        ),
        decisions[:1],
    )
    # Put it back so the residual-gate checks below read a Mitigate decision.
    call(
        "POST",
        "/risks/" + risk2["id"] + "/treatment-decision",
        {"treatment_strategy": "Mitigate", "control_framework_mapping": "ISO 27001 A.8.15"},
        analyst,
    )
    # And back where the seed had it, for the residual-gate checks below.
    sql("UPDATE risks SET lifecycle_state = 'Evidence_Residual', phase = 6, "
        "readout_confirmed = true, readout_conducted_at = now() WHERE id = :id", id=risk2["id"])

    section("Configured taxonomy is enforced at the service layer")
    status, body = call(
        "POST",
        "/risks",
        {"title": "Taxonomy probe", "tier": "Tier_9", "intake_source": "Assessment"},
        analyst,
    )
    check("an unconfigured tier is refused", status == 409, status)
    check(
        "the refusal names the configuration file",
        "governance.yml" in str(body.get("message", "")),
        body.get("message"),
    )
    status, body = call(
        "POST",
        "/controls",
        {"title": "Taxonomy probe control", "family": "Interpretive_Dance"},
        control_analyst,
    )
    check("an unconfigured control family is refused", status == 409, status)

    section("The configured model is served, and split by audience")
    # Branding is anonymous: the sign-in page needs the organisation name.
    status, public = call("GET", "/config")
    check("public config responds anonymously", status == 200, status)
    check("it carries the organisation name", bool(public.get("organisation", {}).get("name")))
    check(
        "it carries nothing else but whether this is a demo installation, and the ways to sign in",
        set(public.keys()) == {"organisation", "demo", "sign_in"} and public["demo"] is True,
        sorted(public.keys()),
    )
    # The sign-in page must know whether to show a password form and a
    # single sign-on button. Nothing about the provider beyond its label.
    check("the ways to sign in say only whether passwords work and what single sign-on is called",
          public.get("sign_in") == {"password": True, "sso": None}, public.get("sign_in"))

    # The operating model is not public: it describes the separation of duties.
    status, _ = call("GET", "/config/governance")
    check("the governance model is not anonymously readable", status == 403, status)

    status, cfg = call("GET", "/config/governance", token=analyst)
    check("an authenticated caller gets the full model", status == 200, status)
    check("it carries five rating bands", len(cfg.get("rating_bands", [])) == 5)
    check(
        "it carries the configured control families",
        len(cfg.get("controls", {}).get("families", [])) > 0,
    )
    check(
        "Critical is marked unacceptable",
        cfg["acceptance_rules"]["Critical"]["acceptable"] is False,
    )

    section("Machine definitions are not anonymously readable")
    # StateMachine.describe() carries the roles permitted to fire every gate,
    # which is the separation-of-duties design.
    for path in (
        "/engine/machines",
        "/engine/invariants",
        "/engine/cascades",
        "/engine/scoring",
        "/risks/machine",
        "/controls/machines",
        "/policies/machine",
        "/threat-models/machine",
        "/treatments/machine",
        "/roles",
    ):
        status, _ = call("GET", path)
        check("anonymous " + path + " is refused", status == 403, status)
    status, machines = call("GET", "/engine/machines", token=analyst)
    check("authenticated callers still get them", status == 200, status)

    section("RINV-8: scoring is refused before the preconditions gate")
    status, body = call(
        "POST",
        "/risks/" + risk5["id"] + "/score/inherent",
        {"impact": 4, "likelihood": 3, "impact_justification": "x"},
        analyst,
    )
    check("scoring refused at Intake", status == 409, (status, body.get("code")))
    check("refusal names RINV-8", "RINV-8" in str(body.get("message", "")), body.get("message"))

    section("OUT-5: inherent scores freeze once the risk leaves Phase 3")
    status, body = call(
        "POST",
        "/risks/" + risk1["id"] + "/score/inherent",
        {"impact": 1, "likelihood": 1},
        analyst,
    )
    check("re-scoring refused after Phase 3", status == 409, (status, body.get("code")))
    check("refusal names OUT-5", "OUT-5" in str(body.get("message", "")), body.get("message"))

    section("Gate evaluation is reported, not just enforced")
    status, gates = call("GET", "/risks/" + risk2["id"] + "/gates", token=analyst)
    monitoring = next(g for g in gates if g["target"] == "Monitoring")
    failing = [c["id"] for c in monitoring["checks"] if not c["passed"]]
    check("Phase 6 gate is blocked", monitoring["passed"] is False)
    check(
        "gate reports 7 named conditions",
        len(monitoring["checks"]) == 7,
        len(monitoring["checks"]),
    )
    check(
        "blocked conditions are identified by rule",
        "RESIDUAL.1" in failing and "RESIDUAL.2" in failing and "RINV-1" in failing,
        failing,
    )
    status, body = call(
        "POST", "/risks/" + risk2["id"] + "/transition", {"target": "Monitoring"}, analyst
    )
    check("transition refused by the gate", status == 409, status)
    check("refusal is gate_blocked", body.get("code") == "gate_blocked", body.get("code"))

    section("RINV-14: a control only counts where it is deployed")
    # Adding the identity provider to scope should bring its deployment back,
    # and removing it should exclude it again. The round trip is the test:
    # a filter that only ever narrows could be a bug that drops everything.
    _, assets = call("GET", "/assets", token=analyst)
    idp = next(a for a in assets if "Identity" in a["name"])
    status, _ = call("POST", "/risks/" + risk1["id"] + "/assets", {"id": idp["id"]}, analyst)
    check("an asset can be added to scope", status == 200, status)
    _, wide = call("GET", "/risks/" + risk1["id"] + "/ce-resolution", token=analyst)
    check("the newly scoped deployment now counts", len(wide["contributing"]) == 2,
          len(wide["contributing"]))

    status, body = call("POST", "/risks/" + risk1["id"] + "/assets", {"id": idp["id"]}, analyst)
    check("the same asset twice is refused", status == 409, status)

    status, _ = call("DELETE", "/risks/" + risk1["id"] + "/assets/" + idp["id"], token=analyst)
    check("an asset can be removed from scope", status == 200, status)
    _, narrow = call("GET", "/risks/" + risk1["id"] + "/ce-resolution", token=analyst)
    check("removing it excludes the deployment again", len(narrow["contributing"]) == 1,
          len(narrow["contributing"]))

    status, body = call("DELETE", "/risks/" + risk1["id"] + "/assets/" + idp["id"], token=analyst)
    check("removing it twice is refused", status == 404, status)

    section("RINV-15 and siblings: a named owner holds the role")
    _, people = call("GET", "/users", token=analyst)
    person = {u["full_name"]: u for u in people}

    status, filtered = call("GET", "/users?role=Risk_Owner", token=analyst)
    check("the role filter returns only holders",
          status == 200 and filtered and all("Risk_Owner" in u["roles"] for u in filtered),
          [u["full_name"] for u in filtered])
    check("and is narrower than the full list", len(filtered) < len(people),
          str(len(filtered)) + " of " + str(len(people)))

    _, appsec_people = call("GET", "/users?role=AppSec", token=analyst)
    check("the filter matches on a prefix", len(appsec_people) > 0,
          [u["full_name"] for u in appsec_people])

    status, body = call("GET", "/users?role=Not_A_Role", token=analyst)
    # An unknown role returning an empty list would look identical to "nobody
    # holds this", and a typo in a caller would silently empty a dropdown.
    check("an unknown role is refused, not silently empty", status == 409, status)

    status, body = call(
        "PATCH", "/risks/" + risk1["id"],
        {"risk_owner_id": person["Tomas Lindqvist"]["id"]}, analyst,
    )
    check("a GRC Engineer is refused as Risk Owner", status == 422, status)
    check("and RINV-15 is named", body.get("invariant") == "RINV-15", body.get("invariant"))

    status, _ = call(
        "PATCH", "/risks/" + risk1["id"],
        {"risk_owner_id": person["Elena Vasquez"]["id"]}, analyst,
    )
    check("a real Risk_Owner is accepted", status == 200, status)

    status, body = call(
        "PATCH", "/risks/" + risk1["id"],
        {"risk_analyst_id": person["Elena Vasquez"]["id"]}, analyst,
    )
    check("a Risk_Owner is refused as Risk Analyst", status == 422, status)
    call("PATCH", "/risks/" + risk1["id"],
         {"risk_analyst_id": person["Priya Raman"]["id"]}, analyst)

    _, pols = call("GET", "/policies", token=analyst)
    status, body = call(
        "PATCH", "/policies/" + pols[0]["id"],
        {"policy_owner_id": person["Tomas Lindqvist"]["id"]}, policy_editor,
    )
    check("PINV-10 refuses a non Policy_Owner", status == 422,
          (status, body.get("invariant")))

    section("Role enforcement on transitions")
    status, body = call(
        "POST", "/risks/" + risk4["id"] + "/transition", {"target": "Treatment"}, control_owner
    )
    check("control owner cannot advance a risk", status == 403, status)

    section("CE resolution is traceable")
    status, ce = call("GET", "/risks/" + risk1["id"] + "/ce-resolution", token=analyst)
    check("worst-case CE resolved", ce["effective_ce"] == "CE-Medium", ce["effective_ce"])
    check(
        "CE-Medium permits one level of reduction",
        ce["max_likelihood_reduction"] == 1,
        ce["max_likelihood_reduction"],
    )
    # RISK-001 concerns the Payments API. CTL-001 is deployed there and on the
    # Corporate Identity Provider, and only the first one is about this risk.
    check("only the in-scope deployment contributes", len(ce["contributing"]) == 1,
          len(ce["contributing"]))
    check("the scope is declared", ce.get("scope_declared") is True, ce.get("scope_assets"))
    check(
        "RINV-14 names the asset it excluded for",
        any("RINV-14" in str(e.get("reason")) and "Identity Provider" in str(e.get("reason"))
            for e in ce["excluded"]),
        [e.get("reason") for e in ce["excluded"]],
    )

    status, ce4 = call("GET", "/risks/" + risk4["id"] + "/ce-resolution", token=analyst)
    check(
        "a non-Operating control is excluded",
        ce4["effective_ce"] == "CE-Unvalidated" and len(ce4["excluded"]) >= 1,
        ce4,
    )
    check(
        "exclusion names the rule",
        "CE-5" in str(ce4["excluded"][0]["reason"]),
        ce4["excluded"][0]["reason"],
    )

    section("RINV-3 / SEP-3: a control owner cannot own a risk scored by their control")
    _, ctl2 = call("GET", "/controls", token=analyst)
    ctl_encryption = find(ctl2, "CTL-002")
    status, body = call(
        "POST",
        "/risks/" + risk1["id"] + "/controls",
        {"id": ctl_encryption["id"]},
        analyst,
    )
    check("unrelated control links cleanly", status == 200, (status, body.get("message")))

    section("CINV-1: a CE rating above Unvalidated requires evidence")
    status, detail = call("GET", "/controls/" + find(controls, "CTL-001")["id"], token=analyst)
    dep2 = next(
        d
        for a in detail["activities"]
        for d in a["deployments"]
        if d["reference"] == "DEP-002"
    )
    status, body = call(
        "POST",
        "/controls/deployments/" + dep2["id"] + "/ce",
        {"ce_rating": "CE-High", "ce_evidence_ref": ""},
        control_analyst,
    )
    check("CE without evidence refused", status == 409, status)
    check("refusal names CINV-1", "CINV-1" in str(body.get("message", "")), body.get("message"))

    section("THE CASCADE: one failing control test crosses three lifecycles")
    _, before_risk = call("GET", "/risks/" + risk1["id"], token=analyst)
    _, before_model = call("GET", "/threat-models/" + models[0]["id"], token=analyst)
    thr1_before = next(s for s in before_model["scenarios"] if s["reference"] == "THR-001")
    check("RISK-001 residual is unlocked before", before_risk["residual_score_locked"] is False)
    check(
        "RISK-001 reports its validated residual",
        before_risk["reported_score"] == 15,
        before_risk["reported_score"],
    )
    check("THR-001 is mitigated before", thr1_before["status"] == "Mitigated")
    check("TM-001 is Active before", before_model["lifecycle_state"] == "Active")
    check("TM-001 is fully signed off before", before_model["fully_signed_off"] is True)

    status, body = call(
        "POST",
        "/controls/deployments/" + dep2["id"] + "/tests",
        {
            "result": "Fail",
            "evidence_ref": "Q4 test: 3 privileged roles found without MFA enforcement.",
            "notes": "Conditional access policy scope regression.",
        },
        control_analyst,
    )
    check("failing test recorded", status == 201, (status, body.get("message")))

    _, after_risk = call("GET", "/risks/" + risk1["id"], token=analyst)
    _, after_control = call("GET", "/controls/" + find(controls, "CTL-001")["id"], token=analyst)
    _, after_model = call("GET", "/threat-models/" + models[0]["id"], token=analyst)
    thr1_after = next(s for s in after_model["scenarios"] if s["reference"] == "THR-001")

    check(
        "deployment moved to Failed",
        next(
            d
            for a in after_control["activities"]
            for d in a["deployments"]
            if d["reference"] == "DEP-002"
        )["deployment_status"]
        == "Failed",
    )
    check(
        "objective propagated to Failure (DL-1)",
        after_control["lifecycle_state"] == "Failure",
        after_control["lifecycle_state"],
    )
    check(
        "linked risk residual re-locked (CINV-5)",
        after_risk["residual_score_locked"] is True,
    )
    check(
        "linked risk reverts to reporting inherent (RES-2)",
        after_risk["reported_score"] == 20 and after_risk["reported_rating"] == "Critical",
        (after_risk["reported_score"], after_risk["reported_rating"]),
    )
    check(
        "risk carries the control-failure flag",
        after_risk["control_change_flag"] == "Control_Failure",
        after_risk["control_change_flag"],
    )
    check(
        "threat scenario re-opened (TINV-4)",
        thr1_after["status"] == "Identified",
        thr1_after["status"],
    )
    check(
        "threat model returned to Review (TINV-2)",
        after_model["lifecycle_state"] == "Review",
        after_model["lifecycle_state"],
    )
    check(
        "both sign-offs stripped",
        after_model["appsec_signoff_by"] is None and after_model["owner_signoff_by"] is None,
    )

    section("TINV-3: a Medium-or-above scenario cannot be accepted locally")
    thr4 = next(s for s in after_model["scenarios"] if s["reference"] == "THR-004")
    status, body = call(
        "POST",
        "/threat-models/" + models[0]["id"] + "/scenarios/" + thr4["id"] + "/accept",
        {"acceptance_expiry": IN_90_DAYS, "acceptance_rationale": "accepted by the team"},
        appsec,
    )
    check("local acceptance refused above Low", status == 409, status)
    check("refusal names TINV-3", "TINV-3" in str(body.get("message", "")), body.get("message"))

    section("Threat modelling consults the GRC environment")
    _, ctx = call("GET", "/threat-models/" + models[0]["id"] + "/context", token=appsec)
    check("context endpoint responds", ctx.get("enabled") is True, ctx.get("enabled"))
    check(
        "context declares itself informative",
        ctx.get("informative_only") is True,
        ctx.get("informative_only"),
    )
    check(
        "it reports the asset's control posture",
        ctx["control_posture"]["total_deployments"] > 0,
        ctx["control_posture"],
    )
    check(
        "coverage applies the same filters as the scoring engine",
        any(
            "CE-5" in d["reason"] or "CE-6" in d["reason"] or "CE-Low" in d["reason"]
            for d in ctx["control_posture"]["deployments"]
            if d["status"] != "effective"
        ),
        [d["reason"] for d in ctx["control_posture"]["deployments"]],
    )
    check(
        "it reports risks depending on controls here",
        len(ctx["risk_posture"]["risks"]) > 0,
        ctx["risk_posture"],
    )
    check(
        "it reports residual exposure already accepted",
        "residual_locked" in ctx["risk_posture"],
    )
    check(
        "it surfaces a control gap",
        len(ctx["gaps"]) > 0,
        ctx["gaps"],
    )
    check(
        "sensitive data in a low-trust zone is flagged",
        any(g["kind"] == "sensitive_data_in_low_trust_zone" for g in ctx["gaps"]),
        [g["kind"] for g in ctx["gaps"]],
    )

    section("TINV-7: context is informative, never determinative")
    _, tm_before = call("GET", "/threat-models/" + models[0]["id"], token=appsec)
    covered = {
        s["reference"]: s["status"]
        for s in tm_before["scenarios"]
    }
    # THR-004 is mitigated by DEP-005, which is Degraded with CE-Low. Ambient
    # coverage on the asset must not have resolved anything by itself.
    check(
        "no scenario was resolved by ambient control posture",
        all(
            s["status"] != "Mitigated" or len(s["mitigations"]) > 0
            for s in tm_before["scenarios"]
        ),
        covered,
    )
    # Removing the only mitigation link must return the scenario to Identified,
    # even though the control is still deployed on the asset.
    thr4 = next(s for s in tm_before["scenarios"] if s["reference"] == "THR-004")
    link_id = thr4["mitigations"][0]["link_id"]
    status, body = call(
        "DELETE",
        "/threat-models/" + models[0]["id"] + "/scenarios/" + thr4["id"]
        + "/mitigations/" + link_id,
        token=appsec,
    )
    check("mitigation link removed", status == 200, (status, body.get("message")))
    thr4_after = next(s for s in body["scenarios"] if s["reference"] == "THR-004")
    check(
        "the scenario reopened when its link was removed",
        thr4_after["status"] == "Identified",
        thr4_after["status"],
    )
    check(
        "the control is still deployed on the asset",
        body["context"]["control_posture"]["total_deployments"] > 0,
    )
    # Restore it so the later cascade section reads a mitigated scenario.
    call(
        "POST",
        "/threat-models/" + models[0]["id"] + "/scenarios/" + thr4["id"] + "/mitigate",
        {"deployment_id": thr4["mitigations"][0]["deployment_id"]},
        appsec,
    )

    section("TINV-8: a scenario references an existing risk without duplicating it")
    _, risks_before = call("GET", "/risks", token=analyst)
    count_before = len(risks_before)
    _, tm_now = call("GET", "/threat-models/" + models[0]["id"], token=appsec)
    thr5 = next(s for s in tm_now["scenarios"] if s["reference"] == "THR-005")
    check(
        "THR-005 references an existing risk",
        len(thr5["risk_links"]) == 1 and thr5["risk_links"][0]["link_type"] == "Represents",
        thr5["risk_links"],
    )
    check("it counts as carried by the register", thr5["carried_by_register"] is True)
    check("it therefore satisfies TINV-1", thr5["is_resolved"] is True)
    check(
        "no duplicate risk record was created",
        count_before == 5,
        count_before,
    )
    status, body = call(
        "POST",
        "/threat-models/" + models[0]["id"] + "/scenarios/" + thr5["id"] + "/risks",
        {"risk_id": risk1["id"], "link_type": "Promoted_From"},
        appsec,
    )
    check("linking with the promotion type is refused", status == 409, status)
    check("refusal names TINV-8", "TINV-8" in str(body.get("message", "")), body.get("message"))

    section("TINV-9: sensitive components declare where they sit")
    status, body = call(
        "POST",
        "/threat-models/" + models[0]["id"] + "/components",
        {
            "name": "Unzoned secrets cache",
            "component_type": "Datastore",
            "data_classification": "Restricted",
            "data_types": ["Credentials"],
        },
        appsec,
    )
    check("a sensitive component without a zone is refused", status == 422, status)
    check("refusal names TINV-9", "TINV-9" in str(body.get("message", "")), body.get("message"))

    status, body = call(
        "POST",
        "/threat-models/" + models[0]["id"] + "/components",
        {
            "name": "Unzoned secrets cache",
            "component_type": "Datastore",
            "data_classification": "Restricted",
            "trust_zone": "Atlantis",
        },
        appsec,
    )
    check("an unconfigured trust zone is refused", status == 409, status)
    check(
        "the refusal names the configuration file",
        "governance.yml" in str(body.get("message", "")),
        body.get("message"),
    )

    section("Scenarios are interactive: comments, evidence, status")
    status, body = call(
        "POST",
        "/threat-models/" + models[0]["id"] + "/scenarios/" + thr5["id"] + "/comments",
        {"body": "Data platform confirmed the KMS policy is now scheduled for Q1."},
        analyst,
    )
    check("a comment can be added", status == 201, status)
    refreshed = next(s for s in body["scenarios"] if s["reference"] == "THR-005")
    check("the comment is on the scenario", len(refreshed["comments"]) == 3, len(refreshed["comments"]))

    status, body = call(
        "POST",
        "/threat-models/" + models[0]["id"] + "/scenarios/" + thr5["id"] + "/evidence",
        {
            "title": "KMS remediation plan",
            "evidence_ref": "CHG-2026-118: customer-managed key rollout to the sandbox",
            "evidence_type": "Ticket",
            "supports": "Identified",
        },
        appsec,
    )
    check("evidence can be attached", status == 201, status)
    refreshed = next(s for s in body["scenarios"] if s["reference"] == "THR-005")
    check("the evidence is on the scenario", len(refreshed["evidence"]) == 2, len(refreshed["evidence"]))

    section("Threat evidence is immutable at the database layer")
    from sqlalchemy import text

    from app.core.db import SessionLocal

    session = SessionLocal()
    try:
        try:
            session.execute(text("UPDATE threat_scenario_evidence SET title = 'TAMPERED'"))
            session.commit()
            check("threat_scenario_evidence rejects UPDATE", False, "the update succeeded")
        except Exception as exc:
            session.rollback()
            check(
                "threat_scenario_evidence rejects UPDATE",
                "append-only" in str(exc),
                str(exc)[:120],
            )
    finally:
        session.close()

    section("Threat scenario promotion creates a real risk record")
    status, body = call(
        "POST",
        "/threat-models/" + models[0]["id"] + "/scenarios/" + thr1_after["id"] + "/promote",
        {"tier": "Tier_1"},
        appsec,
    )
    check("promotion succeeded", status == 200, (status, body.get("message")))
    check(
        "a risk record was created and linked",
        body.get("promoted_risk", {}).get("reference", "").startswith("RISK-"),
        body.get("promoted_risk"),
    )

    section("PINV-1: an Active policy keeps at least one linked control")
    _, policies = call("GET", "/policies", token=analyst)
    pol2 = find(policies, "POL-002")
    _, pol2_detail = call("GET", "/policies/" + pol2["id"], token=analyst)
    status, body = call(
        "DELETE", "/policies/" + pol2["id"] + "/controls/" + pol2_detail["controls"][0]["link_id"],
        token=ciso,
    )
    check("the CISO approves policies and does not edit them (PERM-6)", status == 403, status)
    # Bounded: this was a while loop, and it span forever the day the call
    # inside it began to be refused.
    for _ in range(len(pol2_detail["controls"]) - 1):
        link = pol2_detail["controls"][0]
        status, body = call(
            "DELETE", "/policies/" + pol2["id"] + "/controls/" + link["link_id"], token=policy_editor
        )
        check("surplus link removed cleanly", status == 200, (status, body))
        _, pol2_detail = call("GET", "/policies/" + pol2["id"], token=analyst)
        check(
            "removed link no longer listed",
            all(c["link_id"] != link["link_id"] for c in pol2_detail["controls"]),
        )
    status, body = call(
        "DELETE",
        "/policies/" + pol2["id"] + "/controls/" + pol2_detail["controls"][0]["link_id"],
        token=policy_editor,
    )
    check("removing the last control refused", status == 409, status)
    check("refusal names PINV-1", "PINV-1" in str(body.get("message", "")), body.get("message"))

    section("PINV-5: no self-approval, and CISO or above only")
    pol3 = find(policies, "POL-003")
    _, users = call("GET", "/users", token=ciso)
    policy_owner = next(u for u in users if u["email"] == "policy@example.com")
    status, body = call(
        "POST", "/policies/" + pol3["id"] + "/approve", {"approver_id": policy_owner["id"]}, ciso
    )
    check("self-approval refused", status == 409, status)
    check("refusal names PINV-5", "PINV-5" in str(body.get("message", "")), body.get("message"))

    section("RINV-12 / SEP-5: feasibility validation is independent of delivery")
    _, treatments = call("GET", "/treatments", token=analyst)
    trt3 = find(treatments, "TRT-003")
    status, body = call("POST", "/treatments/" + trt3["id"] + "/validate", {"notes": "feasible"}, ciso)
    check("GRC validation recorded", status == 200, (status, body.get("message")))
    status, body = call("POST", "/treatments/" + trt3["id"] + "/commit", {}, ciso)
    check("commitment refused from a non-owner", status == 403, status)

    section("Immutability is enforced at the database layer")
    from sqlalchemy import text

    from app.core.db import SessionLocal

    session = SessionLocal()
    try:
        try:
            session.execute(text("UPDATE audit_log SET action = 'TAMPERED'"))
            session.commit()
            check("audit_log rejects UPDATE", False, "the update succeeded")
        except Exception as exc:
            session.rollback()
            check("audit_log rejects UPDATE", "append-only" in str(exc), str(exc)[:120])
        try:
            session.execute(text("DELETE FROM policy_versions"))
            session.commit()
            check("policy_versions rejects DELETE", False, "the delete succeeded")
        except Exception as exc:
            session.rollback()
            check("policy_versions rejects DELETE", "append-only" in str(exc), str(exc)[:120])
        try:
            session.execute(text("UPDATE control_tests SET result = 'Pass'"))
            session.commit()
            check("control_tests rejects UPDATE", False, "the update succeeded")
        except Exception as exc:
            session.rollback()
            check("control_tests rejects UPDATE", "append-only" in str(exc), str(exc)[:120])
    finally:
        session.close()

    section("Schema-layer constraints back the service layer")
    session = SessionLocal()
    try:
        try:
            session.execute(
                text(
                    "UPDATE risks SET treatment_strategy = 'Accept', "
                    "acceptance_expiry_date = NULL WHERE reference = 'RISK-002'"
                )
            )
            session.commit()
            check("direct SQL cannot create an open-ended acceptance", False, "the write succeeded")
        except Exception as exc:
            session.rollback()
            check(
                "direct SQL cannot create an open-ended acceptance",
                "acceptance_time_bound" in str(exc),
                str(exc)[:120],
            )
        try:
            # Supply a valid expiry so the severity constraint is the one under test
            # rather than the time-bound constraint.
            session.execute(
                text(
                    "UPDATE threat_scenarios SET status = 'Accepted', "
                    "acceptance_expiry = CURRENT_DATE + 30 "
                    "WHERE inherent_severity = 'Critical'"
                )
            )
            session.commit()
            check("direct SQL cannot accept a Critical threat", False, "the write succeeded")
        except Exception as exc:
            session.rollback()
            check(
                "direct SQL cannot accept a Critical threat",
                "no_local_acceptance_above_low" in str(exc),
                str(exc)[:120],
            )
    finally:
        session.close()

    section("Scheduled jobs enforce the time-based invariants")
    status, jobs = call("POST", "/engine/jobs/run", {}, ciso)
    check("jobs ran", status == 200, status)
    check("no job failed, and the run says so", jobs.get("failed") == {}, jobs.get("failed"))
    # The scheduler container may have got there first; what matters is that
    # the expiry happened and is in the trail, not which run did it.
    _, expiries = call("GET", "/audit?entity_type=control_deployment&limit=500", token=ciso)
    check(
        "CINV-10 downgraded the expired CE on DEP-006",
        "DEP-006" in (jobs.get("ce_expired") or [])
        or any(a["action"] == "CE_EXPIRED" for a in expiries),
        jobs.get("ce_expired"),
    )
    status, again = call("POST", "/engine/jobs/run", {}, ciso)
    _, expiries_after = call("GET", "/audit?entity_type=control_deployment&limit=500", token=ciso)
    check("running the jobs again does not repeat what is already done",
          again.get("ce_expired") == []
          and sum(a["action"] == "CE_EXPIRED" for a in expiries_after)
          == sum(a["action"] == "CE_EXPIRED" for a in expiries),
          again.get("ce_expired"))

    section("The compliance register holds requirements, not framework names")
    status, fw = call("GET", "/compliance/frameworks", token=analyst)
    frameworks = {f["framework_id"]: f for f in fw["frameworks"]}
    check(
        "NIST CSF 2.0 bundled in full",
        frameworks.get("NIST-CSF-2.0", {}).get("requirements") == 106,
        frameworks.get("NIST-CSF-2.0"),
    )
    check(
        "AINV-6: a licensed framework ships as a record with no content",
        frameworks.get("ISO-27001-2022", {}).get("requirements") == 0
        and frameworks.get("ISO-27001-2022", {}).get("redistributable") is False,
        frameworks.get("ISO-27001-2022"),
    )

    status, reqs = call(
        "GET", "/compliance/frameworks/NIST-CSF-2.0/requirements", token=analyst
    )
    rows = {r["ref"]: r for r in reqs["requirements"]}
    check(
        "AINV-1: an excluded requirement carries its justification",
        rows["PR.AA-06"]["state"] == "Not_Applicable" and bool(rows["PR.AA-06"]["rationale"]),
        rows["PR.AA-06"],
    )
    check(
        "AINV-3: a requirement on a Partial link only is not Covered",
        rows["PR.AA-05"]["state"] != "Covered"
        and all(not link["satisfies"] for link in rows["PR.AA-05"]["links"]),
        rows["PR.AA-05"],
    )

    section("AINV-2: coverage needs a live control inside the declared scope")
    target = rows["PR.PS-01"]
    call(
        "POST",
        "/compliance/requirements/" + target["id"] + "/assess",
        {"target": "Applicable"},
        token=grc,
    )
    status, body = call(
        "POST",
        "/compliance/requirements/" + target["id"] + "/assess",
        {"target": "Covered"},
        token=grc,
    )
    check("Covered refused with nothing linked", status >= 400, status)
    check("the refusal names AINV-2", "AINV-2" in json.dumps(body), body)

    status, controls = call("GET", "/controls", token=analyst)
    by_ref = {c["reference"]: c for c in controls}
    call(
        "POST",
        "/compliance/requirements/" + target["id"] + "/controls",
        {"objective_id": by_ref["CTL-003"]["id"], "coverage_level": "Full",
         "rationale": "Pipeline configuration baseline."},
        token=grc,
    )
    status, _ = call(
        "POST",
        "/compliance/requirements/" + target["id"] + "/assess",
        {"target": "Covered"},
        token=grc,
    )
    check(
        "still refused: an Implementation control with a Planned deployment covers nothing",
        status >= 400,
        (status, by_ref["CTL-003"]["lifecycle_state"]),
    )

    call(
        "POST",
        "/compliance/requirements/" + target["id"] + "/controls",
        {"objective_id": by_ref["CTL-002"]["id"], "coverage_level": "Full",
         "rationale": "Encryption baseline enforced on the data platform."},
        token=grc,
    )
    status, covered = call(
        "POST",
        "/compliance/requirements/" + target["id"] + "/assess",
        {"target": "Covered"},
        token=grc,
    )
    check("Covered once an Operating control runs inside scope", status == 200, covered)

    status, posture_before = call("GET", "/compliance/posture", token=analyst)
    csf_before = next(
        f for f in posture_before["frameworks"] if f["framework_id"] == "NIST-CSF-2.0"
    )
    check(
        "posture reports a percentage only over a declared scope",
        csf_before["coverage_pct"] is not None and csf_before["scope_declared"] is True,
        csf_before,
    )

    section("AINV-5: a failing control takes the compliance position with it")
    # Captured before the failure: the claim is that the cascade is targeted,
    # and earlier sections of this suite have already failed other controls.
    untouched_before = now_before = None
    status, snapshot = call(
        "GET", "/compliance/frameworks/NIST-CSF-2.0/requirements", token=analyst
    )
    untouched_before = {r["ref"]: r["state"] for r in snapshot["requirements"]}
    status, ctl2 = call("GET", "/controls/" + by_ref["CTL-002"]["id"], token=analyst)
    live_dep = [
        d
        for a in ctl2["activities"]
        for d in a["deployments"]
        if d["deployment_status"] in ("Active", "Degraded")
    ][0]
    status, fired = call(
        "POST",
        "/controls/deployments/" + live_dep["id"] + "/transition",
        {"target": "Failed", "reason": "Key policy drift detected on the warehouse."},
        token=control_owner,
    )
    check("the deployment failed", status == 200, status)
    effects = json.dumps(fired.get("transition", {}).get("cascades", []))
    check(
        "the transition response names the coverage revocation",
        "AINV-5" in effects or "lost coverage" in effects,
        effects[:300],
    )

    status, after = call(
        "GET", "/compliance/frameworks/NIST-CSF-2.0/requirements", token=analyst
    )
    now = {r["ref"]: r for r in after["requirements"]}
    check(
        "the requirement lost coverage with nobody touching it",
        now["PR.PS-01"]["state"] == "Gap",
        now["PR.PS-01"]["state"],
    )
    check(
        "the record says why it lost coverage",
        bool(now["PR.PS-01"]["gap_reason"]),
        now["PR.PS-01"]["gap_reason"],
    )
    # PR.PS-01 and PR.DS-01 are both carried by CTL-002, so both are expected
    # to move. Everything else must be untouched: the cascade walks the links of
    # the failed control, not the register.
    carried = {"PR.PS-01", "PR.DS-01"}
    collateral = [
        ref
        for ref, state in untouched_before.items()
        if ref not in carried and now[ref]["state"] != state
    ]
    check(
        "both requirements carried by that control lost coverage",
        all(now[ref]["state"] == "Gap" for ref in carried),
        {ref: now[ref]["state"] for ref in carried},
    )
    check(
        "the cascade is targeted: nothing else changed state",
        not collateral,
        collateral,
    )

    status, posture_after = call("GET", "/compliance/posture", token=analyst)
    csf_after = next(
        f for f in posture_after["frameworks"] if f["framework_id"] == "NIST-CSF-2.0"
    )
    check(
        "the coverage figure fell with the control",
        csf_after["counts"]["Covered"] < csf_before["counts"]["Covered"],
        {"before": csf_before["counts"], "after": csf_after["counts"]},
    )

    section("Asset-level coverage informs rather than blocks")
    status, gaps = call("GET", "/compliance/gaps", token=analyst)
    gap_rows = {g["ref"]: g for g in gaps["gaps"]}
    check(
        "a gap row reports which in-scope assets the control does not reach",
        gap_rows["PR.AA-05"]["asset_coverage"]["in_scope"] > 0,
        gap_rows["PR.AA-05"].get("asset_coverage"),
    )
    check(
        "an excluded requirement is not reported as a gap",
        "PR.AA-06" not in gap_rows,
    )

    section("CINV-11: automation level caps control effectiveness")
    # CTL-005 is Semi_Automated. Drop it to Manual, then try to claim the top
    # rating on its deployment: the ceiling has to refuse it.
    call(
        "PATCH",
        "/controls/" + by_ref["CTL-005"]["id"],
        {"automation_level": "Manual"},
        token=control_analyst,
    )
    status, ctl5 = call("GET", "/controls/" + by_ref["CTL-005"]["id"], token=analyst)
    dep5 = [d for a in ctl5["activities"] for d in a["deployments"]][0]
    status, body = call(
        "POST",
        "/controls/deployments/" + dep5["id"] + "/ce",
        {
            "ce_rating": "CE-High",
            "ce_evidence_ref": "Quarterly recertification sign-off, Q3 2026.",
        },
        token=control_analyst,
    )
    check("a Manual control cannot claim CE-High", status >= 400, status)
    check("the refusal names CINV-11", "CINV-11" in json.dumps(body), body)

    status, body = call(
        "POST",
        "/controls/deployments/" + dep5["id"] + "/ce",
        {
            "ce_rating": "CE-Medium",
            "ce_evidence_ref": "Quarterly recertification sign-off, Q3 2026.",
        },
        token=control_analyst,
    )
    check("the same control may hold CE-Medium, which Manual permits", status == 200, body)

    section("RINV-8: the Phase 2 preconditions are read, not asserted")
    # Three of the four used to be booleans a user ticked, so the rule that
    # "all four must hold" meant "somebody ticked four boxes". A risk with no
    # owner, no tier rationale and no linked control satisfied three of them.
    status, risks_now = call("GET", "/risks", token=analyst)
    intake = next(r for r in risks_now if r["reference"] == "RISK-005")
    rid = intake["id"]

    status, body = call("PATCH", "/risks/" + rid, {"pre_ce_assessed": True}, token=analyst)
    check(
        "the removed attestation field is refused rather than silently dropped",
        status >= 400,
        status,
    )

    status, detail = call("GET", "/risks/" + rid, token=analyst)
    check(
        "the API names the conditions it derives",
        set(detail.get("derived_preconditions", []))
        == {"tier_assigned", "stakeholders_identified", "control_effectiveness_assessed"},
        detail.get("derived_preconditions"),
    )
    check(
        "control effectiveness is false with no qualifying control linked",
        detail["preconditions"]["control_effectiveness_assessed"] is False,
    )

    call("PATCH", "/risks/" + rid, {"tier": "Tier_2", "tier_rationale": None}, token=analyst)
    status, detail = call("GET", "/risks/" + rid, token=analyst)
    check(
        "RINV-8.2: a tier with no rationale does not satisfy the rule, which asks "
        "for a documented one",
        detail["preconditions"]["tier_assigned"] is False,
    )
    call(
        "PATCH",
        "/risks/" + rid,
        {"tier_rationale": "Scoped to the access management process."},
        token=analyst,
    )
    status, detail = call("GET", "/risks/" + rid, token=analyst)
    check("adding the rationale satisfies it", detail["preconditions"]["tier_assigned"] is True)

    check(
        "RINV-8.3: false until the three roles are named",
        detail["preconditions"]["stakeholders_identified"] is False,
    )
    status, people = call("GET", "/users", token=analyst)
    by_name = {u["full_name"]: u["id"] for u in people}
    call(
        "PATCH",
        "/risks/" + rid,
        {
            # Each has to hold the role the field names (RINV-15). Elena
            # Vasquez is a Risk_Owner, so she cannot stand in as the
            # stakeholder here however senior she is.
            "risk_owner_id": by_name["Dmitri Sokolov"],
            "risk_stakeholder_id": by_name["Marcus Bell"],
            "risk_analyst_id": by_name["Priya Raman"],
        },
        token=analyst,
    )
    status, detail = call("GET", "/risks/" + rid, token=analyst)
    check(
        "true once owner, stakeholder and analyst are named",
        detail["preconditions"]["stakeholders_identified"] is True,
    )

    section("A gate report reflects the write that produced it")
    # Adding a scenario left the lifecycle panel saying the transition was
    # blocked while the server's own gate said it was open: the relationship
    # was cached, so the gate was evaluated against the model as it was before
    # the insert. The UI showed a blocked gate until the page was reloaded.
    status, assets_now = call("GET", "/assets", token=analyst)
    sysowner = next(u for u in people if "System_Owner" in u["roles"])
    status, probe = call(
        "POST",
        "/threat-models",
        {
            "title": "Gate freshness probe",
            "attack_surface_id": assets_now[0]["id"],
            "system_owner_id": sysowner["id"],
            "description": "Confirms the gate report is recomputed on write.",
        },
        token=appsec,
    )
    check("probe model created", status in (200, 201), status)
    pid = probe["id"]
    call("POST", "/threat-models/" + pid + "/transition", {"target": "Decomposition"}, token=appsec)
    call(
        "POST",
        "/threat-models/" + pid + "/components",
        {"name": "Probe component", "component_type": "Process", "data_classification": "Internal"},
        token=appsec,
    )
    call(
        "POST",
        "/threat-models/" + pid + "/transition",
        {"target": "Threat_Analysis"},
        token=appsec,
    )

    status, pre = call("GET", "/threat-models/" + pid, token=appsec)
    blocked = next((g for g in pre["gates"] if g["target"] == "Mitigation_Design"), None)
    check("with no scenario, Mitigation Design is blocked", blocked and not blocked["passed"])

    status, after_add = call(
        "POST",
        "/threat-models/" + pid + "/scenarios",
        {
            "component_id": pre["components"][0]["id"],
            "category": "Tampering",
            "description": "Probe scenario, added to confirm the gate report is recomputed.",
            "inherent_severity": "Low",
        },
        token=appsec,
    )
    check("scenario added", status in (200, 201), status)
    opened = next(
        (g for g in after_add.get("gates", []) if g["target"] == "Mitigation_Design"), None
    )
    check(
        "the same response reports the gate open, with no second request",
        opened is not None and opened["passed"],
        opened,
    )

    # -----------------------------------------------------------------
    # Regressions from the end-to-end business scenarios (October 2026).
    # Each of these passed the per-invariant checks above and failed only
    # when the objects were driven through their lifecycles together.
    # -----------------------------------------------------------------
    owner = login("owner@example.com")
    delivery = login("delivery@example.com")
    policy_owner = login("policy@example.com")
    _, risks_now = call("GET", "/risks", token=analyst)
    r1 = find(risks_now, "RISK-001")
    r2 = find(risks_now, "RISK-002")

    section("A reason-gated transition says a reason will clear it")
    _, gates = call("GET", "/risks/" + r1["id"] + "/gates", token=owner)
    closing = next((g for g in gates if g["target"] == "Closed"), {})
    rationale = next((c for c in closing.get("checks", []) if c["id"] == "GATE_CLOSURE.1"), {})
    check("the closure rationale is marked as satisfiable by a reason",
          rationale.get("satisfiable_by") == "reason", rationale)
    check("but a reason alone is not offered as enough while it is above appetite",
          closing.get("inputs_needed") == [], closing.get("inputs_needed"))

    section("A risk above appetite does not close on a sentence (GATE_CLOSURE.3)")
    status, body = call("POST", "/risks/" + r1["id"] + "/transition",
                        {"target": "Closed", "reason": "We are comfortable with it."}, owner)
    check("closing RISK-001 at 15 High is refused", status == 409 and "GATE_CLOSURE.3" in str(body),
          (status, body.get("message")))
    avoid = {"treatment_strategy": "Avoid",
             "avoidance_description": "Legacy service accounts decommissioned; the path no longer exists."}
    status, body = call("POST", "/risks/" + r1["id"] + "/treatment-decision", avoid, analyst)
    check("nor by declaring it avoided from Monitoring (DEC-1)",
          status == 409 and "DEC-1" in str(body.get("message")), (status, body.get("message")))
    status, body = call("POST", "/risks/" + r1["id"] + "/transition",
                        {"target": "Treatment", "reason": "The legacy path was removed, not mitigated."}, analyst)
    check("the plan is revised through a transition, with a reason", status == 200, (status, body.get("message")))
    status, body = call("POST", "/risks/" + r1["id"] + "/treatment-decision", avoid, analyst)
    check("in Treatment, the analyst records that the activity was avoided", status == 200,
          (status, body.get("message")))
    status, body = call("POST", "/risks/" + r1["id"] + "/transition",
                        {"target": "Closed", "reason": "Avoided."}, owner)
    check("and it still cannot be closed from there: the readout comes first", status == 409, status)
    # The readout, evidence and approval that follow are walked in the scenario
    # harness. Here the risk is placed back in Monitoring to test closing itself.
    sql("UPDATE risks SET lifecycle_state = 'Monitoring', phase = 7, readout_confirmed = true, "
        "readout_conducted_at = now() WHERE id = :id", id=r1["id"])

    section("A risk closes with the reason given, and reopens into a new cycle")
    status, body = call("POST", "/risks/" + r1["id"] + "/transition",
                        {"target": "Closed", "reason": "Phishing-resistant MFA now universal."}, owner)
    check("the owner closes with a reason in the request", status == 200, (status, body.get("message")))
    _, closed = call("GET", "/risks/" + r1["id"], token=analyst)
    check("the reason is kept as the closure rationale",
          closed.get("closure_rationale") == "Phishing-resistant MFA now universal.",
          closed.get("closure_rationale"))
    before_score = closed.get("inherent_risk_score")
    status, body = call("POST", "/risks/" + r1["id"] + "/transition",
                        {"target": "Preconditions", "reason": "Service accounts found still on TOTP."}, ciso)
    check("the CISO reopens it (RINV-8 no longer refuses a scored risk)", status == 200,
          (status, body.get("message")))
    _, reopened = call("GET", "/risks/" + r1["id"], token=analyst)
    check("a new cycle is open: inherent unlocked, residual locked",
          reopened.get("inherent_locked") is False and reopened.get("residual_score_locked") is True,
          {k: reopened.get(k) for k in ("inherent_locked", "residual_score_locked")})
    check("the last cycle's score stays visible while it is re-assessed",
          reopened.get("inherent_risk_score") == before_score, reopened.get("inherent_risk_score"))
    status, body = call("POST", "/risks/" + r1["id"] + "/score/inherent", {
        "impact": 5, "likelihood": 3, "impact_justification": "x", "likelihood_justification": "x"}, analyst)
    check("scoring is still refused before the Phase 2 gate", status == 409, status)
    # CTL-001 failed earlier in this run, so the new cycle must not reach
    # scoring on it: re-assessment re-runs the preconditions, not just the score.
    status, body = call("POST", "/risks/" + r1["id"] + "/transition", {"target": "Scoring"}, analyst)
    check("the new cycle re-runs its preconditions (CTL-001 is in Failure)",
          status == 409 and "RINV-8.4" in str(body.get("message")), (status, body.get("message")))
    _, hist = call("GET", "/risks/" + r1["id"], token=analyst)
    prior = [h for h in hist.get("history", []) if (h.get("evaluation") or {}).get("prior_cycle")]
    check("the closing cycle's scores are kept in the phase history", bool(prior),
          [h.get("gate") for h in hist.get("history", [])][-3:])

    section("Only risk roles set the risk decision")
    r3 = find(risks_now, "RISK-003")
    status, body = call("POST", "/risks/" + r3["id"] + "/treatment-decision",
                        {"treatment_strategy": "Avoid", "avoidance_description": "x"}, appsec)
    check("an AppSec engineer cannot set a risk's treatment decision (PERM-1)", status == 403, status)

    section("The residual unlock reads the same records as the residual gate")
    call("PATCH", "/risks/" + r2["id"], {
        "gate_mitigations_implemented": True, "gate_evidence_provided": True,
        "gate_effectiveness_confirmed": True, "gate_governance_approved": True,
        "gate_drift_tracked": True, "evidence_ref": "EV-1"}, analyst)
    status, body = call("POST", "/risks/" + r2["id"] + "/residual/unlock", None, analyst)
    check("five ticks do not unlock the residual while a treatment is In_Progress",
          status == 409 and "RESIDUAL.1" in str(body.get("message")), (status, body.get("message")))

    section("A treatment approval is decided once, by someone entitled to")
    _, trts = call("GET", "/treatments", token=analyst)
    t2 = find(trts, "TRT-002")
    _, det = call("POST", "/treatments/" + t2["id"] + "/approvals",
                  {"approval_type": "date_extension", "assigned_to": find_user(owner_id=True),
                   "proposed_new_date": IN_90_DAYS}, analyst)
    aid = (det.get("approvals") or [{}])[-1].get("id")
    check("the new request is in the response", bool(aid), det.get("approvals"))
    status, body = call("POST", "/treatments/" + t2["id"] + "/approvals/" + str(aid) + "/decide",
                        {"decision": "Approved"}, delivery)
    check("the treatment owner cannot approve their own extension", status == 403, (status, body.get("message")))
    t3 = find(trts, "TRT-003")
    status, body = call("POST", "/treatments/" + t3["id"] + "/approvals/" + str(aid) + "/decide",
                        {"decision": "Approved"}, owner)
    check("an approval cannot be decided through another treatment", status == 404, status)
    status, body = call("POST", "/treatments/" + t2["id"] + "/approvals/" + str(aid) + "/decide",
                        {"decision": "Approved", "notes": "One month."}, owner)
    check("the assigned approver decides it", status == 200, (status, body.get("message")))
    status, body = call("POST", "/treatments/" + t2["id"] + "/approvals/" + str(aid) + "/decide",
                        {"decision": "Rejected"}, ciso)
    check("a recorded decision cannot be overwritten", status == 409, status)

    section("An approval is recorded by the approver")
    _, pols = call("GET", "/policies", token=analyst)
    draft = next((x for x in pols if x["lifecycle_state"] in ("Draft", "Under_Review")), None)
    if draft:
        status, body = call("POST", "/policies/" + draft["id"] + "/approve",
                            {"approver_id": find_user(ciso_id=True)}, policy_owner)
        check("the policy owner cannot put the CISO's name on an approval", status == 403, status)

    status, exc = call("POST", "/exceptions", {
        "policy_id": pols[0]["id"], "title": "Regression: approver recorded",
        "business_justification": "Test.", "risk_statement": "Regression exception.",
        "compensating_controls": "None needed.",
        "expiry_date": IN_90_DAYS}, analyst)
    eid = exc.get("id")
    status, body = call("PATCH", "/exceptions/" + eid, {"approved_by": find_user(ciso_id=True)}, analyst)
    check("approved_by cannot be written by PATCH", status == 422, status)
    status, body = call("POST", "/exceptions/" + eid + "/transition", {"target": "Approved"}, ciso)
    check("the exception is approved", status == 200, (status, body.get("message")))
    _, exc = call("GET", "/exceptions/" + eid, token=ciso)
    check("the approver on the record is the CISO who approved it",
          exc.get("approved_by") == find_user(ciso_id=True), exc.get("approved_by"))

    section("An expired exception notifies the people PE-5 names")
    from app.core.db import SessionLocal
    from sqlalchemy import text

    session = SessionLocal()
    try:
        session.execute(text("UPDATE policy_exceptions SET expiry_date = CURRENT_DATE - 1 WHERE id = :i"),
                        {"i": eid})
        session.commit()
    finally:
        session.close()
    call("POST", "/engine/jobs/run", None, ciso)
    _, notes = call("GET", "/notifications", token=ciso)
    check("the CISO is notified of the expiry",
          any(exc["reference"] in (n.get("title") or "") and "expired" in (n.get("title") or "")
              for n in notes), [n.get("title") for n in notes][:5])

    section("DL-4: a failed deployment returns only on evidence gathered after the failure")
    _, ctls = call("GET", "/controls", token=analyst)
    ctl1 = find(ctls, "CTL-001")
    _, cdet = call("GET", "/controls/" + ctl1["id"], token=control_owner)
    dep1 = next(d for a in cdet.get("activities", []) for d in a.get("deployments", [])
                if d.get("reference") == "DEP-001")
    call("POST", "/controls/deployments/" + dep1["id"] + "/tests",
         {"result": "Fail", "evidence_ref": "T-FAIL", "notes": "regression"}, control_analyst)
    status, body = call("POST", "/controls/deployments/" + dep1["id"] + "/transition",
                        {"target": "Active"}, control_owner)
    check("the evidence held when it failed does not bring it back", status == 409 and "DL-4" in str(body),
          (status, body.get("message")))
    call("POST", "/controls/deployments/" + dep1["id"] + "/ce",
         {"ce_rating": "CE-Medium", "ce_evidence_ref": "EV-AFTER-FIX"}, control_analyst)
    status, body = call("POST", "/controls/deployments/" + dep1["id"] + "/transition",
                        {"target": "Active"}, control_owner)
    check("a CE assessment after the failure does", status == 200, (status, body.get("message")))

    section("PERM-1: only the configured role edits a risk")
    sysowner = login("sysowner@example.com")
    r5 = find(risks_now, "RISK-005")
    status, body = call("PATCH", "/risks/" + r5["id"], {"tier_rationale": "edited by the CISO"}, ciso)
    check("the CISO cannot edit a risk's content", status == 403 and "PERM-6" in str(body.get("message")),
          (status, body.get("message")))
    status, body = call("POST", "/risks/" + r5["id"] + "/controls", {"id": ctl1["id"]}, control_owner)
    check("a control owner cannot link controls to a risk", status == 403, status)
    status, body = call("PATCH", "/risks/" + r5["id"], {"tier_rationale": "Third-party access process."}, analyst)
    check("the Risk Analyst can", status == 200, (status, body.get("message")))
    status, body = call("PATCH", "/risks/" + r2["id"], {"readout_confirmed": True}, analyst)
    check("the readout is confirmed by the risk's own owner, not the analyst (RINV-6)", status == 403, status)
    _, r5d = call("GET", "/risks/" + r5["id"], token=analyst)
    _, r5c = call("GET", "/risks/" + r5["id"], token=ciso)
    check("the payload says who may edit", r5d.get("can_edit") is True and r5c.get("can_edit") is False,
          (r5d.get("can_edit"), r5c.get("can_edit")))

    section("PERM-1: only the configured role edits a control")
    status, body = call("PATCH", "/controls/" + ctl1["id"], {"description": "owner edit"}, control_owner)
    check("the control owner cannot edit the control record", status == 403, status)
    status, body = call("PATCH", "/controls/" + ctl1["id"], {"description": "MFA on privileged paths."},
                        control_analyst)
    check("the Control Analyst can", status == 200, (status, body.get("message")))
    status, body = call("POST", "/controls", {"title": "Owner-made control"}, control_owner)
    check("nor can the owner create one", status == 403, status)

    section("REV-1 to REV-4: a repaired control is retested before anything is told it works")
    # DEP-001 went Failed -> Active in the DL-4 section above, which opened a review.
    _, open_reviews = call("GET", "/control-reviews?state=Open", token=control_analyst)
    review = next((x for x in open_reviews if x.get("deployment_reference") == "DEP-001"), None)
    check("the repair opened an effectiveness review", review is not None,
          [x.get("deployment_reference") for x in open_reviews])
    review = review or {}
    _, notes = call("GET", "/notifications", token=control_analyst)
    check("the Control Analyst is told to retest",
          any((review.get("reference") or "?") in (n.get("title") or "") for n in notes),
          [n.get("title") for n in notes][:3])
    rid_review = review.get("id", "missing")
    status, body = call("POST", "/control-reviews/" + rid_review + "/transition",
                        {"target": "Completed"}, control_analyst)
    check("it cannot complete before a retest (REV-2)", status == 409 and "REV-2" in str(body),
          (status, body.get("message")))

    from datetime import date as _date, timedelta as _td
    session = SessionLocal()
    try:
        session.execute(text("UPDATE control_reviews SET due_date = :d WHERE id = :i"),
                        {"d": _date.today() - _td(days=1), "i": rid_review})
        session.commit()
    finally:
        session.close()
    call("POST", "/engine/jobs/run", None, ciso)
    _, notes = call("GET", "/notifications", token=ciso)
    check("an overdue review escalates to the CISO (REV-4)",
          any((review.get("reference") or "?") in (n.get("title") or "") and "overdue" in (n.get("title") or "")
              for n in notes), [n.get("title") for n in notes][:3])

    # A risk with no declared scope, linked to the control: it should be prompted.
    call("POST", "/risks/" + r5["id"] + "/controls", {"id": ctl1["id"]}, analyst)
    call("POST", "/controls/deployments/" + dep1["id"] + "/tests",
         {"result": "Pass", "evidence_ref": "RETEST-1", "notes": "retest after repair"}, control_analyst)
    status, body = call("POST", "/control-reviews/" + rid_review + "/transition",
                        {"target": "Completed"}, control_owner)
    check("the control owner cannot complete the review", status == 403, status)
    status, body = call("POST", "/control-reviews/" + rid_review + "/transition",
                        {"target": "Completed"}, control_analyst)
    check("the Control Analyst completes it after a passing retest", status == 200,
          (status, body.get("message")))
    _, r5d = call("GET", "/risks/" + r5["id"], token=analyst)
    check("a linked risk is flagged to re-assess (REV-3)",
          r5d.get("control_change_flag") == "Control_Recovered", r5d.get("control_change_flag"))

    section("Assets can be changed, by their owner or a Control Analyst")
    _, assets = call("GET", "/assets", token=analyst)
    payments = next(a for a in assets if a["name"] == "Payments API")
    status, body = call("PATCH", "/assets/" + payments["id"], {"tier": "Tier_2"}, appsec)
    check("an unrelated role cannot edit an asset", status == 403, status)
    status, body = call("PATCH", "/assets/" + payments["id"],
                        {"description": "Card authorisation and settlement."}, sysowner)
    check("its own system owner can", status == 200, (status, body.get("message")))
    status, body = call("PATCH", "/assets/" + payments["id"], {"tier": "Tier_1"}, control_analyst)
    check("so can a Control Analyst", status == 200, (status, body.get("message")))
    status, body = call("PATCH", "/assets/" + payments["id"],
                        {"system_owner_id": find_user(ciso_id=True)}, control_analyst)
    check("a new owner must hold System_Owner (CINV-14)", status == 422, (status, body.get("invariant")))
    status, body = call("POST", "/assets", {"name": "Shadow IT", "tier": "Tier_3"}, appsec)
    check("registering an asset needs System_Owner or the asset edit role", status == 403, status)

    section("Threat components belong to their own model")
    _, tms = call("GET", "/threat-models", token=appsec)
    status, other = call("POST", "/threat-models", {
        "title": "Regression model", "attack_surface_id": tms[0]["attack_surface_id"],
        "system_owner_id": tms[0]["system_owner_id"], "methodology": "STRIDE"}, appsec)
    _, first = call("GET", "/threat-models/" + tms[0]["id"], token=appsec)
    foreign = first["components"][0]["id"]
    call("POST", "/threat-models/" + other["id"] + "/transition", {"target": "Decomposition"}, appsec)
    status, body = call("POST", "/threat-models/" + other["id"] + "/scenarios", {
        "component_id": foreign, "category": "Tampering", "description": "cross-model",
        "inherent_severity": "Low"}, appsec)
    check("a scenario cannot use another model's component", status == 404, status)
    _, gates = call("GET", "/threat-models/" + other["id"], token=appsec)
    abandon = next((g for g in gates.get("gates", []) if g["target"] == "Abandoned"), {})
    check("abandonment reports a reason as the missing input",
          abandon.get("inputs_needed") == ["reason"], abandon.get("inputs_needed"))
    status, body = call("POST", "/threat-models/" + other["id"] + "/transition",
                        {"target": "Abandoned", "reason": "Regression model."}, appsec)
    check("and is abandoned with the reason given", status == 200, (status, body.get("message")))

    section("Every route answers")
    # /api/controls/reference-data raised a NameError for three commits. Nothing
    # caught it: the typecheck is frontend-only, no test called the route, and
    # the UI swallows the failure with `.catch(() => undefined)`, so the control
    # create form simply had empty Family and Type dropdowns. A route that
    # raises on every request is the cheapest possible bug to detect and this is
    # the check that detects it.
    status, spec = call("GET", "/openapi.json", token=analyst)
    if status != 200:
        check("the OpenAPI schema is available to enumerate routes", False, status)
    else:
        parameterless = sorted(
            path
            for path, ops in spec.get("paths", {}).items()
            if "get" in ops and "{" not in path and path.startswith("/api/")
        )
        check("routes discovered to sweep", len(parameterless) >= 10, len(parameterless))
        broken = []
        for path in parameterless:
            code, body = call("GET", path[len("/api"):], token=analyst)
            if code >= 500:
                broken.append((path, code, str(body)[:120]))
        check("no GET route returns a server error", not broken, broken)

    section("PERM-8: who moves records is read from the configuration")
    status, gov = call("GET", "/config/governance", token=analyst)
    served = gov.get("transitions") or {}
    check("the operating model says who may fire every gate", status == 200 and len(served) == 10,
          sorted(served))
    closing = next((g for g in served.get("risk", []) if g["gate"] == "GATE_CLOSURE"), {})
    check("including closing a risk", closing.get("roles") == ["Risk_Owner", "CISO", "Admin"], closing)
    check("and says whether each differs from the default", "changed" in closing, closing)
    check("the platform's own transitions are not offered to a person",
          not any(g["gate"] == "GATE_EXCEPTION_EXPIRED" for g in served.get("policy_exception", [])))
    status, machines_now = call("GET", "/engine/machines", token=analyst)
    engine_roles = {(e, t["gate"]): tuple(t["roles"]) for e, m in machines_now.items()
                    for t in m["transitions"] if t["roles"]}
    config_roles = {(e, g["gate"]): tuple(g["roles"]) for e, gates in served.items() for g in gates}
    check("the engine enforces exactly the roles the operating model shows",
          engine_roles == config_roles, sorted(set(engine_roles.items()) ^ set(config_roles.items()))[:4])

    section("Engine introspection")
    status, machines = call("GET", "/engine/machines", token=analyst)
    # The engine page claims to show every lifecycle, so hold it to the source:
    # the compliance machine was once defined, enforced and missing from here.
    import pathlib
    import re
    sources = [p.read_text(encoding="utf-8")
               for p in pathlib.Path(__file__).parent.glob("app/modules/*/machine.py")]
    defined = sum(len(re.findall(r"= StateMachine\(", s)) for s in sources)
    declared = sum(len(re.findall(r"\bTransition\(", s)) for s in sources)
    check("every state machine in the code is exposed", len(machines) == defined,
          (len(machines), defined))
    total_transitions = sum(len(m["transitions"]) for m in machines.values())
    check("every transition in the code is exposed", total_transitions == declared,
          (total_transitions, declared))
    status, cat = call("GET", "/engine/invariants", token=analyst)
    # Held to the source, like the machines above. These were ">= 46" and
    # ">= 24" while the README said 65 and 30, so a whole module could have
    # stopped registering its rules and every check would still have passed.
    inv_sources = [p.read_text(encoding="utf-8")
                   for p in pathlib.Path(__file__).parent.glob("app/modules/*/invariants.py")]
    registered = sum(len(re.findall(r"\bInvariant\(", s)) for s in inv_sources)
    check("every invariant in the code is in the live catalogue", cat["total"] == registered,
          (cat["total"], registered))
    status, casc = call("GET", "/engine/cascades", token=analyst)
    casc_sources = [p.read_text(encoding="utf-8") for p in
                    list(pathlib.Path(__file__).parent.glob("app/modules/*/cascades.py"))
                    + [pathlib.Path(__file__).parent / "app/modules/cascades.py"]]
    declared_events = set()
    for src in casc_sources:
        declared_events.update(re.findall(r'@cascades\.on\(\s*"([a-z_.]+)"', src))
    check("every cascade event in the code is registered",
          {e["event"] for e in casc["events"]} == declared_events,
          sorted({e["event"] for e in casc["events"]} ^ declared_events))
    check(
        "the mitigation-success cascade is registered (codified-rules 20.3)",
        any(e["event"] == "threat.scenario_mitigated" for e in casc["events"]),
        [e["event"] for e in casc["events"]],
    )

    section("USR: a person joins, changes role, leaves, and a mistaken account is removed")
    admin = login("admin@example.com")
    _, admin_me = call("GET", "/auth/me", token=admin)
    status, body = call("POST", "/users", {"email": "x@example.com", "full_name": "Nope",
                                           "password": "longenough1", "roles": []}, analyst)
    check("USR-1: an analyst cannot create users", status == 403 and "PERM-6" in body.get("message", ""),
          (status, body))
    check("a permission refusal is not a sign-out (code forbidden, not not_authenticated)",
          body.get("code") == "forbidden", body.get("code"))

    newcomer = {"email": "Sam.Newhire@Example.com", "full_name": "Sam Newhire",
                "password": "first-pass-123", "job_title": "Head of Payments Risk",
                "seniority": "Director", "roles": ["Risk_Owner"]}
    status, sam = call("POST", "/users", newcomer, admin)
    check("an Admin creates a user", status == 201, (status, sam))
    check("the email is stored lower-case", sam.get("email") == "sam.newhire@example.com", sam.get("email"))
    status, body = call("POST", "/users", dict(newcomer, email="SAM.NEWHIRE@example.com"), admin)
    check("the same email in another case is a duplicate", status == 409, (status, body))
    status, body = call("POST", "/users", dict(newcomer, email="other@example.com", roles=["Not_A_Role"]), admin)
    check("an unknown role is refused", status == 409 and "Not_A_Role" in body.get("message", ""), body)
    status, body = call("POST", "/users", dict(newcomer, email="other@example.com", seniority="Overlord"), admin)
    check("an unknown seniority is refused", status == 409, (status, body))
    status, body = call("POST", "/users", dict(newcomer, email="other@example.com", roles=["Admin"]), ciso)
    check("USR-1: only an Admin grants the Admin role", status == 403 and "USR-1" in body.get("message", ""),
          (status, body))

    status, body = call("POST", "/auth/login", {"email": "SAM.NEWHIRE@example.com", "password": "first-pass-123"})
    check("the new user signs in, whatever the case of their email", status == 200, (status, body))
    sam_token = body.get("token")
    _, owners = call("GET", "/users?role=Risk_Owner", token=analyst)
    check("the new Risk Owner is offered by the owner picker", sam["id"] in [u["id"] for u in owners])

    status, body = call("PATCH", "/users/" + sam["id"], {"job_title": "Director, Payments Risk",
                                                         "roles": ["Risk_Owner", "Risk_Stakeholder"]}, admin)
    check("an Admin edits a user's title and roles", status == 200
          and sorted(body.get("roles", [])) == ["Risk_Owner", "Risk_Stakeholder"], (status, body))
    _, me_now = call("GET", "/auth/me", token=sam_token)
    check("a role change applies to a session already open", "Risk_Stakeholder" in me_now.get("roles", []), me_now)
    status, body = call("PATCH", "/users/" + sam["id"], {"email": "sneaky@example.com"}, admin)
    check("fields the edit does not support are refused, not ignored", status == 422, status)
    status, body = call("PATCH", "/users/" + admin_me["id"], {"roles": ["Admin"]}, admin)
    check("USR-2: nobody changes their own roles", status == 403 and "USR-2" in body.get("message", ""),
          (status, body))

    _, risks_now = call("GET", "/risks", token=analyst)
    _, target = call("GET", "/risks/" + find(risks_now, "RISK-005")["id"], token=analyst)
    original_owner = target["risk_owner_id"]
    status, body = call("PATCH", "/risks/" + target["id"], {"risk_owner_id": sam["id"]}, analyst)
    check("the new user is named owner of an open risk", status == 200, (status, body))
    status, detail = call("GET", "/users/" + sam["id"], token=admin)
    check("their account lists what they are accountable for",
          any(r["reference"] == "RISK-005" and r["field"] == "risk_owner_id" for r in detail.get("accountable_for", [])),
          detail.get("accountable_for"))
    status, body = call("PATCH", "/users/" + sam["id"], {"roles": ["Risk_Stakeholder"]}, admin)
    check("USR-3: the role an open record needs cannot be removed", status == 409
          and "USR-3" in body.get("message", "")
          and any(r["reference"] == "RISK-005" for r in (body.get("detail") or {}).get("records", [])),
          (status, body))
    status, body = call("POST", "/users/" + sam["id"] + "/deactivate", {"reason": "Left the organisation"}, admin)
    check("USR-3: someone named on an open record cannot be deactivated",
          status == 409 and "USR-3" in body.get("message", ""), (status, body))
    status, body = call("POST", "/users/" + sam["id"] + "/deactivate", {"reason": ""}, admin)
    check("USR-4: a deactivation needs a reason", status == 422, status)

    status, body = call("PATCH", "/risks/" + target["id"], {"risk_owner_id": original_owner}, analyst)
    check("the risk is reassigned to its previous owner", status == 200, (status, body))
    status, body = call("PATCH", "/users/" + sam["id"], {"roles": ["Risk_Stakeholder"]}, admin)
    check("with nothing open needing it, the role can be removed", status == 200, (status, body))
    status, body = call("POST", "/users/" + sam["id"] + "/deactivate", {"reason": "Left the organisation"}, ciso)
    check("a CISO deactivates the leaver", status == 200 and body.get("is_active") is False, (status, body))

    status, body = call("POST", "/auth/login", {"email": "sam.newhire@example.com", "password": "first-pass-123"})
    check("USR-4: a deactivated account cannot sign in", status == 403, (status, body))
    status, body = call("GET", "/auth/me", token=sam_token)
    check("USR-4: and a session it already held stops working",
          status == 403 and body.get("code") == "not_authenticated", (status, body))
    _, active = call("GET", "/users", token=analyst)
    check("a deactivated person is not offered in pickers", sam["id"] not in [u["id"] for u in active])
    _, everyone = call("GET", "/users?active_only=false", token=admin)
    check("but they remain in the directory, marked inactive",
          any(u["id"] == sam["id"] and u["is_active"] is False for u in everyone))
    status, body = call("DELETE", "/users/" + sam["id"], token=admin)
    check("USR-5: someone named in the record's history cannot be deleted",
          status == 409 and "USR-5" in body.get("message", ""), (status, body))

    status, body = call("POST", "/users/" + sam["id"] + "/reactivate", token=admin)
    check("an Admin reactivates the account", status == 200 and body.get("is_active") is True, (status, body))
    status, _ = call("POST", "/users/" + sam["id"] + "/password", {"password": "second-pass-456"}, admin)
    check("an Admin resets the password", status == 200, status)
    status, _ = call("POST", "/auth/login", {"email": "sam.newhire@example.com", "password": "first-pass-123"})
    check("the old password stops working", status == 403, status)
    status, _ = call("POST", "/auth/login", {"email": "sam.newhire@example.com", "password": "second-pass-456"})
    check("the new password works", status == 200, status)

    status, typo = call("POST", "/users", {"email": "jhon.smiht@example.com", "full_name": "Jhon Smiht",
                                           "password": "typo-pass-789", "roles": ["Auditor"]}, admin)
    check("an account created by mistake", status == 201, (status, typo))
    _, typo_detail = call("GET", "/users/" + typo["id"], token=admin)
    check("an account with no history is deletable", typo_detail.get("deletable") is True, typo_detail)
    status, body = call("DELETE", "/users/" + typo["id"], token=admin)
    check("USR-5: it is deleted", status == 200, (status, body))
    status, _ = call("GET", "/users/" + typo["id"], token=admin)
    check("and is gone", status == 404, status)
    _, user_audit = call("GET", "/audit?entity_type=user&entity_id=" + typo["id"], token=admin)
    check("USR-7: its creation and deletion stay in the audit trail",
          {"USER_CREATED", "USER_DELETED"} <= {a["action"] for a in user_audit}, user_audit)
    _, sam_audit = call("GET", "/audit?entity_type=user&entity_id=" + sam["id"], token=admin)
    check("USR-7: every change to the leaver's account is audited",
          {"USER_CREATED", "USER_UPDATED", "USER_DEACTIVATED", "USER_REACTIVATED", "PASSWORD_RESET"}
          <= {a["action"] for a in sam_audit}, sorted({a["action"] for a in sam_audit}))
    check("the password never reaches the audit trail",
          "second-pass-456" not in json.dumps(sam_audit) and "first-pass-123" not in json.dumps(sam_audit))

    status, body = call("POST", "/users/" + admin_me["id"] + "/deactivate", {"reason": "testing"}, ciso)
    check("USR-6: the last active Admin cannot be deactivated",
          status == 409 and "USR-6" in body.get("message", ""), (status, body))
    status, body = call("DELETE", "/users/" + admin_me["id"], token=admin)
    check("USR-2: nobody deletes their own account", status == 403 and "USR-2" in body.get("message", ""),
          (status, body))

    find_user()
    section("PERM-6: every write route declares who may call it, and the default is refusal")
    admin = login("admin@example.com")
    _, perms = call("GET", "/engine/permissions", token=analyst)
    _, spec = call("GET", "/openapi.json", token=analyst)
    documented = sorted(
        (m.upper(), path) for path, ops in spec.get("paths", {}).items()
        for m in ops if m.upper() in ("POST", "PUT", "PATCH", "DELETE")
    )
    check("every write route the API documents has a declared permission",
          documented == sorted((p["method"], p["path"]) for p in perms) and all(p["what"] for p in perms),
          (len(documented), len(perms)))
    # Opening a route to everyone is a decision. This list is that decision,
    # written down: adding a route here is what a reviewer is asked to agree to.
    expected_open = {
        ("POST", "/api/auth/login"),
        ("POST", "/api/auth/oidc/session"),
        ("POST", "/api/auth/password"),
        ("POST", "/api/notifications/{notification_id}/read"),
        ("POST", "/api/risks"),
        ("POST", "/api/risks/{risk_id}/comments"),
        ("POST", "/api/threat-models/{model_id}/scenarios/{scenario_id}/comments"),
        ("POST", "/api/exceptions"),
        ("PATCH", "/api/exceptions/{exception_id}"),
    }
    actually_open = {(p["method"], p["path"]) for p in perms if p["open"]}
    check("the routes open to every signed-in user are exactly the reviewed list",
          actually_open == expected_open, sorted(actually_open ^ expected_open))

    auditor_pw, auditor_pw_changed, auditor_pw_reset = (new_password() for _ in range(3))
    auditor_pw, auditor_pw_changed, auditor_pw_reset = (new_password() for _ in range(3))
    # The rule that makes the above true, tested directly: an application
    # with a write route that declares no permission does not get built.
    from fastapi import APIRouter as _Router, FastAPI as _App

    from app.core import authz as _authz

    kept = list(_authz._REGISTERED)
    try:
        bare = _Router(prefix="/probe")

        @bare.post("/unguarded")
        def _unguarded():
            return {}

        try:
            _authz.register(_App(), [bare], prefix="/api")
            check("a write route with no declared permission stops the application", False, "it started")
        except RuntimeError as exc:
            check("a write route with no declared permission stops the application",
                  "PERM-6" in str(exc) and "/api/probe/unguarded" in str(exc), str(exc)[:120])
        stray = _App()

        @stray.post("/api/added-directly")
        def _stray():
            return {}

        try:
            _authz.register(stray, [], prefix="/api")
            check("so does a write route added outside the permission check", False, "it started")
        except RuntimeError as exc:
            check("so does a write route added outside the permission check",
                  "/api/added-directly" in str(exc), str(exc)[:120])
    finally:
        _authz._REGISTERED[:] = kept

    status, auditor_user = call("POST", "/users", {
        "email": "walk.auditor@example.com", "full_name": "Walk Auditor",
        "password": auditor_pw, "roles": ["Auditor"]}, admin)
    status, body = call("POST", "/auth/login",
                        {"email": "walk.auditor@example.com", "password": auditor_pw})
    auditor = body.get("token")
    nowhere = "00000000-0000-0000-0000-000000000000"

    def fill(path):
        import re as _re
        return _re.sub(r"\{[a-z_]+\}", nowhere, path)[len("/api"):]

    # An Auditor is refused before the body is read or the record is fetched,
    # so an empty body and an id that matches nothing are enough to ask.
    let_through = []
    walked = 0
    for p in perms:
        if p["open"] or "Auditor" in p["roles"]:
            continue
        walked += 1
        status, body = call(p["method"], fill(p["path"]), {}, auditor)
        if status != 403 or body.get("code") != "forbidden":
            let_through.append((p["method"], p["path"], status))
    check("a read-only user is refused on every other write route (" + str(walked) + " walked)",
          not let_through and walked >= 70, let_through or walked)
    unauthenticated = []
    for p in perms:
        if p["path"] == "/api/auth/login":
            continue
        status, body = call(p["method"], fill(p["path"]), {})
        if status != 403 or body.get("code") != "not_authenticated":
            unauthenticated.append((p["method"], p["path"], status))
    check("and nobody reaches any of them without signing in", not unauthenticated, unauthenticated)

    section("Policies: written by the Policy Owner, frozen once approved (PL-6)")
    status, pol = call("POST", "/policies", {"title": "Regression: who may write a policy"}, analyst)
    check("an analyst cannot create a policy", status == 403, status)
    status, pol = call("POST", "/policies", {
        "title": "Regression: who may write a policy", "purpose": "Test.", "scope": "All.",
        "body": "First text.", "policy_owner_id": _USERS_CACHE["policy@example.com"]}, policy_editor)
    check("the Policy Owner creates one", status == 201, (status, pol.get("message")))
    pid = pol.get("id")
    status, body = call("PATCH", "/policies/" + pid, {"body": "Rewritten by the CISO."}, ciso)
    check("the CISO, who approves policies, cannot rewrite one", status == 403, status)
    status, body = call("POST", "/policies/" + pid + "/approve", {}, ciso)
    check("a Draft is not approved before it is submitted for review (PINV-5)",
          status == 409, (status, body.get("message")))
    status, body = call("POST", "/policies/" + pid + "/transition", {"target": "Under_Review"}, policy_editor)
    check("it is submitted for review", status == 200, (status, body.get("message")))
    status, body = call("POST", "/policies/" + pid + "/approve", {}, ciso)
    check("the CISO approves it", status == 200 and body.get("approved_by"), (status, body.get("message")))
    status, body = call("PATCH", "/policies/" + pid, {"body": "Second text, after approval."}, policy_editor)
    check("editing the text after approval voids the approval",
          status == 200 and not body.get("approved_by"), (status, body.get("approved_by")))
    _, paudit = call("GET", "/audit?entity_type=policy&entity_id=" + pid, token=admin)
    check("and the voiding is audited", "APPROVAL_VOIDED" in {a["action"] for a in paudit},
          sorted({a["action"] for a in paudit}))
    call("POST", "/policies/" + pid + "/approve", {}, ciso)
    status, body = call("POST", "/policies/" + pid + "/transition", {"target": "Approved"}, ciso)
    check("re-approved, it moves to Approved", status == 200, (status, body.get("message")))
    status, body = call("PATCH", "/policies/" + pid, {"body": "Third text, slipped in."}, policy_editor)
    check("PL-6: approved text is not edited", status == 409 and "PL-6" in str(body.get("message")),
          (status, body.get("message")))
    _, ctls_now = call("GET", "/controls", token=analyst)
    status, body = call("POST", "/policies/" + pid + "/controls", {"id": ctls_now[0]["id"]}, analyst)
    check("an analyst cannot link a control to a policy", status == 403, status)
    status, body = call("POST", "/policies/" + pid + "/controls", {"id": ctls_now[0]["id"]}, policy_editor)
    check("the Policy Owner links one", status == 200, (status, body.get("message")))
    _, paudit = call("GET", "/audit?entity_type=policy&entity_id=" + pid, token=admin)
    check("and the link is in the audit trail", "POLICY_CONTROL_LINKED" in {a["action"] for a in paudit},
          sorted({a["action"] for a in paudit}))

    section("Exceptions: corrected by the requester, decided by somebody else (PE-6, PE-7)")
    _, pols_now = call("GET", "/policies", token=analyst)
    live = next(p for p in pols_now if p["lifecycle_state"] == "Active")
    ask = {"policy_id": live["id"], "title": "Regression: exception rules",
           "business_justification": "Test.", "risk_statement": "Regression.",
           "compensating_controls": "None needed.", "expiry_date": IN_30_DAYS}
    status, body = call("POST", "/exceptions", dict(ask, expiry_date=days_from_now(3650)), analyst)
    check("PE-1: a request cannot ask for ten years", status == 409 and "PE-1" in str(body.get("message")),
          (status, body.get("message")))
    status, exc = call("POST", "/exceptions", ask, analyst)
    check("an exception is requested", status == 201, (status, exc.get("message")))
    xid = exc.get("id")
    status, body = call("PATCH", "/exceptions/" + xid, {"title": "Edited by someone else"}, grc)
    check("PE-6: somebody else cannot edit the request", status == 403 and "PE-6" in str(body.get("message")),
          (status, body.get("message")))
    status, body = call("PATCH", "/exceptions/" + xid, {"title": "Regression: exception rules, corrected"}, analyst)
    check("the requester corrects their own request", status == 200, (status, body.get("message")))
    status, cexc = call("POST", "/exceptions", dict(ask, title="Regression: the CISO's own request"), ciso)
    status, body = call("POST", "/exceptions/" + cexc.get("id", nowhere) + "/transition", {"target": "Approved"}, ciso)
    check("PE-7: a requester does not approve their own exception",
          status == 409 and "PE-7" in str(body.get("message")), (status, body.get("message")))
    status, body = call("POST", "/exceptions/" + xid + "/transition", {"target": "Approved"}, ciso)
    check("the CISO approves the analyst's request", status == 200, (status, body.get("message")))
    status, body = call("PATCH", "/exceptions/" + xid, {"expiry_date": IN_90_DAYS}, analyst)
    check("PE-6: an approved exception's expiry is not edited afterwards",
          status == 409 and "PE-6" in str(body.get("message")), (status, body.get("message")))
    status, body = call("POST", "/exceptions/" + xid + "/transition", {"target": "Expired"}, ciso)
    check("nobody expires an exception by hand: the platform does, on its date",
          status == 409 and (body.get("detail") or {}).get("system_only") is True, (status, body))

    section("Threat models: edited by AppSec and the model's own owner; a sign-off covers what was signed")
    _, tms_now = call("GET", "/threat-models", token=appsec)
    seeded = next(t for t in tms_now if t["reference"] == "TM-001")
    status, tm = call("POST", "/threat-models", {
        "title": "Regression: sign-offs", "attack_surface_id": seeded["attack_surface_id"],
        "system_owner_id": seeded["system_owner_id"], "methodology": "STRIDE"}, analyst)
    check("an analyst cannot create a threat model", status == 403, status)
    status, tm = call("POST", "/threat-models", {
        "title": "Regression: sign-offs", "attack_surface_id": seeded["attack_surface_id"],
        "system_owner_id": seeded["system_owner_id"], "methodology": "STRIDE"}, appsec)
    check("AppSec creates one", status == 201, (status, tm.get("message")))
    mid = "/threat-models/" + tm.get("id", nowhere)
    call("POST", mid + "/transition", {"target": "Decomposition"}, appsec)
    status, body = call("POST", mid + "/components", {"name": "Edge", "component_type": "Process"}, grc)
    check("a GRC Engineer cannot add a component", status == 403, status)
    status, body = call("POST", mid + "/components", {
        "name": "Edge", "component_type": "Process", "data_classification": "Public"}, appsec)
    check("AppSec adds a component", status in (200, 201), (status, body.get("message")))
    _, tmd = call("GET", mid, token=appsec)
    comp = (tmd.get("components") or [{}])[0].get("id")
    call("POST", mid + "/transition", {"target": "Threat_Analysis"}, appsec)
    status, body = call("POST", mid + "/scenarios", {
        "component_id": comp, "category": "Tampering",
        "description": "Regression scenario.", "inherent_severity": "Low"}, appsec)
    check("AppSec adds a scenario", status in (200, 201), (status, body.get("message"), comp))
    _, tmd = call("GET", mid, token=appsec)
    scen = (tmd.get("scenarios") or [{}])[0]
    sid = mid + "/scenarios/" + scen.get("id", nowhere)
    status, body = call("POST", sid + "/accept", {
        "acceptance_expiry": IN_90_DAYS, "acceptance_rationale": "Low, accepted for the test."}, appsec)
    check("AppSec accepts a Low scenario locally", status == 200, (status, body.get("message")))
    _, tmd = call("GET", mid, token=appsec)
    scen = next(x for x in tmd["scenarios"] if x["id"] == scen["id"])
    _, me_appsec = call("GET", "/auth/me", token=appsec)
    check("ROLE-4: the record says who accepted it", scen.get("accepted_by") == me_appsec["id"],
          scen.get("accepted_by"))
    _, taudit = call("GET", "/audit?entity_type=threat_scenario&entity_id=" + scen["id"], token=admin)
    check("and the acceptance is audited", "SCENARIO_ACCEPTED" in {a["action"] for a in taudit},
          sorted({a["action"] for a in taudit}))
    status, body = call("PATCH", "/threat-models/" + seeded["id"] + "/scenarios/" + scen["id"],
                        {"status_rationale": "reached through the wrong model"}, appsec)
    check("a scenario is not reachable through another model's address", status == 404, status)
    for target in ("Mitigation_Design", "Review"):
        call("POST", mid + "/transition", {"target": target}, appsec)
    _, tmd = call("GET", mid, token=appsec)
    status, body = call("POST", mid + "/signoff", {"as_role": "appsec"}, appsec)
    _, tmd = call("GET", mid, token=appsec)
    check("AppSec signs the model in Review", tmd.get("lifecycle_state") == "Review" and bool(tmd.get("appsec_signoff_at")),
          (tmd.get("lifecycle_state"), status, body.get("message")))
    status, body = call("PATCH", sid, {"description": "Regression scenario, reworded after signing."}, appsec)
    _, tmd = call("GET", mid, token=appsec)
    check("TINV-13: changing a scenario after a signature clears the signature",
          status == 200 and not tmd.get("appsec_signoff_at") and "TINV-13" in str(tmd.get("signoff_stripped_reason")),
          (status, tmd.get("appsec_signoff_at"), tmd.get("signoff_stripped_reason")))
    status, body = call("PATCH", mid, {"system_owner_id": seeded["system_owner_id"]}, sysowner)
    status, body = call("PATCH", mid, {"appsec_partner_id": me_appsec["id"]}, sysowner)
    check("TM-OWN: the system owner does not reassign who owns the model",
          status == 403 and "TM-OWN" in str(body.get("message")), (status, body.get("message")))
    status, body = call("POST", mid + "/transition", {"target": "Abandoned", "reason": "Regression model."}, appsec)
    status, body = call("PATCH", sid, {"description": "Edited after the model was abandoned."}, appsec)
    check("PERM-7: an abandoned model is not edited", status == 409 and "PERM-7" in str(body.get("message")),
          (status, body.get("message")))

    section("Treatments: the plan is the analyst's, progress is the owner's (TRT-6, TRT-7, TRT-8)")
    delivery_user = _USERS_CACHE["delivery@example.com"]
    plan = {"title": "Regression: who may change a treatment", "description": "Test plan.",
            "treatment_owner_id": delivery_user, "target_date": IN_90_DAYS}
    status, body = call("POST", "/treatments", plan, delivery)
    check("a treatment owner cannot create a treatment", status == 403, status)
    status, trt = call("POST", "/treatments", plan, analyst)
    check("the analyst creates one", status == 201, (status, trt.get("message")))
    tid = "/treatments/" + trt.get("id", nowhere)
    status, body = call("PATCH", tid, {"target_date": days_from_now(700)}, delivery)
    check("its owner cannot move their own deadline", status == 403, (status, body.get("message")))
    status, body = call("PATCH", tid, {"evidence_ref": "EVID-owner"}, delivery)
    check("its owner can attach evidence", status == 200, (status, body.get("message")))
    status, body = call("POST", tid + "/checkins", {"status": "On_Track", "notes": "Not mine."}, grc)
    check("TRT-7: progress is reported by the owner, not by anyone", status == 403, status)
    status, body = call("POST", tid + "/checkins", {"status": "Finished_Honest", "notes": "x"}, delivery)
    check("TRT-7: a check-in status has to be a configured one", status == 409, (status, body.get("message")))
    status, body = call("POST", tid + "/checkins", {"status": "On_Track", "notes": "Started."}, delivery)
    check("the owner reports progress", status == 201, (status, body.get("message")))
    status, body = call("POST", tid + "/approvals", {"assigned_to": auditor_user.get("id")}, analyst)
    check("TRT-8: the requester cannot name an approver with no authority",
          status == 409 and "TRT-8" in str(body.get("message")), (status, body.get("message")))
    status, body = call("POST", tid + "/approvals", {}, analyst)
    check("TRT-8: an approval request names who decides it", status == 409, (status, body.get("message")))
    status, body = call("POST", tid + "/validate", {"notes": "Feasible."}, grc)
    check("the GRC Engineer validates the plan", status == 200 and body.get("grc_eng_validated") is True,
          (status, body.get("message")))
    status, body = call("PATCH", tid, {"description": "A different plan."}, analyst)
    check("changing the plan after validation withdraws the validation",
          status == 200 and body.get("grc_eng_validated") is False, (status, body.get("grc_eng_validated")))
    call("POST", tid + "/validate", {"notes": "Feasible again."}, grc)
    status, body = call("POST", tid + "/transition", {"target": "Validated"}, grc)
    status, body = call("PATCH", tid, {"description": "Changed once Validated."}, analyst)
    check("TRT-6: the plan is frozen once it leaves Proposed",
          status == 409 and "TRT-6" in str(body.get("message")), (status, body.get("message")))
    status, body = call("POST", tid + "/transition", {"target": "Cancelled", "reason": "Regression."}, ciso)
    status2, body2 = call("POST", tid + "/transition", {"target": "Cancelled", "reason": "Again."}, ciso)
    check("a cancelled treatment cannot be cancelled again", status == 200 and status2 == 409, (status, status2))
    status, body = call("PATCH", tid, {"evidence_ref": "after the end"}, delivery)
    check("PERM-7: a cancelled treatment is not edited", status == 409 and "PERM-7" in str(body.get("message")),
          (status, body.get("message")))

    section("RESIDUAL.4: governance approval is recorded by the approver")
    _, risks_end = call("GET", "/risks", token=analyst)
    in_residual = next((r for r in risks_end if r["lifecycle_state"] == "Evidence_Residual"), None)
    check("a risk is in Evidence_Residual to test with", in_residual is not None)
    rid = "/risks/" + (in_residual or {}).get("id", nowhere)
    status, body = call("PATCH", rid, {"gate_governance_approved": True}, analyst)
    check("the analyst can no longer tick governance approval", status == 422, status)
    status, body = call("POST", rid + "/residual/approve", {}, analyst)
    check("nor record it in the owner's place", status == 403, status)
    _, rdet = call("GET", rid, token=analyst)
    owner_email = next(u["email"] for u in all_users if u["id"] == rdet["risk_owner_id"])
    status, body = call("POST", rid + "/residual/approve", {}, login(owner_email))
    check("the risk's own owner records it, with their name",
          status == 200 and body.get("governance_approved_by") == rdet["risk_owner_id"],
          (status, body.get("message")))

    section("PERM-7 and the engine: finished records stay finished")
    closed = next((r for r in risks_end if r["lifecycle_state"] == "Closed"), None)
    if closed is None:
        target_risk = next(r for r in risks_end if r["lifecycle_state"] not in ("Closed",))
        sql("UPDATE risks SET lifecycle_state = 'Closed', phase = 7 WHERE id = :id", id=target_risk["id"])
        closed = target_risk
    status, body = call("PATCH", "/risks/" + closed["id"], {"title": "Edited after closure"}, analyst)
    check("a closed risk is not edited", status == 409 and "PERM-7" in str(body.get("message")),
          (status, body.get("message")))
    status, body = call("POST", "/risks/" + closed["id"] + "/comments", {"body": "Still discussable."}, analyst)
    check("but it can still be discussed", status == 201, status)

    section("USR-8 and USR-4: passwords and leavers")
    _, admin_me2 = call("GET", "/auth/me", token=admin)
    status, body = call("POST", "/users/" + admin_me2["id"] + "/password", {"password": "taken-over-123"}, ciso)
    check("USR-8: a CISO cannot reset an Admin's password", status == 403 and "USR-8" in str(body.get("message")),
          (status, body.get("message")))
    status, body = call("POST", "/auth/login", {"email": "walk.auditor@example.com", "password": auditor_pw})
    second_session = body.get("token")
    status, body = call("POST", "/auth/password",
                        {"current_password": "not-it", "new_password": auditor_pw_changed}, auditor)
    check("changing your own password needs the current one", status == 403, status)
    # Token times are whole seconds, so let the clock move before the change.
    import time as _time
    _time.sleep(1.1)
    status, body = call("POST", "/auth/password",
                        {"current_password": auditor_pw, "new_password": auditor_pw_changed}, auditor)
    check("with it, the password changes and a new session is returned", status == 200 and body.get("token"), status)
    status, _ = call("GET", "/auth/me", token=body.get("token"))
    check("the new session works", status == 200, status)
    status, body = call("GET", "/auth/me", token=second_session)
    check("every other session the account had is ended",
          status == 403 and body.get("code") == "not_authenticated", (status, body))
    _time.sleep(1.1)
    call("POST", "/users/" + auditor_user["id"] + "/password", {"password": auditor_pw_reset}, admin)
    status, body = call("GET", "/auth/me", token=auditor)
    check("an Admin's reset ends the account's sessions too", status == 403, status)
    status, leaver = call("POST", "/users", {"email": "gone.owner@example.com", "full_name": "Gone Owner",
                                             "password": "gone-owner-123", "roles": ["Policy_Owner"]}, admin)
    call("POST", "/users/" + leaver["id"] + "/deactivate", {"reason": "left"}, admin)
    status, body = call("PATCH", "/policies/" + live["id"], {"policy_owner_id": leaver["id"]}, policy_editor)
    check("USR-4: a deactivated person is not named as an owner",
          status == 409 and "USR-4" in str(body.get("message")), (status, body.get("message")))

    section("Compliance and the scheduled jobs are not open to everyone")
    status, body = call("POST", "/engine/jobs/run", {}, analyst)
    check("an analyst cannot run the scheduled jobs", status == 403, status)
    _, fws = call("GET", "/compliance/frameworks", token=grc)
    adopted = next(f for f in fws["frameworks"] if f["adopted"])
    status, body = call("POST", "/compliance/frameworks/" + adopted["framework_id"] + "/adoption",
                        {"adopted": False}, analyst)
    check("an analyst cannot drop a framework", status == 403, status)
    _, assets_now = call("GET", "/assets", token=analyst)
    scoped = next(a for a in assets_now if a.get("compliance_scopes"))
    status, body = call("POST", "/compliance/assets/" + scoped["id"] + "/scopes", {"compliance_scopes": []}, grc)
    check("a GRC Engineer cannot clear an asset's compliance scope (PERM-1)", status == 403, status)
    status, body = call("POST", "/compliance/assets/" + scoped["id"] + "/scopes",
                        {"compliance_scopes": scoped["compliance_scopes"]}, control_analyst)
    check("the Control Analyst sets it", status == 200, (status, body.get("message")))

    section("USR-9: guessing a password locks the account for a while")
    victim_pw, victim_pw_reset = new_password(), new_password()
    status, victim = call("POST", "/users", {"email": "lock.me@example.com", "full_name": "Lock Me",
                                             "password": victim_pw, "roles": ["Auditor"]}, admin)
    for _ in range(5):
        status, body = call("POST", "/auth/login", {"email": "lock.me@example.com", "password": "wrong"})
    check("five wrong passwords are each refused", status == 403, status)
    status, body = call("POST", "/auth/login", {"email": "lock.me@example.com", "password": victim_pw})
    check("then even the right password is refused, naming USR-9",
          status == 403 and "USR-9" in str(body.get("message")), (status, body.get("message")))
    _, lock_audit = call("GET", "/audit?entity_type=user&entity_id=" + victim["id"], token=admin)
    check("the lock is in the audit trail", "ACCOUNT_LOCKED" in {a["action"] for a in lock_audit})
    call("POST", "/users/" + victim["id"] + "/password", {"password": victim_pw_reset}, admin)
    status, body = call("POST", "/auth/login", {"email": "lock.me@example.com", "password": victim_pw_reset})
    check("an Admin's reset clears the lock", status == 200, (status, body.get("message")))

    section("Complexity profiles: Low, Medium and High over one engine (PRF-1..7)")
    admin = login("admin@example.com")
    _, prof = call("GET", "/engine/profile", token=analyst)
    check("an installation starts on High, with every module and rule on and no automatic step",
          prof.get("profile") == "High" and all(m["on"] for m in prof["modules"])
          and prof["relaxed_rules"] == [] and not any(a["on"] for a in prof["automatic"]), prof.get("profile"))
    check("the three presets are served with what each switches", set(prof.get("presets", {})) == {"Low", "Medium", "High"})
    status, _ = call("PUT", "/engine/profile", {"profile": "Low"}, analyst)
    check("only an Admin changes the profile", status == 403, status)
    status, body = call("PUT", "/engine/profile",
                        {"profile": "Low", "overrides": {"switches": {"AINV-2": False}}}, admin)
    check("a rule that keeps records true cannot be switched off by any profile (PRF-1)",
          status == 409 and "PRF-1" in str(body.get("message")), (status, body.get("message")))
    status, body = call("PUT", "/engine/profile", {"profile": "Tiny"}, admin)
    check("an unknown profile is refused, naming the three", status == 409 and "Low" in str(body.get("message")), status)
    status, body = call("PUT", "/engine/profile", {"profile": "Low", "dry_run": True}, admin)
    check("a dry run shows what a change would do without making it (PRF-7)",
          status == 200 and body.get("saved") is False
          and {"threat", "policy"} <= {m["module"] for m in body["impact"]["modules_hidden"]}, (status, body.get("impact")))
    _, prof = call("GET", "/engine/profile", token=analyst)
    check("and nothing changed", prof.get("profile") == "High", prof.get("profile"))

    waiting = {w["entity"]: w for w in body["impact"].get("waiting_at_automatic_steps", [])}
    check("the dry run counts the records waiting at a step it makes automatic",
          waiting.get("risk", {}).get("count", 0) >= 1 and "Preconditions" in waiting["risk"]["states"], waiting)

    status, body = call("PUT", "/engine/profile", {"profile": "Low"}, admin)
    check("an Admin moves the installation to Low", status == 200 and body.get("saved") is True, (status, body.get("message")))
    advanced = body.get("impact", {}).get("advanced", [])
    check("records already waiting at a step made automatic move on when the profile is applied (PRF-3)",
          len(advanced) >= 1, advanced)
    stuck, explanations = [], []
    for r in call("GET", "/risks", token=analyst)[1]:
        if r["lifecycle_state"] not in ("Intake", "Preconditions", "Readout"):
            continue
        _, gates = call("GET", "/risks/" + r["id"] + "/gates", token=analyst)
        if any(g.get("automatic") and g.get("passed") for g in gates):
            stuck.append(r["reference"])
        explanations += [c["detail"] for g in gates for c in g["checks"] if not c["passed"]]
    check("and none is left sitting at an automatic step whose conditions hold", stuck == [], stuck)
    check("a failing check's explanation leaves out what a relaxed rule would have asked (PRF-2)",
          not any("(SEP-1)" in d for d in explanations), [d for d in explanations if "SEP-1" in d])
    status, jobs = call("POST", "/engine/jobs/run", {}, ciso)
    check("the scheduled jobs offer waiting records their automatic step too",
          status == 200 and "automatic_steps" in jobs and jobs.get("failed") == {}, (status, jobs.get("failed")))
    status, body = call("GET", "/policies", token=analyst)
    check("a module switched off is not served (PRF-4)", status == 404 and body.get("code") == "module_off", (status, body))
    status, _ = call("GET", "/threat-models", token=analyst)
    check("threat modelling is off in Low", status == 404, status)
    status, _ = call("GET", "/compliance/frameworks", token=analyst)
    check("compliance stays on in Low", status == 200, status)
    _, gov = call("GET", "/config/governance", token=analyst)
    check("the interface is told which modules to show", gov.get("engine", {}).get("modules") == ["compliance"], gov.get("engine"))
    check("and which rules are relaxed, so no page words them as required",
          "SEP-1" in gov["engine"].get("relaxed_rules", []), gov.get("engine"))
    _, machines_now = call("GET", "/engine/machines", token=analyst)
    intake = next(t for t in machines_now["risk"]["transitions"] if t["gate"] == "GATE_INTAKE_COMPLETE")
    scoring = next(t for t in machines_now["risk"]["transitions"] if t["gate"] == "GATE_PRECONDITIONS_MET")
    check("the Engine page is drawn from the profile in force: automatic steps are marked",
          intake["automatic"] is True and machines_now["policy"]["module_on"] is False, intake)
    check("and so are the checks it relaxes",
          next(p for p in scoring["preconditions"] if p["id"] == "RINV-8.4")["relaxed"] is True
          and next(p for p in scoring["preconditions"] if p["id"] == "RINV-8.1")["relaxed"] is False)
    _, catalogue = call("GET", "/engine/invariants", token=analyst)
    by_id = {i["id"]: i for i in catalogue["all"]}
    check("separation of duties is relaxed in Low; AINV-2 and RINV-5 never are",
          by_id["SEP-1"]["relaxed"] and not by_id["AINV-2"]["relaxed"] and not by_id["RINV-5"]["relaxed"])
    _, cascade_list = call("GET", "/engine/cascades", token=analyst)
    on = {c["event"]: c["on"] for c in cascade_list["events"]}
    check("optional cascades are off in Low, the ones that keep records true are not",
          on.get("risk.admitted") is False and on.get("control.failed") is True, on)

    sysowner_token = login("sysowner@example.com")
    _, so_me = call("GET", "/auth/me", token=sysowner_token)
    status, _ = call("PATCH", "/users/" + so_me["id"],
                     {"roles": sorted(set(so_me["roles"]) | {"Risk_Stakeholder"})}, admin)
    status, solo = call("POST", "/risks", {
        "title": "One-person risk", "cause": "A single admin account", "threat_event": "It is phished",
        "vulnerability": "No second factor", "impact_statement": "Customer payments stop for a day",
        "risk_owner_id": so_me["id"], "risk_stakeholder_id": so_me["id"]}, analyst)
    check("in Low one person can own a risk and oversee it (SEP-1 relaxed)", status == 201, (status, solo))
    _, solo = call("GET", "/risks/" + solo["id"], token=analyst)
    check("and a complete risk passes Intake by itself (PRF-3)", solo.get("lifecycle_state") == "Preconditions",
          solo.get("lifecycle_state"))
    _, trail = call("GET", "/audit?entity_type=risk&entity_id=" + solo["id"], token=admin)
    auto = [a for a in trail if a["action"] == "STATE_TRANSITION"]
    check("the automatic step is a real, audited transition, marked as taken by the platform",
          auto and "automatic" in auto[0]["changed_fields"], [a["changed_fields"].get("gate") for a in auto])
    _, gates = call("GET", "/risks/" + solo["id"] + "/gates", token=analyst)
    gate_rows = gates if isinstance(gates, list) else gates.get("gates", [])
    relaxed_checks = [c for g in gate_rows for c in g.get("checks", []) if c.get("relaxed")]
    check("a relaxed check is reported as not required, never as met (PRF-2)",
          any(c["id"] == "RINV-8.4" and "Not required" in c["detail"] for c in relaxed_checks), relaxed_checks)
    try:
        sql("UPDATE risks SET title = title WHERE id = :id", id=solo["id"])
        direct_ok = True
    except Exception:
        direct_ok = False
    check("the database follows the profile too: a direct write is allowed in Low (PRF-6)", direct_ok)

    # A team of one takes a mitigated risk all the way to Monitoring: no
    # treatment records, no forum, no second approver, and every rule that
    # keeps the record true still applied.
    _, analyst_me = call("GET", "/auth/me", token=analyst)
    _, walk = call("POST", "/risks", {
        "title": "Solo lifecycle", "cause": "Shared admin password", "threat_event": "It leaks",
        "vulnerability": "No rotation", "impact_statement": "Customer data is exposed",
        "tier": "Tier_2", "tier_rationale": "One business process",
        "risk_owner_id": so_me["id"], "risk_stakeholder_id": so_me["id"],
        "risk_analyst_id": analyst_me["id"]}, analyst)
    call("PATCH", "/risks/" + walk["id"], {"pre_true_risk_confirmed": True}, analyst)
    _, walk_now = call("GET", "/risks/" + walk["id"], token=analyst)
    check("confirming the last precondition starts scoring by itself; no control evidence is needed in Low",
          walk_now["lifecycle_state"] == "Scoring", walk_now["lifecycle_state"])
    call("POST", "/risks/" + walk["id"] + "/score/inherent", {
        "impact": 4, "likelihood": 3, "impact_justification": "Regulatory exposure",
        "likelihood_justification": "Seen at peers"}, analyst)
    call("POST", "/risks/" + walk["id"] + "/transition", {"target": "Treatment"}, analyst)
    call("POST", "/risks/" + walk["id"] + "/treatment-decision",
         {"treatment_strategy": "Mitigate", "control_framework_mapping": "AC-2"}, analyst)
    status, body = call("POST", "/risks/" + walk["id"] + "/transition", {"target": "Readout"}, analyst)
    _, walk_now = call("GET", "/risks/" + walk["id"], token=analyst)
    check("with treatment plans off, the strategy is the plan, and readout is passed through",
          status == 200 and walk_now["lifecycle_state"] == "Evidence_Residual", (status, body.get("message"), walk_now["lifecycle_state"]))
    status, body = call("POST", "/risks/" + walk["id"] + "/residual/unlock", {}, analyst)
    check("residual stays locked until the analyst confirms the mitigation, with evidence",
          status == 409 and "RESIDUAL.1" in str(body.get("message")) and "RESIDUAL.2" in str(body.get("message")),
          (status, body.get("message")))
    call("PATCH", "/risks/" + walk["id"], {"gate_mitigations_implemented": True, "gate_evidence_provided": True,
                                           "evidence_ref": "CHG-1042", "gate_effectiveness_confirmed": True}, analyst)
    status, _ = call("POST", "/risks/" + walk["id"] + "/residual/unlock", {}, analyst)
    call("POST", "/risks/" + walk["id"] + "/score/residual", {
        "residual_impact": 4, "residual_likelihood": 3, "residual_impact_rationale": "Unchanged",
        "residual_likelihood_rationale": "No control credit claimed"}, analyst)
    status, body = call("POST", "/risks/" + walk["id"] + "/transition", {"target": "Monitoring"}, analyst)
    check("and one person reaches Monitoring without a governance approver",
          status == 200, (status, body.get("message")))

    status, body = call("PUT", "/engine/profile", {"profile": "High", "dry_run": True}, admin)
    breaking = {b["rule"]: b for b in body["impact"]["records_breaking_new_rules"]}
    check("tightening lists the records that break a rule being switched back on (PRF-7)",
          solo["reference"] in breaking.get("SEP-1", {}).get("records", []), body["impact"]["records_breaking_new_rules"])
    status, body = call("PUT", "/engine/profile", {"profile": "High"}, admin)
    check("and High is restored", status == 200 and body.get("profile") == "High", status)
    try:
        sql("UPDATE risks SET title = title WHERE id = :id", id=solo["id"])
        refused = False
    except Exception as exc:
        refused = "SEP-1" in str(exc)
    check("back on High, the database refuses that record until it is put right", refused)
    sql("UPDATE risks SET risk_stakeholder_id = (SELECT id FROM users WHERE email = 'ciso@example.com') "
        "WHERE id IN (:a, :b)", a=solo["id"], b=walk["id"])
    status, _ = call("GET", "/policies", token=analyst)
    check("a module switched back on returns with its records", status == 200, status)
    status, body = call("PUT", "/engine/profile", {
        "profile": "High", "overrides": {"modules": {"threat": False}, "automatic": {"risk.GATE_INTAKE_COMPLETE": True}}}, admin)
    check("an override changes one switch on top of a preset",
          status == 200 and body.get("overrides") == {"modules": {"threat": False}, "automatic": {"risk.GATE_INTAKE_COMPLETE": True}}
          and not next(m for m in body["modules"] if m["key"] == "threat")["on"], body.get("overrides"))
    _, trail = call("GET", "/audit?entity_type=engine_profile", token=admin)
    check("every profile change is audited", len([a for a in trail if a["action"] == "PROFILE_CHANGED"]) >= 3, len(trail))
    call("PUT", "/engine/profile", {"profile": "High"}, admin)

    section("Frameworks are made, versioned and retired in the platform (CFV-3, CFV-4, ADO-4)")
    status, _ = call("POST", "/compliance/frameworks",
                     {"framework_id": "ACME-CTRL-1", "name": "Acme controls", "version": "1"}, analyst)
    check("an analyst cannot create a framework", status == 403, status)
    status, acme = call("POST", "/compliance/frameworks",
                        {"framework_id": "ACME-CTRL-1", "name": "Acme controls", "version": "1"}, grc)
    check("a GRC Engineer creates one, as a draft made in the platform",
          status == 201 and acme.get("status") == "Draft" and acme.get("source") == "platform", (status, acme))
    status, _ = call("POST", "/compliance/frameworks",
                     {"framework_id": "acme-ctrl-1", "name": "Again", "version": "1"}, grc)
    check("its id is unique, whatever the case", status == 409, status)
    status, ac1 = call("POST", "/compliance/frameworks/ACME-CTRL-1/requirements",
                       {"ref": "AC-1", "title": "Access is reviewed"}, grc)
    check("a requirement is added to the draft", status == 201, (status, ac1))
    status, body = call("POST", "/compliance/frameworks/ACME-CTRL-1/requirements",
                        {"ref": "AC-1", "title": "Twice"}, grc)
    check("a ref is used once per framework", status == 409, status)
    status, body = call("POST", "/compliance/frameworks/ACME-CTRL-1/requirements/import", {
        "format": "csv",
        "content": "Control ID,Name,Description,Domain\n"
                   "AC-1,Access is reviewed quarterly,Every quarter.,Access\n"
                   "AC-2,Leavers lose access,Within a day.,Access\n"
                   "AC-3,Backups are tested,Monthly.,Resilience\n"}, grc)
    check("a spreadsheet's columns are recognised by their usual names, adding new refs and updating known ones",
          status == 200 and body == {"added": 2, "updated": 1}, (status, body))
    status, body = call("POST", "/compliance/frameworks/ACME-CTRL-1/requirements/import",
                        {"format": "csv", "content": "Notes,Owner\nX,Y\n"}, grc)
    check("a CSV without a ref and a title column is refused, naming what is missing",
          status == 409 and "ref, title" in str(body.get("message")), (status, body.get("message")))
    _, reqs = call("GET", "/compliance/frameworks/ACME-CTRL-1/requirements", token=grc)
    by_ref = {r["ref"]: r for r in reqs["requirements"]}
    check("the imported text and category are kept",
          by_ref.get("AC-2", {}).get("requirement_text") == "Within a day." and by_ref["AC-2"]["category"] == "Access",
          by_ref.get("AC-2"))
    status, _ = call("PATCH", "/compliance/requirements/" + by_ref["AC-3"]["id"], {"title": "Restores are tested"}, grc)
    check("a draft's requirement is edited", status == 200, status)
    status, _ = call("DELETE", "/compliance/requirements/" + by_ref["AC-3"]["id"], token=grc)
    check("and removed", status == 200, status)
    _, controls = call("GET", "/controls", token=analyst)
    objective = controls[0]
    status, body = call("POST", "/compliance/requirements/" + by_ref["AC-1"]["id"] + "/controls",
                        {"objective_id": objective["id"], "coverage_level": "Full"}, grc)
    check("no coverage is asserted against a draft (CFV-3)",
          status == 409 and "CFV-3" in str(body.get("message")), (status, body.get("message")))
    status, body = call("POST", "/compliance/frameworks/ACME-CTRL-1/adoption", {"adopted": True}, grc)
    check("adopting the draft publishes it", status == 200 and body.get("status") == "Published", (status, body))
    status, body = call("POST", "/compliance/frameworks/ACME-CTRL-1/requirements", {"ref": "AC-9", "title": "Late"}, grc)
    check("a published framework's requirements are frozen (CFV-3)",
          status == 409 and "CFV-3" in str(body.get("message")), (status, body.get("message")))
    status, _ = call("PATCH", "/compliance/requirements/" + by_ref["AC-1"]["id"], {"title": "Quietly changed"}, grc)
    check("including their wording", status == 409, status)
    status, _ = call("PATCH", "/compliance/frameworks/ACME-CTRL-1", {"version": "1.1"}, grc)
    check("and its version (AINV-7)", status == 409, status)
    status, link = call("POST", "/compliance/requirements/" + by_ref["AC-1"]["id"] + "/controls",
                        {"objective_id": objective["id"], "coverage_level": "Full"}, grc)
    check("coverage is asserted against the published framework", status in (200, 201), (status, link))
    asset = next(a for a in assets_now if a.get("compliance_scopes"))
    status, _ = call("POST", "/compliance/assets/" + asset["id"] + "/scopes",
                     {"compliance_scopes": asset["compliance_scopes"] + ["ACME-CTRL-1"]}, control_analyst)
    check("an asset declares it in scope", status == 200, status)

    status, v2 = call("POST", "/compliance/frameworks/ACME-CTRL-1/versions",
                      {"framework_id": "ACME-CTRL-2", "version": "2"}, grc)
    check("a new version starts as a draft copy of the old (CFV-4)",
          status == 201 and v2.get("status") == "Draft" and v2.get("requirements") == 2
          and v2.get("replaces") == "ACME-CTRL-1", (status, v2))
    status, body = call("POST", "/compliance/frameworks/ACME-CTRL-1/versions",
                        {"framework_id": "ACME-CTRL-2b", "version": "2b"}, grc)
    check("one draft new version at a time", status == 409 and "CFV-4" in str(body.get("message")), status)
    _, reqs2 = call("GET", "/compliance/frameworks/ACME-CTRL-2/requirements", token=grc)
    v2_refs = {r["ref"]: r for r in reqs2["requirements"]}
    call("DELETE", "/compliance/requirements/" + v2_refs["AC-2"]["id"], token=grc)
    call("POST", "/compliance/frameworks/ACME-CTRL-2/requirements", {"ref": "AC-4", "title": "Keys rotate"}, grc)
    status, body = call("POST", "/compliance/frameworks/ACME-CTRL-2/adoption", {"adopted": True}, grc)
    check("adopting the new version replaces the old one",
          status == 200 and body.get("replaced") == "ACME-CTRL-1", (status, body))
    check("the link on an unchanged ref is carried across", body.get("links_carried") == 1, body)
    check("and the assets in the old version's scope move to the new one",
          asset["name"] in (body.get("assets_moved") or []), body)
    _, reqs2 = call("GET", "/compliance/frameworks/ACME-CTRL-2/requirements", token=grc)
    new_ac1 = next(r for r in reqs2["requirements"] if r["ref"] == "AC-1")
    check("the carried link names where it came from, and the position starts again at Not Assessed",
          [lk["objective_id"] for lk in new_ac1["links"]] == [objective["id"]]
          and "ACME-CTRL-1" in (new_ac1["links"][0].get("rationale") or "")
          and new_ac1["state"] == "Not_Assessed", new_ac1)
    _, assets_listed = call("GET", "/assets", token=analyst)
    asset_after = next(a for a in assets_listed if a["id"] == asset["id"])
    check("the asset now declares the new version and not the old",
          "ACME-CTRL-2" in asset_after.get("compliance_scopes", [])
          and "ACME-CTRL-1" not in asset_after.get("compliance_scopes", []), asset_after.get("compliance_scopes"))
    _, listed = call("GET", "/compliance/frameworks", token=analyst)
    check("the old version is retired, and out of the list by default",
          "ACME-CTRL-1" not in {f["framework_id"] for f in listed["frameworks"]})
    _, everything = call("GET", "/compliance/frameworks?include_retired=true", token=analyst)
    old = next(f for f in everything["frameworks"] if f["framework_id"] == "ACME-CTRL-1")
    check("but kept, retired and no longer adopted (ADO-4)",
          old["status"] == "Retired" and old["adopted"] is False, old)
    status, body = call("POST", "/compliance/frameworks/ACME-CTRL-1/adoption", {"adopted": True}, grc)
    check("a retired framework cannot be adopted", status == 409 and "ADO-4" in str(body.get("message")), status)
    status, body = call("POST", "/compliance/frameworks/ACME-CTRL-1/restore", {}, grc)
    check("nor restored while the version that replaced it is in use",
          status == 409 and "ACME-CTRL-2" in str(body.get("message")), (status, body.get("message")))
    status, body = call("POST", "/compliance/frameworks/ACME-CTRL-2/retire", {}, grc)
    check("an adopted framework is dropped before it can be retired",
          status == 409 and "ADO-4" in str(body.get("message")), status)
    _, trail = call("GET", "/audit?entity_type=compliance_framework&entity_id=" + v2["id"], token=grc)
    check("publishing and the carry-over are audited",
          {"PUBLISH", "CARRY_OVER", "VERSION"} <= {a["action"] for a in trail}, {a["action"] for a in trail})

    status, mini = call("POST", "/compliance/frameworks/import", {"format": "yaml", "content": (
        "id: MINI-1\nname: A small framework\nversion: '1'\nauthority: Us\n"
        "requirements:\n  - { ref: M-1, title: One }\n  - { ref: M-2, title: Two, requirement_text: Words. }\n")}, grc)
    check("a whole framework is imported from a catalogue-format YAML file",
          status == 201 and mini.get("requirements") == 2 and mini.get("status") == "Draft", (status, mini))
    status, body = call("POST", "/compliance/frameworks/import",
                        {"format": "yaml", "content": "id: BAD\nname: x\nversion: 1\nrequirements:\n  - { title: no ref }\n"}, grc)
    check("one with a requirement missing its ref is refused", status == 409 and "no ref" in str(body.get("message")), status)
    status, body = call("POST", "/compliance/frameworks/MINI-1/retire", {}, grc)
    check("a framework nothing refers to is deleted rather than retired", status == 200 and body.get("deleted") is True, body)

    status, body = call("POST", "/compliance/frameworks/ISO-27001-2022/requirements/import", {
        "format": "csv", "content": "ref,title,text\nA.5.1,Policies for information security,From our licensed copy.\n"}, grc)
    check("a licensed framework that shipped empty takes its text from the organisation's own copy (LIC-4)",
          status == 200 and body.get("added") == 1, (status, body))
    status, body = call("POST", "/compliance/frameworks/ISO-27001-2022/adoption", {"adopted": True}, grc)
    check("and can then be adopted: imported text no longer trips AINV-6", status == 200, (status, body.get("message")))
    import app.main  # noqa: F401  (registers every model before the loader runs)
    from app.core.db import SessionLocal as _Session
    from app.modules.compliance.loader import load_catalogues as _load

    def reload_catalogues():
        with _Session() as db:
            _load(db)
            db.commit()

    reload_catalogues()
    _, after_boot = call("GET", "/compliance/frameworks", token=grc)
    iso = next(f for f in after_boot["frameworks"] if f["framework_id"] == "ISO-27001-2022")
    check("an adoption made in the platform survives the catalogue being loaded again at restart",
          iso["adopted"] is True and iso["requirements"] == 1, iso)
    call("POST", "/compliance/frameworks/ISO-27001-2022/adoption", {"adopted": False}, grc)
    status, body = call("POST", "/compliance/frameworks/ISO-27001-2022/retire", {}, grc)
    check("a catalogue file's framework is retired, never deleted, since the file would bring it back",
          status == 200 and body.get("deleted") is False, body)
    reload_catalogues()
    _, after_boot = call("GET", "/compliance/frameworks?include_retired=true", token=grc)
    iso = next(f for f in after_boot["frameworks"] if f["framework_id"] == "ISO-27001-2022")
    check("and stays retired when the catalogue is loaded again", iso["status"] == "Retired", iso)
    status, _ = call("POST", "/compliance/frameworks/ISO-27001-2022/restore", {}, grc)
    check("until it is restored", status == 200, status)

    section("Two people act on one record at the same moment")
    import threading

    _, race_risk = call("POST", "/risks", {"title": "Concurrency probe"}, analyst)
    # Six people raise a risk at once: every one gets its own reference.
    made = []
    def raise_one(n):
        made.append(call("POST", "/risks", {"title": "Concurrent risk " + str(n)}, analyst))
    threads = [threading.Thread(target=raise_one, args=(n,)) for n in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    refs = [b.get("reference") for st, b in made if st == 201]
    check("six risks raised at once all succeed", len(refs) == 6, [st for st, _ in made])
    check("and no two share a reference", len(set(refs)) == 6, sorted(refs))
    # Two people decide one exception at once: exactly one decision stands.
    status, twin = call("POST", "/exceptions", {
        "policy_id": live["id"], "title": "Concurrency: decided twice",
        "business_justification": "Test.", "risk_statement": "Regression.",
        "compensating_controls": "None needed.", "expiry_date": IN_30_DAYS}, analyst)
    outcomes = []
    def decide(target, token):
        outcomes.append((target, call("POST", "/exceptions/" + twin["id"] + "/transition",
                                      {"target": target, "reason": "Decided concurrently."}, token)[0]))
    threads = [threading.Thread(target=decide, args=("Approved", ciso)),
               threading.Thread(target=decide, args=("Rejected", admin))]
    [t.start() for t in threads]
    [t.join() for t in threads]
    check("of an approval and a rejection fired together, exactly one succeeds",
          sorted(code for _, code in outcomes) == [200, 409], outcomes)
    _, twin_now = call("GET", "/exceptions/" + twin["id"], token=ciso)
    winner = next(t for t, code in outcomes if code == 200)
    check("and the record is in the state the winner chose",
          twin_now.get("lifecycle_state") == winner, (twin_now.get("lifecycle_state"), winner))

    section("Audit trail captured the whole run")
    status, audit = call("GET", "/audit?limit=500", token=ciso)
    actions = {a["action"] for a in audit}
    check("state transitions audited", "STATE_TRANSITION" in actions, actions)
    check("CE assessments audited", "CONTROL_TEST" in actions, actions)
    transition_entries = [a for a in audit if a["action"] == "STATE_TRANSITION"]
    check(
        "gate evaluation recorded with each transition",
        any("gate_evaluation" in a["changed_fields"] for a in transition_entries),
    )
    check(
        "cascade effects recorded with each transition",
        any(a["changed_fields"].get("cascades") for a in transition_entries),
    )

    print("\n" + "=" * 62)
    print("passed: " + str(len(PASSED)) + "   failed: " + str(len(FAILED)))
    if FAILED:
        print("\nfailures:")
        for f in FAILED:
            print("  - " + f)
    print("=" * 62)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
