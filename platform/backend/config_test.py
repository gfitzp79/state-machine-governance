"""Governance configuration tests.

A misconfigured operating model is a governance defect. These tests prove the
loader refuses one at boot rather than scoring risks against a broken model, and
that a valid change actually takes effect end to end.

    docker compose exec api python config_test.py
"""

from __future__ import annotations

import copy
import sys


from app.core.governance import ConfigError, GovernanceConfig, load_governance

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: object = "") -> None:
    if condition:
        PASSED.append(name)
        print("  PASS  " + name)
    else:
        FAILED.append(name)
        print("  FAIL  " + name + ("  ->  " + str(detail) if detail else ""))


def section(title: str) -> None:
    print("\n" + title)
    print("-" * len(title))


def build(mutate) -> tuple[GovernanceConfig | None, str]:
    """Apply a mutation to the shipped config and try to construct it."""
    raw = copy.deepcopy(load_governance().raw)
    mutate(raw)
    try:
        return GovernanceConfig(raw, "test"), ""
    except ConfigError as exc:
        return None, str(exc)


def rejects(name: str, mutate, expected_fragment: str) -> None:
    config, message = build(mutate)
    if config is not None:
        check(name, False, "the invalid configuration was accepted")
        return
    check(name, expected_fragment.lower() in message.lower(), message.splitlines()[:3])


def accepts(name: str, mutate, assertion=None) -> None:
    config, message = build(mutate)
    if config is None:
        check(name, False, message.splitlines()[:3])
        return
    check(name, assertion(config) if assertion else True)


def main() -> int:
    section("The shipped configuration is valid")
    base = load_governance()
    check("config/governance.yml loads", base is not None)
    check("five rating bands", len(base.rating_bands) == 5, len(base.rating_bands))
    check("bands cover 1-25", base.rating_bands[-1][0] == 1 and base.rating_bands[0][1] == 25)
    check("Critical is not acceptable", not base.acceptance_rules["Critical"]["acceptable"])

    section("Invalid appetite models are refused at boot")

    def gap(raw):
        raw["scoring"]["rating_bands"][2]["min"] = 11  # leaves score 10 unrated

    rejects("a gap in the bands is refused", gap, "leaves these scores unrated")

    def overlap(raw):
        raw["scoring"]["rating_bands"][1]["min"] = 10  # High now overlaps Moderate

    rejects("overlapping bands are refused", overlap, "more than one band")

    def renamed(raw):
        raw["scoring"]["rating_bands"][0]["rating"] = "Catastrophic"

    rejects("renaming a band is refused", renamed, "band names are not")

    def acceptable_but_zero(raw):
        raw["acceptance"]["High"]["max_days"] = 0

    rejects(
        "an acceptable band with no window is refused",
        acceptable_but_zero,
        "give it a positive window",
    )

    section("Invalid control effectiveness models are refused")

    def unvalidated_buys_reduction(raw):
        raw["control_effectiveness"]["likelihood_reduction"]["CE-Unvalidated"] = 1

    rejects(
        "CE-Unvalidated cannot buy a reduction",
        unvalidated_buys_reduction,
        "must be 0",
    )

    def reduction_too_large(raw):
        raw["control_effectiveness"]["likelihood_reduction"]["CE-High"] = 9

    rejects("an out-of-scale reduction is refused", reduction_too_large, "between 0 and 4")

    def unknown_ce(raw):
        raw["control_effectiveness"]["likelihood_reduction"]["CE-Perfect"] = 3

    rejects("an unknown CE rating is refused", unknown_ce, "unknown rating")

    def missing_expiry(raw):
        del raw["control_effectiveness"]["expiry_months"]["Quarterly"]

    rejects(
        "a test frequency with no expiry window is refused",
        missing_expiry,
        "expiry_months is missing",
    )

    section("Broken cross-references are refused")

    def dangling_framework(raw):
        raw["policy"]["annual_audit_frameworks"].append("MADE-UP-STANDARD")

    rejects(
        "an annual-audit framework not in the framework list is refused",
        dangling_framework,
        "not in policy.compliance_frameworks",
    )

    def dangling_seniority(raw):
        raw["roles"]["ownership_by_severity"]["Critical"] = "Supreme_Overlord"

    rejects(
        "an ownership level outside the ladder is refused",
        dangling_seniority,
        "not in roles.seniority_ladder",
    )

    def no_ciso(raw):
        raw["roles"]["definitions"] = [
            r for r in raw["roles"]["definitions"] if r["id"] != "CISO"
        ]

    rejects("removing CISO is refused", no_ciso, "must include CISO")

    def demoted_ciso(raw):
        for role in raw["roles"]["definitions"]:
            if role["id"] == "CISO":
                role["level"] = 1

    rejects(
        "demoting CISO below other roles is refused",
        demoted_ciso,
        "highest level of any",
    )

    def empty_families(raw):
        raw["controls"]["families"] = []

    rejects("an empty control taxonomy is refused", empty_families, "cannot be empty")

    def missing_key(raw):
        del raw["scoring"]["review_cadence_days"]

    rejects("a missing required key is named", missing_key, "review_cadence_days")

    section("Valid changes take effect")

    def tighten_appetite(raw):
        # Move the Critical boundary down: 16-25 becomes Critical.
        raw["scoring"]["rating_bands"][0]["min"] = 16
        raw["scoring"]["rating_bands"][1]["min"] = 12
        raw["scoring"]["rating_bands"][1]["max"] = 15
        raw["scoring"]["rating_bands"][2]["max"] = 11

    accepts(
        "a tightened appetite is accepted",
        tighten_appetite,
        lambda c: c.rating_bands[0] == (16, 25, "Critical"),
    )

    def refuse_high_acceptance(raw):
        raw["acceptance"]["High"]["acceptable"] = False
        raw["acceptance"]["High"]["max_days"] = 0

    accepts(
        "refusing acceptance at High is accepted",
        refuse_high_acceptance,
        lambda c: not c.acceptance_rules["High"]["acceptable"],
    )

    def own_families(raw):
        # Replacing the taxonomy means replacing the STRIDE hint map with it: the
        # two travel together, which is what the cross-reference check enforces.
        raw["controls"]["families"] = ["CC", "AC", "CM", "SC"]
        raw["threat"]["context"]["stride_control_families"] = {
            "Spoofing": ["AC"],
            "Tampering": ["CM"],
            "Repudiation": ["CC"],
            "Information_Disclosure": ["SC"],
            "Denial_of_Service": ["SC"],
            "Elevation_of_Privilege": ["AC"],
        }

    accepts(
        "a replacement control taxonomy is accepted",
        own_families,
        lambda c: c.control_families == ("CC", "AC", "CM", "SC"),
    )

    def stale_stride_map(raw):
        # Replacing families but forgetting the hint map leaves the coverage panel
        # ranking nothing, silently. The loader refuses instead.
        raw["controls"]["families"] = ["CC", "AC"]

    rejects(
        "a stale STRIDE hint map is refused",
        stale_stride_map,
        "is not in controls.families",
    )

    def own_roles(raw):
        raw["roles"]["definitions"].append(
            {"id": "Data_Protection_Officer", "level": 4, "description": "DPO"}
        )

    accepts(
        "an additional role is accepted",
        own_roles,
        lambda c: "Data_Protection_Officer" in c.roles,
    )

    def shorter_exceptions(raw):
        raw["policy"]["exceptions"]["max_days"] = 90
        raw["policy"]["exceptions"]["extended_max_days"] = 180

    accepts(
        "a shorter exception window is accepted",
        shorter_exceptions,
        lambda c: c.exception_max_days == 90,
    )

    def stricter_threats(raw):
        raw["threat"]["minimum_promotable_severity"] = "Low"

    accepts(
        "promoting every threat severity is accepted",
        stricter_threats,
        lambda c: c.minimum_promotable_severity_rank == 0,
    )

    section("The scoring engine reflects the configuration")
    from app.engine.scoring import ScoringEngine

    check("score 20 is Critical under the shipped bands", ScoringEngine.rating_for(20) == "Critical")
    check("score 12 is Moderate", ScoringEngine.rating_for(12) == "Moderate")
    check("Critical cannot be accepted", not ScoringEngine.acceptance_permitted("Critical"))
    check("High can be accepted", ScoringEngine.acceptance_permitted("High"))
    check(
        "CE-Medium permits one level of reduction",
        ScoringEngine.max_residual_likelihood_reduction(
            type("R", (), {"max_likelihood_reduction": base.ce_likelihood_reduction["CE-Medium"]})()
        )
        == 1,
    )

    section("Who moves records is configurable, and checked (PERM-8)")

    def set_gate(entity, gate, roles):
        def mutate(raw):
            raw.setdefault("transitions", {}).setdefault(entity, {})[gate] = roles
        return mutate

    rejects("an unknown role on a gate is refused",
            set_gate("risk", "GATE_CLOSURE", ["Risk_Comittee"]), "not in roles.definitions")
    rejects("an empty gate is refused, rather than read as nobody",
            set_gate("risk", "GATE_CLOSURE", []), "at least one role")
    rejects("a gate that is not a list is refused",
            set_gate("risk", "GATE_CLOSURE", "CISO"), "at least one role")

    def committee(raw):
        raw["roles"]["definitions"].append(
            {"id": "Risk_Committee", "level": 5, "description": "Closes and reopens risks"})
        raw.setdefault("transitions", {}).setdefault("risk", {})["GATE_CLOSURE"] = ["Risk_Committee", "Admin"]

    accepts("a new role can be given a gate", committee,
            lambda c: c.transition_roles["risk"]["GATE_CLOSURE"] == ("Risk_Committee", "Admin"))
    accepts("the section is optional: leaving it out keeps every default",
            lambda raw: raw.pop("transitions", None),
            lambda c: c.transition_roles == {})

    # The lifecycle applies what the configuration says, on a copy so the
    # real machine is left as the shipped file set it.
    import app.main  # noqa: F401  (defines every lifecycle)
    from app.engine.state_machine import MACHINES, TransitionConfigError

    risk = copy.deepcopy(MACHINES["risk"])
    shipped = risk.lookup("Monitoring", "Closed").roles
    config, _ = build(committee)
    risk.configure_roles(config.transition_roles["risk"])
    closing = risk.lookup("Monitoring", "Closed")
    check("the lifecycle takes the configured roles",
          closing.roles == ("Risk_Committee", "Admin"), closing.roles)
    check("and remembers the default it replaced",
          risk.default_roles("GATE_CLOSURE") == shipped, risk.default_roles("GATE_CLOSURE"))
    check("the description shows both, so an operator can see what changed",
          any(t["gate"] == "GATE_CLOSURE" and t["roles"] == ["Risk_Committee", "Admin"]
              and t["default_roles"] == list(shipped) for t in risk.describe()["transitions"]))
    check("other gates keep their roles",
          risk.lookup("Closed", "Preconditions").roles == MACHINES["risk"].lookup("Closed", "Preconditions").roles)

    revised = copy.deepcopy(MACHINES["risk"])
    revised.configure_roles({"GATE_TREATMENT_REVISED": ("CISO",)})
    check("a gate covering several steps changes all of them together",
          all(revised.lookup(src, "Treatment").roles == ("CISO",)
              for src in ("Readout", "Evidence_Residual", "Monitoring")))

    def refuses(name, machine, by_gate, fragment):
        try:
            copy.deepcopy(MACHINES[machine]).configure_roles(by_gate)
            check(name, False, "it was applied")
        except TransitionConfigError as exc:
            check(name, fragment in str(exc), str(exc)[:160])

    refuses("a gate the lifecycle does not have is refused, with the gates it has",
            "risk", {"GATE_CLOSE": ("CISO",)}, "GATE_CLOSURE")
    refuses("a transition only the platform makes cannot be given to a person",
            "policy_exception", {"GATE_EXCEPTION_EXPIRED": ("CISO",)}, "made by the platform")
    refuses("an empty gate is refused by the lifecycle too",
            "risk", {"GATE_CLOSURE": ()}, "nobody able")

    # Every gate in the shipped file must exist and must match the default it
    # documents, so the file is an honest list of who decides what.
    import yaml

    shipped_file = yaml.safe_load(open(load_governance().source, encoding="utf-8")).get("transitions", {})
    documented = {(e, g) for e, gates in shipped_file.items() for g in gates}
    person_gates = {(e, t.gate) for e, m in MACHINES.items() for t in m.transitions if t.roles}
    check("the shipped file lists every gate a person fires, and nothing else",
          documented == person_gates, sorted(documented ^ person_gates)[:6])
    drift = [(e, g) for (e, g) in documented
             if tuple(shipped_file[e][g]) != MACHINES[e].default_roles(g)]
    check("and the shipped roles are the specification's defaults", not drift, drift[:6])

    section("Role presets fill in the New user form, and are checked")
    shipped = load_governance()
    check("no shipped role is left that nothing uses: Security_SME is gone",
          "Security_SME" not in shipped.roles, shipped.roles)
    presets = {p["id"]: p for p in shipped.role_presets}
    check("the shipped presets are Everything, GRC lead, Approver, Contributor and Read-only",
          list(presets) == ["Everything", "GRC_Lead", "Approver", "Contributor", "Read_only"], list(presets))
    check('"*" means every role', presets["Everything"]["roles"] == list(shipped.roles))
    check("every preset names only defined roles",
          all(r in shipped.roles for p in presets.values() for r in p["roles"]))
    check("the approver preset is the decision-makers",
          set(presets["Approver"]["roles"]) == {"CISO", "Risk_Owner", "Risk_Stakeholder", "AppSec_Lead"})

    def _preset(entry):
        return lambda raw: raw["roles"].__setitem__("presets", [entry])

    rejects("a preset naming an unknown role is refused",
            _preset({"id": "Bad", "roles": ["Risk_Analyst", "Security_Guru"]}), "Security_Guru")
    rejects("a preset with no roles is refused", _preset({"id": "Empty", "roles": []}), "at least one role")
    rejects("a preset with a misspelt key is refused",
            _preset({"id": "Typo", "role": ["CISO"]}), "unknown keys")
    rejects("two presets with one name are refused",
            lambda raw: raw["roles"].__setitem__("presets", [{"id": "A", "roles": ["CISO"]}, {"id": "A", "roles": ["Admin"]}]),
            "more than once")
    accepts("presets are optional", lambda raw: raw["roles"].pop("presets"),
            lambda c: c.role_presets == [])

    section("Single sign-on settings that cannot work are refused (USR-11)")
    from pydantic import ValidationError

    from app.core.config import Settings

    base = {"environment": "development", "jwt_secret": "x" * 40, "seed_demo_data": False, "_env_file": None}

    def settings_error(**overrides):
        try:
            Settings(**{**base, **overrides})
            return ""
        except ValidationError as exc:
            return str(exc)

    check("single sign-on is off unless an issuer is set", not Settings(**base).oidc_enabled)
    check("an issuer without a client id and secret is refused",
          "OIDC_CLIENT_ID" in settings_error(oidc_issuer="https://idp.example.org"))
    check("a plain-http issuer is refused outside development",
          "https://" in settings_error(environment="production", oidc_issuer="http://idp.example.org",
                                       oidc_client_id="c", oidc_client_secret="s"))
    check("turning password sign-in off with no single sign-on is refused, since nobody could sign in",
          "nobody could sign in" in settings_error(password_sign_in=False))
    good = Settings(**base, oidc_issuer="https://idp.example.org", oidc_client_id="c", oidc_client_secret="s",
                    password_sign_in=False, oidc_allowed_domains=" Example.org, @partner.test ")
    check("a complete configuration is accepted, password sign-in off",
          good.oidc_enabled and not good.password_sign_in)
    check("allowed domains are read case-insensitively, with or without an @",
          good.oidc_allowed_domain_list == ["example.org", "partner.test"], good.oidc_allowed_domain_list)

    section("The complexity profile an installation starts on is checked (PRF-1, PRF-5)")
    from app.core import profile as prf

    accepts("no engine section starts on High",
            lambda r: r.pop("engine", None), lambda c: c.engine_profile == "High")
    accepts("a named preset is accepted",
            lambda r: r.__setitem__("engine", {"profile": "Low"}), lambda c: c.engine_profile == "Low")
    rejects("an unknown profile is refused, naming the three",
            lambda r: r.__setitem__("engine", {"profile": "Tiny"}), "Low, Medium, High")
    rejects("an override naming an unknown section is refused",
            lambda r: r.__setitem__("engine", {"profile": "Low", "overrides": {"gates": {"x": True}}}),
            "not a section")
    rejects("an integrity rule cannot be switched off from the file either",
            lambda r: r.__setitem__("engine", {"profile": "Low", "overrides": {"switches": {"RINV-5": False}}}),
            "PRF-1")
    rejects("an override must be true or false",
            lambda r: r.__setitem__("engine", {"profile": "Low", "overrides": {"modules": {"threat": "yes"}}}),
            "true or false")
    low = prf.resolve("Low")
    check("Low relaxes separation of duties and keeps every module but compliance off",
          "SEP-1" in low.relaxed_rules and low.modules == {"compliance"}, sorted(low.modules))
    high = prf.resolve("High")
    check("High relaxes nothing and automates nothing", not high.relaxed_rules and not high.automatic)
    check("an automatic step in a module that is off is dropped",
          "treatment.GATE_TREATMENT_STARTED" not in prf.resolve(
              "Medium", {"modules": {"treatment": False}}).automatic)
    integrity = {"AINV-2", "AINV-3", "AINV-4", "CINV-1", "CINV-7", "RINV-1", "RINV-4", "RINV-5",
                 "RINV-9", "PINV-2", "PINV-9", "TINV-3", "TINV-4"}
    switchable = {r for s in prf.SWITCHES.values() for r in s.rules}
    check("no rule that keeps a record true is in any switch (PRF-1)",
          not integrity & switchable, sorted(integrity & switchable))
    from app.engine.state_machine import MACHINES
    check("every automatic step names a gate that exists and that a person could fire",
          all(any(t.gate == a.gate and t.roles for t in MACHINES[a.entity].transitions)
              for a in prf.AUTOMATIC.values()), [a.key for a in prf.AUTOMATIC.values()])
    from app.engine import cascades as bus
    registered = {c["event"] for c in bus.registered()}
    named = set(prf.OPTIONAL_CASCADES) | {c for m in prf.MODULES.values() for c in m.cascades}
    check("every optional cascade exists", named <= registered, sorted(named - registered))
    sep1 = "Name the owner and the stakeholder. They must be different people (SEP-1)."
    before = prf.current()
    try:
        prf.set_current(prf.resolve("Low", {}))
        low_text = prf.without_relaxed(sep1)
        prf.set_current(prf.resolve("High", {}))
        high_text = prf.without_relaxed(sep1)
    finally:
        prf.set_current(before)
    check("an explanation drops the sentence citing a rule the profile relaxed, and only then (PRF-2)",
          low_text == "Name the owner and the stakeholder." and high_text == sep1, (low_text, high_text))

    section("Audit entries survive non-primitive values")
    from datetime import date, datetime
    from decimal import Decimal

    from app.engine import AuditTrail

    coerced = AuditTrail.diff(
        {"expiry": None, "cost": None},
        {"expiry": date(2026, 11, 1), "cost": Decimal("1250.50")},
    )
    check(
        "a date is coerced for the JSONB column",
        coerced["expiry"]["to"] == "2026-11-01",
        coerced,
    )
    check("a decimal is coerced", coerced["cost"]["to"] == 1250.5, coerced)
    check(
        "nested structures are coerced",
        AuditTrail.jsonable({"a": [date(2026, 1, 1), {"b": datetime(2026, 1, 1)}]})
        == {"a": ["2026-01-01", {"b": "2026-01-01T00:00:00"}]},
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
