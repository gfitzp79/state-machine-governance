# GRC Codified Rules Engine: Unified Specification Template

**Version:** 2.7-template | **License:** CC BY 4.0
**Purpose:** Machine-parseable rule set for governance, risk, and compliance platforms. Covers the risk management lifecycle, control management hierarchy, and policy governance layer as a single integrated specification. Designed for organisations to adapt to their own frameworks, appetite statements, and regulatory obligations.

> **How to use this document:** Replace all `[ORGANISATION]` placeholders and review every `[CUSTOMISE]` block against your own governance framework, regulatory requirements, and risk appetite. Parameters marked `RECOMMENDED` reflect industry best practice from ISO 27005, NIST RMF, NIST CSF, and SOC 2/COSO. SLA defaults are aligned to regulated financial services expectations. Adjust thresholds to match your operating environment.

---

# PART 1: RISK MANAGEMENT

## §1 FRAMEWORK SCOPE

### §1.1 Applicability

```
SCOPE := all { organizational_units, systems, environments, business_processes,
               [CUSTOMISE: add third_party_relationships if TPRM module is deployed] }
  WHERE handles_sensitive_data = TRUE
  OR impacts IN [CUSTOMISE: e.g. Revenue, Regulatory_Standing, Operational_Continuity, Client_Trust]
```

### §1.2 Risk Appetite

```
# [CUSTOMISE] Define appetite per risk domain. Recommended: separate enterprise and cyber appetite.
ENTERPRISE_APPETITE := [CUSTOMISE: e.g. Moderate]
CYBER_APPETITE      := [CUSTOMISE: e.g. Low]

APPETITE_THRESHOLDS (5x5 matrix):
  score IN [20,25] → rating=Critical,      status=Above_Appetite, action=MANDATORY_IMMEDIATE_MITIGATION
  score IN [15,19] → rating=High,          status=Above_Appetite, action=MANDATORY_MITIGATION
  score IN [10,14] → rating=Moderate,      status=Above_Appetite, action=MITIGATE_OR_ACCEPT
  score IN [5,9]   → rating=Moderate-Low,  status=At_Appetite,    action=MONITOR_AND_REVIEW
  score IN [1,4]   → rating=Low,           status=Within_Appetite, action=MONITOR_ONLY

RULE APT-1: appetite is evaluated against the REPORTED rating: the residual
            once validated (§4.7), the inherent until then
RULE APT-2: a risk whose reported rating is Above_Appetite is NOT Closed unless
            its treatment is Avoid. It is reduced and re-scored, accepted
            formally (§5.5), or avoided (GATE_CLOSURE.3)
```

**Why appetite gates closure.** An appetite statement that only colours a
heatmap is a report, not a limit. Without APT-2 a High risk at 15 could be
closed by its owner with one sentence of rationale, and the register would
then show one fewer risk above appetite while the exposure stayed exactly where
it was. Closing is a claim that the organisation is content with what remains;
the reported rating is the evidence for that claim, so the gate reads it.

### §1.3 Framework Alignment

```
ALIGNED_TO := [CUSTOMISE: e.g. { ISO_27005, NIST_RMF, SOC2_COSO, NIST_CSF, DORA }]
```

---

## §2 ROLES AND SEPARATION OF DUTIES

### §2.1 Role Definitions

```
ROLE Risk_Owner:
  type: accountable_decision_maker
  responsibilities: [own_risk_decision, approve_treatment_or_acceptance, ensure_appetite_alignment, accountable_for_residual]

ROLE Risk_Stakeholder:
  type: senior_oversight ([CUSTOMISE: e.g. VP+, C-level])
  responsibilities: [enterprise_alignment, escalation_participation, acceptance_oversight]
  CONSTRAINT: assigned_to EVERY risk regardless of severity

ROLE Risk_Analyst:
  type: governance_execution
  responsibilities: [assessment_scoring, control_validation, sla_tracking, escalation, governance_reporting]

ROLE GRC_Engineer:
  type: technical_governance
  responsibilities: [treatment_validation, treatment_feasibility_assessment, control_design_support,
                     tooling_integration, specification_development, automation_design]
  CONSTRAINT: engaged during treatment design to validate technical viability and control mapping

ROLE Risk_Treatment_Owner:
  type: delivery_accountability
  responsibilities: [execute_mitigation_plan, coordinate_delivery, report_progress_and_blockers]

ROLE Control_Owner:
  type: control_design_effectiveness
  responsibilities: [design_maintain_controls, provide_effectiveness_evidence, support_remediation]

ROLE Control_Analyst:
  type: control_assurance
  responsibilities: [maintain_control_records, assess_control_effectiveness,
                     complete_effectiveness_reviews]
  CONSTRAINT: the role that edits control records (§2.5, PERM-1). The control
              owner runs the control and moves it through its lifecycle; the
              analyst keeps its record and judges whether it works

ROLE Control_Operator:
  type: operational_execution
  responsibilities: [implement_operate_controls, support_evidence_collection]

ROLE Security_SME:
  type: subject_matter_advisory
  responsibilities: [threat_landscape_context, technical_risk_assessment_support, treatment_architecture_guidance,
                     control_design_review, security_tooling_evaluation]
  CONSTRAINT: consulted on High and Critical risks during assessment and treatment design
  NOTE: advisory, so it moves no record and edits none. The reference platform
        ships without it; record the consultation in a comment or the readout
```

### §2.2 Separation Rules (MANDATORY)

```
RULE SEP-1: Risk_Owner ≠ Risk_Stakeholder
RULE SEP-2: Risk_Owner ≠ Risk_Treatment_Owner       # decision maker ≠ executor
RULE SEP-3: Control_Owner MUST_NOT influence risk_scoring OR acceptance_decisions
RULE SEP-4: Governance_oversight ≠ operational_delivery
RULE SEP-5: GRC_Engineer MUST_NOT unilaterally approve risk acceptance decisions
            AND MUST_NOT validate the feasibility of a treatment they own

VIOLATION(SEP-*) → governance_weakness → ESCALATE
```

**Where each rule is enforced.** A separation rule stated and not enforced is a
policy, not a control. Each rule below names the layer that makes it impossible.

| Rule | Enforcement |
|---|---|
| SEP-1 | Invariant `SEP-1`: trigger `trg_risks_separation_of_duties` on the risk record plus service validation |
| SEP-2 | Treatment assignment gate: the risk owner is not selectable as treatment owner |
| SEP-3 | Invariants `RINV-3` and `CINV-3`, checked bidirectionally on assignment |
| SEP-4 | Role seniority ordering; an approval gate cannot be fired by a delivery role |
| SEP-5 | Treatment validation gate rejects `grc_engineer_id = treatment_owner_id`; acceptance approval requires the approver role band from §2.3, which `GRC_Engineer` does not hold |

Sign-off separation in threat modelling follows the same principle and is
enforced by `TINV-2`: see §19.3.

These rules are mandatory in the High profile, which is the default. A team too
small to separate duties can switch them off as one group in a lower complexity
profile; the gates then report them as not required rather than met (§25).

### §2.3 Ownership by Severity

```
# [CUSTOMISE] Align minimum ownership levels to your organisational hierarchy.
# RECOMMENDED for regulated financial services:
OWNERSHIP_MATRIX:
  Critical     → min_level: C-level / ExCo member
  High         → min_level: VP+
  Moderate     → min_level: Senior_Director+
  Moderate-Low → min_level: Director
  Low          → min_level: Director
```

### §2.4 Role Integrity (MANDATORY)

```
RULE ROLE-1: a field that names a person as accountable REQUIRES that person
             to hold the corresponding role
  risk.risk_owner_id          -> Risk_Owner
  risk.risk_stakeholder_id    -> Risk_Stakeholder
  risk.risk_analyst_id        -> Risk_Analyst
  treatment.treatment_owner_id -> Risk_Treatment_Owner
  control_objective.control_owner_id -> Control_Owner
  control_activity.control_operator_id -> Control_Operator
  attack_surface.system_owner_id -> System_Owner
  policy.policy_owner_id      -> Policy_Owner
  threat_model.system_owner_id -> System_Owner
  threat_model.appsec_partner_id -> AppSec_Lead | AppSec_Engineer

RULE ROLE-2: an unassigned field is permitted. ROLE-1 governs who may be named,
             not whether somebody must be
RULE ROLE-3: [CUSTOMISE] the platform administration role is accepted in any
             owner field, so a record whose owner has left can be reassigned.
             The audit trail records the administrator, not the role they stood in for
RULE ROLE-4: an approval is recorded by the person giving it. A request that
             names someone else as the approver is refused, not attributed
```

**ROLE-4 is ROLE-1's other half.** ROLE-1 checks that the person named in an
owner field holds the role. An approval field is different: it names the person
who made a decision, and the only evidence that they made it is that they were
the one who recorded it. A policy approval or a risk acceptance that any user
can attribute to a CISO or a VP is an attestation about somebody else, which is
the shape this specification exists to remove.

### §2.5 Edit Permissions (MANDATORY)

```
RULE PERM-1: a record's content is changed only by the roles configured for it
  [CUSTOMISE] RECOMMENDED:
  risk     -> Risk_Analyst
  control  -> Control_Analyst          # objectives, activities, deployments, CE
  asset    -> Control_Analyst, and the asset's own named System_Owner
  policy   -> Policy_Owner             # never the approver (PINV-5)
  treatment -> Risk_Analyst            # the plan; its owner reports progress
  threat_model -> AppSec_Lead, AppSec_Engineer, and the model's own named
                  System_Owner
RULE PERM-2: transitions are governed by each gate's own roles (section 1.x),
             and approvals by ROLE-4. Neither is an edit
RULE PERM-8: who may fire each gate is [CUSTOMISE] per organisation. The roles
             in state-transitions are the recommended defaults. Changing them
             changes who may ask, never what the gate checks, and never an act
             that belongs to a named person (PERM-3). A gate always has at least
             one role, and a transition the platform makes is never given to a
             person
RULE PERM-3: some acts belong to a named person, not a role, and are theirs
             whatever their role: the Risk Owner confirms the readout (RINV-6),
             the approver records the acceptance (ROLE-4)
RULE PERM-4: raising a risk is open to everyone. Intake is triage, and the
             Intake gate is where it is filtered
RULE PERM-5: a control test result is evidence about a control, not an edit to
             it. Independent testers (internal audit, AppSec) record results on
             controls they may not edit
RULE PERM-6: every write names who may make it, and the default is refusal. A
             write with no stated rule is a defect in the build, not an open
             door: the platform does not start with one. The few writes open
             to every signed-in user (raising a risk, discussion, requesting
             an exception, a person's own password and notifications) are
             listed, each with its reason
RULE PERM-7: a record in a final state is not edited: a closed risk, a
             completed or cancelled treatment, a deprecated policy, a
             decommissioned deployment, an abandoned threat model. Leaving a
             final state is a transition (reopening a risk), audited as one.
             No transition leads from a state to itself
```

**Why refusal has to be the default.** PERM-1 was written for risks, controls
and assets, and enforced inside each service method that remembered to ask. The
methods nobody annotated behaved exactly like methods that needed no check, so
policies, exceptions, treatments, threat models and compliance links stayed
open to every signed-in user, an Auditor included, and no test noticed, because
there is nothing to observe in a check that is not there. PERM-6 turns the
omission into something that fails: the rule is declared where the write is
declared, and an undeclared write stops the build.

**Why edits need their own rule.** Roles used to gate transitions and nothing
else. Anyone signed in could rewrite a risk's statement, change its owners, set
its scores or link controls to it, and the gates would then evaluate whatever
had been written. A gate that checks the record is only as good as the rule
about who may write the record. PERM-1 keeps the analyst who maintains a record
separate from the people who act on it: the control owner runs a control and
moves it through its lifecycle, and the Control Analyst keeps its record and
judges whether it works.

**Why this is stated separately from §2.3.** Separation rules say who may *not*
hold two roles at once. Ownership by severity says how senior an owner must be.
Neither says the owner must hold the role in the first place, and an
accountability the named person does not hold is not a weaker form of
ownership: it is the absence of ownership wearing its name.

The failure is quiet, which is why it needs a rule rather than a convention.
Nothing breaks when a risk is owned by an engineer with no risk authority. The
record simply asserts an accountability nobody holds, and every gate downstream
that trusts the field inherits the assertion.

Enforced by `RINV-15`, `RINV-16`, `CINV-13`, `CINV-14`, `CINV-15`, `PINV-10`
and `TINV-12`: see the [Invariants
Catalogue](./invariants-catalogue.md#risk-management-invariants-rinv).

### §2.6 People Joining, Moving and Leaving (MANDATORY)

```
RULE USR-1: users are created, changed and deactivated by
            [CUSTOMISE: Admin, CISO]. The Admin role itself is granted and
            removed only by an Admin
RULE USR-2: nobody changes their own roles, or deactivates or deletes their
            own account
RULE USR-3: a role is not removed, and an account is not deactivated, while
            the person is named on an open record in a field that needs it
            (ROLE-1). The refusal lists the records; they are reassigned first.
            A record in a terminal state holds nobody in post
RULE USR-4: deactivation records a reason and ends access at once: sign-in
            is refused and sessions already open stop working. The person
            stays on every record they touched, and is no longer offered as
            an owner. Reactivation restores access
RULE USR-5: an account is deleted only if it has left no trace: it never
            acted, and no record or audit entry names it. Anyone else is
            deactivated, because deleting them would erase who did what
RULE USR-6: the last active Admin keeps the role and stays active
RULE USR-7: every change to an account is audited. A password is stored
            only as its hash and never reaches the audit trail
RULE USR-8: setting a password is the power to sign in as that person, so it
            follows USR-1: an Admin's password is reset only by an Admin, and
            nobody resets their own (they change it, with the current one).
            A reset or a change ends every session the account had
RULE USR-9: after [CUSTOMISE: 5] consecutive failed sign-ins an account is
            locked for [CUSTOMISE: 15] minutes, and the lock is audited. A
            locked account gives the same answer to a right password as to a
            wrong one. A reset clears it
RULE USR-10: an installation's first Admin is created from the deployment's
             own configuration, once, while there are no users. After that,
             USR-1 applies
RULE USR-11: an identity provider may prove who someone is; it does not decide
             what they may do. A sign-in through it is matched to an account by
             verified email, and the account's roles and active status apply as
             they would to a password. Someone with no account is refused,
             unless the deployment names their email domain, in which case they
             get an account with [CUSTOMISE: the read-only role] and no other
```

**Why the provider does not hand out roles.** For a small team the identity
provider is somewhere you keep logins, not somewhere you model who accepts a
risk. Taking roles from its groups would put the decisions this framework
exists to control into a system that does not audit them, and would let
whoever administers the directory grant themselves CISO. USR-11 keeps the
provider to authentication, so USR-1 to USR-7 hold whichever way someone
signed in.

**Why leaving needs a rule.** Owner fields name people, and the invariants
check those people hold the role the field implies. Taking a role from someone
who owns open risks does not fail at the time: it fails on the next write to
each of those risks, when RINV-15 finds an owner without the role, and the
person trying to move the risk forward is not the one who caused it. A leaver
deactivated while still named as owner is quieter still: the record asserts an
accountability nobody can exercise. USR-3 moves the failure to the moment of
the change, where the administrator can see it and reassign.

---

## §3 RISK IDENTIFICATION

### §3.1 Structured Risk Statement (MANDATORY FORMAT)

```
RISK_STATEMENT := {
  cause:         string,   # underlying condition or threat source
  threat_event:  string,   # exploiting scenario
  vulnerability: string,   # control gap enabling the threat
  impact:        string    # MUST reference business impact, NOT just technical failure
}

# RECOMMENDED: Use "Because [cause], there is a risk that [threat_event]
# exploits [vulnerability], resulting in [impact]" as the canonical pattern.
```

### §3.2 Intake Sources (AUTHORITATIVE)

```
VALID_INTAKE := {
  risk_assessments,                    # targeted, thematic, or periodic risk assessments
  audit_findings,                      # internal audit, external audit, regulatory examination
  issue_management_escalations,        # issues promoted from control failures (per §3.6)
  vulnerability_management,            # critical/high vulnerabilities breaching SLA or systemic
  incident_management,                 # post-incident risk identification and lessons learned
  threat_intelligence,                 # external threat landscape changes, sector alerts, advisories
  regulatory_change,                   # new or amended regulatory requirements, supervisory feedback
  third_party_risk_management,         # risks identified through third-party assessments or external dependency reviews
  policy_exception_management,         # material, systemic, or prolonged policy exceptions
  business_change,                     # M&A, new product launch, market entry, technology migration
  continuous_monitoring,               # SIEM alerts, control monitoring, posture drift detection
  self_identification                  # business unit or function self-reported risk
}
```

### §3.3 Triage Rules

```
TRIAGE(item):
  IF is_true_risk(item) → RISK_REGISTER_ADMISSION
  ELSE → ALTERNATE_GOVERNANCE

  DECISION must_be DOCUMENTED for audit_traceability
```

### §3.4 Out-of-Scope Categories

```
# [CUSTOMISE] Adjust categories to match your operating model.
OUT_OF_SCOPE := {
  individual_control_failures,   # → Issue Management unless systemic or out-of-SLA
  project_delivery_risks,        # → Project Risk Register
  bau_operational_risks,         # unless creates material exposure
  tooling_vendor_delays,         # unless unmonitored assets or systems result
  resource_constraints,          # capacity risk, not cyber risk
  change_management_gaps,        # unless audit failure or systemic exposure
  legacy_upgrade_delays          # unless material attack path created
}
```

### §3.5 Promotion to Risk Register

```
PROMOTE(out_of_scope_item) WHEN:
  reveals_systemic_control_weakness = TRUE
  OR produces_material_exposure = TRUE
  OR breaches_sla_with_elevated_impact = TRUE
  OR requires_enterprise_governance = TRUE

POST_PROMOTE: create_risk_record + assign_risk_owner + structured_risk_statement
```

### §3.6 Issue vs Risk

```
ISSUE := failed or ineffective control identified through testing, monitoring, audit, or incident
  ROUTE → Issue_Management
  NOT displayed in risk register dashboards unless promoted
  TRACKED with: remediation_owner, target_date, severity, linked_control, linked_risk (optional)

RISK := material_cyber_exposure requiring business_level_accountability + governance

ESCALATE_ISSUE_TO_RISK WHEN:
  repeats_across_environments = TRUE
  OR creates_material_exposure = TRUE
  OR breaches_remediation_sla → governance_escalation
  OR linked_to { audits, policy_exceptions, regulatory_commitments }
  OR represents_systemic_control_failure across multiple domains
```

### §3.7 Risk Tier Assignment (NIST RMF Alignment)

```
# Aligned to NIST RMF organisational tiers for risk categorisation.
RISK_TIER (assign BEFORE scoring):
  Tier_1: Organisation     # enterprise-wide or cross-functional systemic risk
  Tier_2: Mission_Process  # business process, mission area, or operational domain
  Tier_3: Information_System  # specific system, platform, or application
  Tier_4: Component        # individual component, service, or interface

REQUIRED_FIELDS: { risk_tier, rationale, named_risk_owner }
CONSTRAINT: NOT assigned to Issues or Out-of-Scope items
```

---

## §4 RISK SCORING

### §4.1 Preconditions (ALL MUST be satisfied before scoring)

One of these is a judgement. Three are facts about the record, and a
specification that accepts an assertion in place of the fact has written a
checklist rather than a control.

```
PRECONDITIONS := {
  # ATTESTED. Whether an item belongs in the register at all is a triage
  # decision, and nobody can derive it from the record (§3.6).
  true_risk_confirmed,

  # DERIVED. The tier is set AND carries its rationale. "Assigned with
  # documented rationale" is the rule; a tier with an empty rationale does
  # not satisfy it (§3.7).
  risk_tier_assigned := tier IS NOT NULL AND tier_rationale IS NOT EMPTY,

  # DERIVED. The three roles a risk carries in its own right are named, and
  # SEP-1 already forbids the first two being the same person. Treatment and
  # control owners are named on the treatment and control records, so they
  # are checked where they live rather than asserted here.
  stakeholders_identified := risk_owner IS NOT NULL
                             AND risk_stakeholder IS NOT NULL
                             AND risk_analyst IS NOT NULL,

  # DERIVED, using the same filters the scoring engine applies (§4.5, §4.6).
  # A control the engine would refuse to score with is not evidence that
  # effectiveness has been assessed.
  control_effectiveness_assessed := EXISTS linked control_objective
      WHERE lifecycle_state = Operating
        AND EXISTS deployment WHERE ce_rating <> CE-Unvalidated
                                AND ce_evidence_ref IS NOT EMPTY
}

RULE PRE-1: A derived precondition is never writable. An endpoint that accepts
            it is offering the user a way to assert a fact the system can see.
RULE PRE-2: An attested precondition records WHO attested and when.

VIOLATION: scoring_without_preconditions → NON_COMPLIANT
```

### §4.2 Inherent Risk Calculation

```
INHERENT_RISK_SCORE = IMPACT × LIKELIHOOD     # 5×5 matrix, range 1-25

RULE: Risk_Tier constrains IMPACT scope, NOT calculation
RULE: Control_Effectiveness informs LIKELIHOOD, NOT Impact
```

### §4.3 Impact Scoring (5-level)

```
IMPACT_TABLE:
  5 (Critical):  existential or near-existential (prolonged systemic outage, licence revocation,
                   critical data breach affecting >100k clients, material regulatory sanction)
  4 (High):      major disruption (significant SLA breach, regulatory enforcement action,
                   major reputational damage, material financial loss)
  3 (Moderate):  manageable disruption (localised service impact, audit finding requiring
                   remediation, moderate financial loss, contained reputational impact)
  2 (Low):       minor impact (limited operational effect, minor compliance gap,
                   low financial exposure, no client impact)
  1 (Minimal):   negligible (no measurable operational, financial, or regulatory consequence)

IMPACT_JUSTIFICATION_REQUIRED := {
  risk_tier_scope_boundary,
  business_impact_category,
  rationale_within_scope
}
```

### §4.4 Likelihood Scoring (5-level)

```
LIKELIHOOD_TABLE:
  5 (Almost Certain):  expected to occur within the assessment period; has occurred recently
  4 (Likely):          high probability; strong indicators or precedent in sector
  3 (Possible):        could occur; some enabling conditions present
  2 (Unlikely):        not expected but plausible under specific conditions
  1 (Rare):            exceptional circumstances only; no credible current threat path
```

### §4.5 Control Effectiveness (CE)

```
CE_RATINGS:
  CE-High:        effective + consistently operating  | automated, continuous monitoring, strong coverage
  CE-Medium:      present but partially effective     | mixed automation, partial coverage, gaps exist
  CE-Low:         limited reduction                   | mostly manual, retrospective, inconsistent
  CE-Unvalidated: no current evidence                 | treated as CE-Low for scoring purposes

RULE: CE-Unvalidated is the DEFAULT state until evidence is provided
RULE: CE assessment REQUIRES documented evidence (configs, logs, dashboards, audit artefacts)
```

### §4.6 CE Impact on Likelihood

```
CE_LIKELIHOOD_ADJUSTMENT:
  CE-High      → reduce likelihood 1-2 levels (justified by evidence)
  CE-Medium    → reduce likelihood 0-1 level
  CE-Low       → NO reduction
  CE-Unvalidated → NO reduction (treat as CE-Low)

WORST_CASE_RULE: if control has multiple deployments with different CE ratings,
  use the WORST CE across all deployments for scoring purposes

SCOPE_RULE: a deployment counts toward a risk ONLY IF it runs on an asset inside
  that risk's declared scope. Location is assessed BEFORE quality: a deployment
  outside scope is discarded whatever its CE rating and however fresh its
  evidence
  IF risk declares no asset -> the filter does not apply and every deployment of
    every linked control is considered
  EXCLUSION is always surfaced with the asset that caused it, never silent
```

**On declaring scope.** A risk names the assets it concerns. Declaring them
makes the check stricter, never looser, and a risk that names none keeps the
unfiltered behaviour.

That asymmetry is deliberate. A Tier 1 organisational risk legitimately concerns
no single system, so an empty scope has to remain a valid state rather than a
missing field. Reinterpreting every undeclared risk as concerning nothing would
zero out control effectiveness across an entire existing register at the moment
this rule is adopted, which is a worse answer than the gap it closes.

Threat modelling has carried the same rule since `TINV-4` (a scenario is
mitigated only by a deployment on the asset its component sits on) and
compliance since `AINV-2` (a requirement is covered only inside its declared
scope). Enforced for risk by `RINV-14`.

### §4.7 Residual Risk Validation Gate (MANDATORY: ALL must pass)

```
RESIDUAL_SCORING_GATE:
  □ mitigations fully implemented
  □ evidence provided (configs, logs, dashboards, audit artefacts)
  □ treatment effectiveness confirmed by Risk_Analyst
  □ governance approval documented
  □ risk_drift tracked during treatment period
  □ risk_register updated with decision and rationale

IF any □ = FALSE → residual remains at INHERENT score
```

---

## §5 TREATMENT AND ACCEPTANCE

### §5.1 Treatment Decision Types

```
TREATMENT_DECISIONS := {
  Mitigate:  reduce likelihood/impact through controls           → REQUIRES linked_controls
  Accept:    acknowledge residual within appetite                 → REQUIRES time_bound_expiry
  Transfer:  shift financial/operational impact to third party    → REQUIRES documented_rationale
  Avoid:     eliminate activity creating the risk                 → REQUIRES documented_rationale
}

RULE DEC-1: the treatment decision is made in the Treatment phase and nowhere
            else. It is what the readout presents and the Risk Owner confirms,
            and the gates after it read it (RESIDUAL.1, GATE_CLOSURE.3)
RULE DEC-2: changing it after the readout is a transition back to Treatment
            (GATE_TREATMENT_REVISED), with a reason. The readout confirmation
            and the residual gate conditions are withdrawn, the residual
            re-locks, and the readout is held again on the new decision
```

**Why the decision cannot be an editable field.** While it was, a gate that
read it could be passed by rewriting it. Switching Mitigate to Transfer with a
treatment still running made "all treatments complete" true. Switching to
Avoid in Monitoring made a High risk closable on one line of text, which is
the closure APT-2 exists to refuse. Each change was a permitted edit by the
right role. The defect was that a decision the owner had confirmed could be
replaced without the owner.

### §5.2 Treatment Design Workflow

```
TREATMENT_DESIGN_PHASES:
  Phase_1: Assessment and Feasibility
    PARTICIPANTS: Risk_Owner, GRC_Engineer, Security_SME (for High/Critical risks)
    → identify feasible treatment options
    → validate technical viability, cost, level of effort, timeline
    → map treatments to control framework objectives
    → document residual risk posture under each option

  Phase_2: Stakeholder Commitment
    PARTICIPANTS: Risk_Owner, Treatment_Owner(s), Control_Owner(s), Control_Operator(s)
    → Treatment_Owner confirms commitment to execute
    → Control_Owner confirms control design changes required (if Mitigate)
    → Control_Operator confirms operational feasibility and resourcing
    → agree target dates, dependencies, and success criteria
    → document partial treatment rationale if not all options selected

CONSTRAINT: treatments CANNOT be presented at governance readout without:
  - GRC Engineer feasibility assessment complete
  - Treatment Owner commitment confirmed
  - Control framework mapping documented (if Mitigate decision)
  - Control Owner and Operator acknowledgement (if new or modified control required)

RULE TRT-6: the plan (what, by when, at what effort, to what effect) is
            written while the treatment is Proposed. A change to it withdraws
            any feasibility validation and owner commitment already given.
            After Proposed it is frozen: a new deadline is a date extension,
            approved; anything else is a new treatment
RULE TRT-7: progress and evidence are reported by the treatment's own owner
RULE TRT-8: an approval is decided by a Risk_Owner, a Risk_Stakeholder or the
            CISO, who is neither the requester nor the treatment owner. The
            requester names who decides; they cannot name somebody without
            that authority. Each approval answers one question: approval to
            proceed does not move a date, and a date extension does not
            approve the treatment
```

### §5.3 Treatment SLAs

```
# RECOMMENDED for regulated financial services. Align to your regulatory obligations.
TREATMENT_DECISION_SLA:
  Critical:      7 business days from identification
  High:          15 business days
  Moderate:      30 business days
  Moderate-Low:  45 business days

TREATMENT_EXECUTION_SLA:
  Critical:      30 days
  High:          90 days
  Moderate:      180 days
  Moderate-Low:  360 days
```

### §5.4 Re-evaluation Cadence (During Treatment)

```
RE_EVAL_CADENCE:
  Critical:      every 14 days
  High:          every 30 days
  Moderate:      every 60 days
  Moderate-Low:  every 90 days

CONFIRMS: { exposure_not_increased, treatment_on_track, continued_acknowledgement_appropriate }
```

### §5.5 Acceptance Rules

```
# RECOMMENDED: Aggressive acceptance limits aligned to regulated financial services expectations.
ACCEPTANCE_RULES:
  Critical:      acceptance NOT PERMITTED, must Mitigate, Transfer, or Avoid
  High:          max acceptance period 90 days, reassess every 90 days, max 1 renewal (180 days total)
                 REQUIRES: C-level or ExCo approval
  Moderate:      max acceptance period 180 days, reassess every 180 days, max 1 renewal (360 days total)
                 REQUIRES: VP+ approval
  Moderate-Low:  max acceptance period 360 days, reassess annually, max 2 renewals (3 years total)
                 REQUIRES: Director+ approval
  Low:           acceptance at Risk_Owner discretion, annual review

ACCEPTANCE_PROPERTIES:
  time_bound = TRUE                         # NEVER permanent
  suspends_sla_enforcement = FALSE
  suspends_escalation = FALSE
  suspends_monitoring = FALSE
  requires_risk_stakeholder_oversight = TRUE

EXPIRED_ACCEPTANCE:
  ACTION: flag_expired(Above_Appetite) → risk_reassessment → governance_forum_review → escalate_if_required
  STATE: remains at INHERENT_RISK level until mitigation + evidence validated
```

---

## §6 ESCALATION

### §6.1 Escalation Triggers

```
TRIGGER acceptance_governance_breach:
  condition: exceeds approved {duration, cadence, horizon}
  path:      Risk_Owner → Risk_Stakeholder → CISO → Board_Risk_Committee
  outcome:   approve_continued_acceptance OR mandate_mitigation

TRIGGER treatment_delivery_breach:
  condition: target_date missed + no revised_plan
  path:      Risk_Owner → Risk_Stakeholder → CISO
  outcome:   re-baseline plan OR executive_decision

TRIGGER sla_governance_breach:
  condition: failure to meet {treatment_decision, execution, reassessment} SLA
  path:      Risk_Analyst → Risk_Owner → Risk_Stakeholder
  outcome:   immediate_remediation + sla_restoration

TRIGGER systemic_sla_breach:
  condition: ≥2 risks breach governance_timelines in same quarter
  path:      Risk_Analyst → Governance_Body
  outcome:   root_cause + corrective_measures + executive_visibility

TRIGGER evidence_validation_failure:
  condition: controls implemented but evidence not provided within window
  path:      Risk_Analyst → Risk_Owner → Risk_Stakeholder
  outcome:   provide_evidence OR risk_stays_at_inherent + continued_sla

TRIGGER critical_risk_identified:
  condition: any risk scored Critical (20-25)
  path:      IMMEDIATE notification to CISO + Risk_Stakeholder
  outcome:   emergency treatment decision within 7 business days
```

---

## §7 MONITORING AND REPORTING

### §7.1 Executive KPIs

```
KPI above_appetite_concentration:       priority=P0, view=above-appetite risks by business_impact_category
KPI acceptance_threshold_compliance:    priority=P0, view=% within cadence + horizon limits
KPI risks_outside_agreed_dates:         priority=P0, view=count + exposure value
KPI critical_risk_count:                priority=P0, view=count of Critical-rated risks + treatment status
KPI top_concentration_risk_owners:      priority=P1, view=owners by exposure band
KPI above_appetite_exposure_aging:      priority=P1, view=duration above appetite
KPI aggregate_exposure:                 priority=P2, view=portfolio by impact_band
KPI risk_drift:                         priority=P2, view=inherent-vs-residual delta + duration
```

### §7.2 Operational Metrics

```
METRIC evidence_validation_compliance:  % mitigated risks with validated evidence pre-residual update
METRIC residual_update_integrity:       % updates only after treatment_effectiveness validation
METRIC sla_compliance:                  % meeting {treatment_decision, execution, reassessment} SLAs
METRIC control_posture_target_vs_actual: % controls implemented vs target
METRIC residual_risk_delta_posture:     gap between target posture and accepted residual
METRIC issue_remediation_rate:          % of issues remediated within SLA by severity
```

### §7.3 Governance Enforcement Rules (NON-DISCRETIONARY)

```
RULE MON-1: residual_risk MUST_NOT update until mitigation complete + validated (§4.7)
RULE MON-2: risks under mitigation remain "Acknowledged at Inherent Risk"
RULE MON-3: risk_drift MUST be tracked and reported
RULE MON-4: SLA/acceptance/cadence breaches → ESCALATE (§6)
RULE MON-5: expired acceptances → governance_breach → executive_review
RULE MON-6: Critical risks → standing agenda item at every governance forum until resolved
```

### §7.4 Governance Forum

```
# [CUSTOMISE] Frequency and attendees to match your governance calendar.
FORUM:
  frequency: monthly (RECOMMENDED); fortnightly for Critical risk periods
  mandatory_attendees: Risk_Owners + Treatment_Owners (for approaching/breached SLAs)
  standing: Risk_Analysts (facilitators), GRC_Engineer, CISO
  escalation: Risk_Stakeholders as required

AGENDA := [
  critical_risk_review,
  accepted_risk_review,
  risk_drift_review,
  risks_outside_agreed_dates,
  evidence_validation_check,
  issue_escalation_review,
  executive_kpi_review,
  escalation_determination
]
```

### §7.5 Re-assessment and Reopening (MANDATORY)

```
RULE CYC-1: re-assessment (Monitoring -> Preconditions) and reopening
            (Closed -> Preconditions) each start a NEW assessment cycle, and
            each REQUIRES a recorded reason
RULE CYC-2: before anything changes, the closing cycle is written to the
            append-only phase history: inherent and residual figures,
            treatment decision, acceptance expiry and approver
RULE CYC-3: the treatment decision and any acceptance belong to the cycle that
            made them. They are cleared, and Phase 4 asks again
RULE CYC-4: the previous cycle's inherent score stays on the record, frozen,
            so the risk does not leave the heatmap or the appetite counts
            while it is re-assessed. The residual re-locks, which clears it
            (scoring-model RES-6), and the reported figure falls back to
            inherent (RES-2)
RULE CYC-5: no new score is written until the Phase 2 preconditions pass
            again (§4.1). RINV-8 governs new scoring, not the figures a prior
            cycle left frozen on the record
RULE CYC-6: reopening a Closed risk is a governance act: [CUSTOMISE: CISO]
```

**Why a cycle, and not an edit.** A re-assessment that edits the old figures in
place destroys the evidence of what the organisation believed and when, and a
reopened risk that inherits its old acceptance inherits its expiry with it: an
acceptance that lapsed while the risk was closed makes the reopened risk
non-compliant on arrival (RINV-11), so it cannot be reopened at all. Each of
these was found by running a risk round the loop rather than by reading the
rules one at a time: every rule held on its own, and together they made the
lifecycle one-way.

---

# PART 2: CONTROL MANAGEMENT

## §8 CONTROL OBJECT MODEL

### §8.1 Hierarchy

```
CONTROL_HIERARCHY:
  Level_1: Control_Objective  ("what we achieve": measurable security outcome)
    └── Level_2: Control_Activity  ("what we do to achieve it": specific procedure)
          └── Level_3: Control_Deployment  (activity × asset: "where we do it")

RULES:
  RULE CH-1: every Control_Activity MUST have exactly one parent Control_Objective
  RULE CH-2: every Control_Objective MUST belong to exactly one Control_Family
  RULE CH-3: every Control_Deployment MUST reference one Control_Activity and one Asset
  RULE CH-4: a Control_Objective MAY have zero Control_Activities (scaffolded, not yet decomposed)
  RULE CH-5: a Control_Activity MAY be deployed to 1..N Assets (1:many)
  RULE CH-6: deleting a Control_Objective is BLOCKED if it has linked risks or active deployments
```

### §8.2 Control Object Fields

#### Control_Objective (Level 1)

```
CONTROL_OBJECTIVE := {
  id:                 string,
  title:              string,
  control_family:     enum(Control_Family),
  description:        string,
  control_type:       enum(Automated, Manual, Partially_Automated),
  classification:     enum(Direct, Indirect, Compliance),
  frequency:          enum(Continuous, Weekly, Monthly, Quarterly, Annually),
  kpi:                string,
  sla:                string,
  compliance_mappings: list[enum(...)],
  lifecycle_status:   enum(see §9.1),
  control_owner:      user_ref,
  control_operator:   user_ref,
  linked_policies:    list[policy_id],
  linked_risks:       list[risk_id],
  created_at:         datetime,
  updated_at:         datetime
}
```

#### Control_Activity (Level 2)

```
CONTROL_ACTIVITY := {
  id:                   string,
  parent_objective_id:  objective_id,
  title:                string,
  description:          string,
  category:             enum(Control_Activity, Documentation, Framework),
  compliance_scope:     list[enum(...)],
  compliance_ref:       string,
  lifecycle_status:     enum(see §9.2),
  assigned_operator:    user_ref,
  priority:             enum(P0, P1, P2, P3),
  created_at:           datetime,
  updated_at:           datetime
}
```

#### Control_Deployment (Level 3, join object)

```
CONTROL_DEPLOYMENT := {
  id:                    uuid,
  control_activity_id:   activity_id,
  asset_id:              asset_id,       # FK → Asset Register / CMDB
  deployment_status:     enum(see §9.3),
  ce_rating:             enum(CE-High, CE-Medium, CE-Low, CE-Unvalidated),
  ce_last_assessed:      date,
  ce_assessed_by:        user_ref,
  ce_evidence_ref:       string,
  last_test_date:        date,
  next_test_due:         date,
  test_result:           enum(Pass, Fail, Partial, Not_Tested),
  test_performed_by:     user_ref,
  created_at:            datetime,
  updated_at:            datetime
}
```

### §8.3 Control Families

```
# [CUSTOMISE] Align to your control framework. RECOMMENDED baseline (16 families):
CONTROL_FAMILIES := {
  Asset_Management, Business_Continuity, Change_Management,
  Application_Security, Communications_Security, Configuration_Management,
  Data_Management, Identity_and_Access_Management, Incident_Response,
  Network_Operations, Risk_Management, Security_Awareness_and_Training,
  Security_Governance, Third_Party_and_Supplier_Risk,
  Systems_Monitoring_and_Detection, Vulnerability_Management
}
```

---

## §9 CONTROL LIFECYCLE STATES

### §9.1 Control_Objective Lifecycle

```
OBJECTIVE_STATES:
  Design, Implementation, Operating, Failure, Redesign, Deprecated

VALID_TRANSITIONS:
  Design          → Implementation  (when ≥1 activity defined + deployment plan exists)
  Implementation  → Operating       (when all target deployments active + first CE assessed)
  Operating       → Failure         (when CE-Low on critical deployment OR test result = Fail)
  Failure         → Redesign        (when remediation requires architectural change)
  Failure         → Operating       (when remediated + CE re-assessed)
  Redesign        → Implementation  (when redesigned and ready for re-deployment)
  Operating       → Deprecated      (governance-approved retirement)

BLOCKING RULES:
  RULE OL-1: CE fields ONLY editable when status = Operating
  RULE OL-2: test scheduling ONLY active when status = Operating
  RULE OL-3: Deprecated BLOCKED if linked risks ≠ { Closed, Accepted, Transferred }
  RULE OL-4: Operating REQUIRES ≥1 Control_Deployment in active state
  RULE OL-5: Failure TRIGGERS warning banner on ALL linked risk records
```

### §9.2 Control_Activity Lifecycle

```
ACTIVITY_STATES: Draft, Active, Suspended, Retired

RULE AL-1: Retiring with active deployments REQUIRES all deployments Decommissioned first
RULE AL-2: Draft activities CANNOT be linked to risk records
```

### §9.3 Control_Deployment Lifecycle

```
DEPLOYMENT_STATES: Planned, Active, Degraded, Failed, Decommissioned

RULE DL-1: Failed → trigger Failure propagation check on parent Objective
RULE DL-2: CE ONLY editable when status = Active, Degraded OR Failed
RULE DL-3: Decommissioned deployments are READ-ONLY
RULE DL-4: Failed -> Active REQUIRES a CE re-assessment recorded AFTER the
           failing test. The evidence held when the test failed does not count
```

---

## §10 CONTROL TESTING

### §10.1 Testing Cadence

```
TEST_CADENCE:
  Continuous controls:  test every 3 months (RECOMMENDED)
  Monthly controls:     test every 6 months
  Quarterly controls:   test every 12 months
  Annual controls:      test every 24 months

RULE TST-1: test results are IMMUTABLE; corrections create new records
RULE TST-2: test failure triggers CE re-assessment
RULE TST-3: overdue test (> cadence + 30 days) auto-downgrades CE to CE-Unvalidated
```

### §10.2 CE Expiry

```
CE_EXPIRY:
  Continuous: 2 months | Monthly: 6 months | Quarterly: 12 months | Annual: 24 months
EXPIRED_CE → auto-downgrade to CE-Unvalidated; no manual override
```

### §10.3 Effectiveness Review After Repair (MANDATORY)

```
CONTROL_REVIEW_STATES: Open, Completed, Cancelled

RULE REV-1: a deployment repaired back to Active (Degraded -> Active,
            Failed -> Active) opens exactly one effectiveness review, due
            within [CUSTOMISE: 10] days, assigned to the roles in PERM-1 control
RULE REV-2: a review completes only when the deployment's MOST RECENT test
            is a pass recorded AFTER the review opened, with the deployment
            live and rated above CE-Unvalidated with evidence. A pass from
            before a later failure does not count, and the remediation
            assessment that let it return (DL-4) is not a test
RULE REV-3: completion prompts everything that depends on the control to
            re-assess, in the terms of its own lifecycle:
              linked risks in scope       -> flagged Control_Recovered; analyst
                                             and owner notified
              threat scenarios it mitigates, still open
                                          -> AppSec partner and system owner
                                             notified to re-confirm
              requirements it evidences, in Gap
                                          -> requirement owner notified
            Nothing is restored on their behalf
RULE REV-4: an open review past its due date is escalated to the CISO, once
RULE REV-5: a review is cancelled with a reason, for instance when the control
            fails again; a new one opens on the next repair
```

**Why a repair is not a recovery.** Before REV-1, a control coming back was
silent. The risk it held up stayed at its inherent score, the scenario it
mitigated stayed open, and the requirement it evidenced stayed in Gap, with
nothing telling anyone to look. Restoring them automatically would have been
worse: a control repaired is not a control shown to work, and the residual,
the mitigation and the coverage were each earned by evidence the failure had
contradicted. The retest is what earns the prompt, and the prompt is all the
engine does.

---

## §11 INTER-MODULE RELATIONSHIPS: CONTROLS

### §11.1 Controls ↔ Risk Register

```
RELATIONSHIP risk_controls:
  type:   M:M (many risks ↔ many control_objectives)
  join:   risk_controls { risk_id, control_id, ce_at_assessment, assessed_date }

  RULE RCR-1: CE at assessment is SNAPSHOTTED into the join record
  RULE RCR-2: subsequent CE changes FLAG risk for re-evaluation but do NOT auto-update
  RULE RCR-3: worst-case CE across all deployments informs likelihood (per §4.6)
  RULE RCR-4: Control in Failure state → warning on ALL linked risk records
  RULE RCR-5: Design/Implementation controls CANNOT be used as CE evidence
```

### §11.2 CE Change → Risk Re-evaluation Trigger

```
TRIGGER ce_change_impact:
  WHEN: ce_rating changes on any deployment linked to a risk
  IF degradation:
    flag risk "Control_Changed: Re-evaluation Required"
    re-evaluation within: Critical: 5bd | High: 10bd | Moderate: 20bd | Mod-Low: 30bd
  IF improvement AND residual_score_locked:
    flag risk "Control_Improved: Residual Update Eligible"
    full validation gate (§4.7) still required
```

### §11.3 Controls ↔ Issues

```
RELATIONSHIP control_issues:
  type:   1:N (one control_deployment → many issues)
  RULE CI-1: test result = Fail → auto-create Issue linked to deployment
  RULE CI-2: issue remediation → triggers CE re-assessment on linked deployment
  RULE CI-3: issue breaching SLA → evaluate for risk register promotion (per §3.6)
```

---

# PART 3: POLICY GOVERNANCE

## §12 POLICY HIERARCHY

### §12.1 Structure

```
POLICY_HIERARCHY:
  Level_1: Policy         "the WHY and WHAT: organisational governance commitment"
    └── Level_2: Standard  "the HOW: technical and procedural implementation requirements"
          └── Level_3: Control_Objective  "the WHAT WE ACHIEVE: measurable outcome"
                └── Level_4: Control_Activity  "the WHAT WE DO: specific procedures"

HIERARCHY_RULES:
  RULE PH-1: Policy MUST have ≥1 linked Control_Objective (or governance_gap)
  RULE PH-2: Standard MUST link to exactly one parent Policy
  RULE PH-3: Control_Objective MAY map to multiple Policies and Standards (M:M)
  RULE PH-4: Policy MUST be owned by named Policy_Owner (≥ Director)
  RULE PH-5: orphaned Standards → governance_gap → assign within 30 days
```

### §12.2 Policy Object Fields

```
POLICY := {
  id, title, version (semver), status (see §13.1),
  policy_type: enum(Security, Privacy, Operational, Compliance, Governance),
  policy_owner, policy_approver (CISO+),
  effective_date, next_review_date, review_cycle: enum(Annual, Biennial),
  scope, compliance_mappings, linked_standards, linked_controls, linked_risks,
  exception_count, version_history
}
```

### §12.3 Policy Exception Fields

```
POLICY_EXCEPTION := {
  id, policy_id (FK), title, requestor,
  business_justification, risk_statement,
  compensating_controls: list[objective_id],
  status: enum(Requested, Approved, Rejected, Expired),
  approved_by, effective_date, expiry_date (MANDATORY),
  rmf_promoted: boolean, rmf_risk_id (FK if promoted)
}

EXCEPTION_RULES:
  RULE PE-1: ALWAYS time-bound (max 1yr; CISO approval for 2yr)
  RULE PE-2: without compensating controls → auto-escalate for risk promotion
  RULE PE-3: systemic/prolonged → MUST promote to risk register
  RULE PE-4: expiry within 30d → notify Policy_Owner + requestor
  RULE PE-5: expired without renewal → governance_gap; notify CISO
  RULE PE-6: a request is corrected by its requester, while Requested. What was
             approved or rejected is not edited afterwards, its expiry least
             of all
  RULE PE-7: an exception is decided by somebody other than its requester.
             Expiry is the platform's act on the date; nobody expires one by hand
```

---

## §13 POLICY LIFECYCLE STATES

### §13.1 Policy Lifecycle

```
POLICY_STATES: Draft, Under_Review, Approved, Active, Under_Revision, Deprecated

BLOCKING RULES:
  RULE PL-1: Active REQUIRES { approver signed off, effective_date, ≥1 linked control }
  RULE PL-2: Deprecated BLOCKED if linked risks ≥ Moderate
  RULE PL-3: Under_Revision remains enforceable
  RULE PL-4: new version REQUIRES increment + change_summary
  RULE PL-5: an approval covers the text approved. Editing the text before the
             policy is Active voids the approval, and opening a revision clears
             it: every version is approved in its own right (PINV-5)
  RULE PL-6: the text of an Approved or Active policy is frozen. To change it,
             open a revision

REVIEW TRIGGERS: regulatory change, incident, audit finding, >5 exceptions, linked risk → Critical/High
```

---

## §14 POLICY RELATIONSHIPS

### §14.1 Policy → Control Cascades

```
RULE PC-1: policy revision → control re-alignment check within 30 days
           ENFORCED BY: PINV-7. Unconfirmed alignments become governance gaps.
RULE PC-2: policy deprecation → control_objectives re-mapping within 60 days
           ENFORCED BY: PINV-3. Linkages are preserved, never silently dropped.
RULE PC-3: unmapped control_objectives → governance_gap; report monthly
```

### §14.2 Policy → Risk Cascades

```
RULE PR-1: policy failure → linked risk records must reflect
RULE PR-2: exception promoted to risk → bidirectional linkage maintained
```

---

## §15 COMPLIANCE FRAMEWORK MAPPING

```
COMPLIANCE_FRAMEWORKS := [CUSTOMISE: e.g. { SOC2, ISO27001, FedRAMP, HIPAA, DORA, PCI_DSS }]

RULE CF-1: policies/standards MUST declare compliance frameworks
RULE CF-2: control_objectives inherit mappings from linked policies/standards
RULE CF-3: coverage gaps → governance_gaps in dashboard
RULE CF-4: annual-audit frameworks MUST have Annual review cycle
```

---

# PART 4: INVARIANTS (HARD RULES, NEVER VIOLATED)

## §16 Risk Management Invariants

```
INVARIANT RINV-1:  residual_risk NEVER updated without validated evidence
INVARIANT RINV-2:  risk_appetite NEVER downgraded without formal governance
INVARIANT RINV-3:  control_owners NEVER assigned as risk_owners
INVARIANT RINV-4:  acceptance NEVER permanent, always time-bound
INVARIANT RINV-5:  Critical risks NEVER accepted, must Mitigate, Transfer, or Avoid
INVARIANT RINV-6:  risk_readout NEVER skipped for risks rated Moderate or above
INVARIANT RINV-7:  issues NEVER scored as risks without promotion criteria met
INVARIANT RINV-8:  scoring NEVER begins without preconditions (§4.1) satisfied
INVARIANT RINV-9:  planned/partial/unvalidated controls NEVER reduce residual risk
INVARIANT RINV-10: every risk MUST have Risk_Owner AND Risk_Stakeholder
INVARIANT RINV-11: expired risks ALWAYS escalated, no silent expiry
INVARIANT RINV-12: treatments NEVER presented at readout without GRC Engineer validation + treatment owner commitment
INVARIANT RINV-13: partial treatment selection ALWAYS documented with rationale
```

## §17 Control Management Invariants

```
INVARIANT CINV-1:  CE evidence REQUIRED for any rating other than CE-Unvalidated
INVARIANT CINV-2:  Design/Implementation controls NEVER used as CE evidence
INVARIANT CINV-3:  Control_Owner NEVER assigned as Risk_Owner for linked risks
INVARIANT CINV-4:  CE assessment NEVER on Decommissioned deployments
INVARIANT CINV-5:  Failure state ALWAYS propagates warning to linked risks
INVARIANT CINV-6:  worst-case CE ALWAYS used in scoring (never best-case)
INVARIANT CINV-7:  test history IMMUTABLE; no edits, only superseding records
INVARIANT CINV-8:  control retirement BLOCKED if linked risks above-appetite and unmitigated
INVARIANT CINV-9:  asset decommission NEVER silently removes risk-control linkages
INVARIANT CINV-10: CE expiry auto-downgrades to CE-Unvalidated; no override
```

## §18 Policy Management Invariants

```
INVARIANT PINV-1:  Active policy MUST have ≥1 linked control_objective
INVARIANT PINV-2:  policy exceptions NEVER permanent, always time-bound
INVARIANT PINV-3:  deprecation NEVER silently removes risk-policy linkages
INVARIANT PINV-4:  compliance-mapped policies MUST have Annual review, no exceptions
INVARIANT PINV-5:  approval REQUIRES CISO+, no self-approval by Policy_Owner
INVARIANT PINV-6:  Under_Revision policies remain enforceable
INVARIANT PINV-7:  standard revision ALWAYS triggers control alignment check
INVARIANT PINV-8:  retirement BLOCKED if linked risks Critical/High and unmitigated
INVARIANT PINV-9:  version history IMMUTABLE, always retained for audit
```

---

# PART 5: THREAT MANAGEMENT

## §19 THREAT MODEL LIFECYCLE

### §19.1 Structure and Applicability

```
THREAT_MODEL_SCOPE := all { new_features_with_material_impact, architectural_changes, critical_systems }

THREAT_SCENARIO := {
  category: enum(STRIDE - Spoofing, Tampering, Repudiation, Information_Disclosure, Denial_of_Service, Elevation_of_Privilege),
  inherent_severity: enum(Critical, High, Medium, Low),
  status: enum(Identified, Mitigated, Accepted, Promoted_To_Risk)
}
```

#### Component decomposition

A component is not a box on a diagram. What data it handles and where it sits
determine what a compromise costs and which boundary it crosses, so both are
first-class attributes rather than prose in a description.

```
THREAT_COMPONENT := {
  component_type: enum(Process, Datastore, External_Entity, Data_Flow, Trust_Boundary),

  # -- what it handles --------------------------------------------------
  data_classification: enum(...),      # [CUSTOMISE] ordered least to most sensitive
  data_types:          set(...),       # [CUSTOMISE] your own data taxonomy

  # -- where it sits ----------------------------------------------------
  trust_zone:  enum(...),              # [CUSTOMISE] each zone carries a trust level
  exposure:    enum(...),              # [CUSTOMISE] how reachable it is
  attack_surface_id,                   # may differ from the model's primary asset

  # -- for Data_Flow components -----------------------------------------
  source_component_id, target_component_id
}

# [CUSTOMISE] Ordered least to most sensitive. The ORDER is what TINV-9 and
# TINV-11 read, not the labels.
DATA_CLASSIFICATIONS: Public < Internal < Confidential < Restricted
SENSITIVE_THRESHOLD:  Confidential

# [CUSTOMISE] Ordered least to most trusted. A flow between zones of differing
# trust is a boundary crossing, and boundary crossings are where the
# interesting threats are.
TRUST_ZONES: Public_Internet(0) < DMZ(1) = Third_Party(1)
             < Internal_Network(2) < Restricted_Enclave(3)

# [CUSTOMISE] Informs, but NEVER sets, severity.
EXPOSURE_LEVELS: Internet_Facing, Partner_Facing, Internal_Only, Isolated

INVARIANT TINV-9: A component handling data at or above SENSITIVE_THRESHOLD MUST
declare the trust zone it sits in. "Somewhere in the estate" is not an answer to
where the crown jewels are.

RULE TMC-1: exposure and trust_zone are decomposition facts. They inform
            severity judgement; they never compute it. Severity remains a
            human assessment against the architecture as designed (§19.4).
```

### §19.2 Lifecycle Phases

```
THREAT_MODEL_STATES: Scope, Decomposition, Threat_Analysis, Mitigation_Design, Review, Active, Deprecated

VALID_TRANSITIONS:
  Scope             → Decomposition      (REQUIRES ≥1 linked asset / attack_surface)
  Decomposition     → Threat_Analysis    (REQUIRES ≥1 trust boundary or component)
  Threat_Analysis   → Mitigation_Design  (when ≥1 threat scenario is defined)
  Mitigation_Design → Review             (all critical/high threats mitigated or decisioned)
  Review            → Active             (AppSec + System_Owner sign-off)
```

### §19.3 Invariants & Validation Gates

```
INVARIANT TINV-1: Threat Scenario MUST have at least one assigned mitigation OR be accepted locally (Low only) OR promoted to Risk Register (Medium+).
INVARIANT TINV-2: Threat Model CANNOT proceed from Review to Active without AppSec and System_Owner sign-off.
INVARIANT TINV-3: Medium, High, or Critical threat scenarios CANNOT be "Accepted" without promotion to the formal GRC risk register.
INVARIANT TINV-4: Full Mitigation of a threat scenario REQUIRES an active, linked control_deployment. 
INVARIANT TINV-5: Low severity threat scenario accepted locally MUST carry a time-bound acceptance_expiry (max 12 months). Re-evaluation required on expiry. Equivalent to RINV-4 for risk-layer acceptance.
RULE TM-PARTIAL: threat_scenario.status CANNOT be set to Mitigated if any threat_mitigation_links row for that scenario carries effectiveness_assurance = Partially_Mitigated. Scenario remains Identified. A distinct UI state "Partially Mitigated" may be derived for display purposes from the link table but is not a database status value.

RULE TINV-13: a sign-off covers what was signed. Changing a scenario, a
              component, a mitigation, an acceptance, a promotion or an owner
              after a signature clears both signatures and says why. On an
              Active model it also returns the model to Review
RULE TM-OWN:  who owns a threat model is changed by the roles in PERM-1, not
              by its system owner
RULE (ROLE-4): a locally accepted scenario records who accepted it, and when

VIOLATION(TINV-*) → Blocks state transition.
```

### §19.4 Environmental Context (INFORMATIVE, NEVER DETERMINATIVE)

Threat modelling is not performed in isolation. A model is built against an asset
that already carries deployed controls and recorded risks, and ignoring that
produces findings the organisation resolved two years ago.

The moment existing controls are allowed to *suppress* identification, however,
the model stops describing the system. This is the threat-modelling analogue of
**LKH-3**, which scores inherent likelihood with no control adjustment: a threat
is identified against the architecture **as designed**, not **as currently
defended**. A well-controlled system must not appear threat-free, because the
record of the threat is exactly what is needed on the day the control fails.

```
CONTEXT_SURFACE := read_only {
  control_coverage(asset) → per deployment: { effective | weak | absent }, with reason
  risk_posture(asset)     → linked risks, current rating, above or within appetite
  gaps(model)             → decomposed exposure with no corresponding coverage
}

# Context classifies deployments using THE SAME FILTERS as the scoring engine.
# A control the engine will not count toward residual risk must not be presented
# to a threat modeller as coverage.
effective := lifecycle_status = Operating            # CINV-2
             AND ce_rating ≠ CE-Unvalidated          # CINV-1
             AND ce_rating > weak_coverage_threshold # [CUSTOMISE]
weak      := operating, but CE at or below the weak threshold, or unvalidated
absent    := no deployment of a relevant control family on the asset

RULE CTX-1: The context surface is READ-ONLY. No context value may write to a
            threat_scenario, a threat_component, or a mitigation link.
RULE CTX-2: Context NEVER creates, resolves, or downgrades a scenario, and never
            adjusts inherent_severity.
RULE CTX-3: Mitigated REQUIRES an explicit threat_mitigation_links row asserted
            by a person. The ambient presence of a control is not mitigation.
RULE CTX-4: Absence of context NEVER blocks identification. A model on an asset
            with no controls and no risks proceeds normally.
RULE CTX-5: The STRIDE category → control family relevance map is used ONLY to
            rank the coverage panel. It never links, mitigates, or excludes.

INVARIANT TINV-7: Environmental control posture is informative, never
determinative. A scenario is never resolved by the ambient presence of a control.
  ENFORCEMENT: the context engine has no write path; Mitigated requires a
  mitigation link (TINV-4).

INVARIANT TINV-11: An Active threat model has NO component at or above
SENSITIVE_THRESHOLD without at least one threat scenario.
  ENFORCEMENT: the Review → Active gate walks every component above the
  threshold. You decomposed it and declared what it handles; silence on it is a
  gap the scenario list cannot surface on its own.
```

**The direction of travel matters.** A gap identified by the context surface is
an *input to judgement*, never an automatic finding. It tells the modeller where
to look. The corresponding output, a threat the environment does not cover, is
recorded as a scenario by a person, and it is the scenario, not the gap, that
carries governance weight and reaches the risk register.

**What the connective tissue buys.** Threat modelling that runs blind duplicates
the register and re-litigates settled decisions. Threat modelling that defers to
the register stops finding anything. Holding context to *informative* keeps both
failure modes closed: the modeller sees the environment, and the model still
describes the system.

### §19.5 Risk Register Linkage

Most threats on a mature system map onto exposures the register already carries.
Minting a new register entry for each one corrupts the register rather than
improving it, so **linking** and **promoting** are distinct operations.

```
THREAT_SCENARIO_RISK_LINK := {
  scenario_id, risk_id,
  link_type: enum(...),          # [CUSTOMISE] see below
  rationale: text,
  linked_by, linked_at
}

# [CUSTOMISE] Exactly ONE link type may carry creates_risk = true. The loader
# refuses a configuration with zero, or with more than one.
LINK_TYPES:
  Represents      creates_risk: false   resolves_scenario: true
  Contributes_To  creates_risk: false   resolves_scenario: false
  Promoted_From   creates_risk: true    resolves_scenario: true

RULE TSR-1: A scenario either promotes into a NEW risk or references EXISTING
            ones. Never both.
RULE TSR-2: resolves_scenario = true means the register demonstrably carries the
            exposure, so the scenario counts as resolved for TINV-1 whether the
            record was minted by promotion or already existed.
RULE TSR-3: Contributes_To does NOT resolve a scenario. Partial representation is
            an open threat, consistent with TM-PARTIAL.
RULE TSR-4: Unlinking NEVER deletes the risk record. The link goes; the register
            entry and its phase history stand.

INVARIANT TINV-8: A scenario either promotes into a new risk or references
existing ones, never both; the register never gains a duplicate exposure.

INVARIANT TINV-10: Every scenario status change carries a rationale or a linked
artefact. Accepted requires an acceptance rationale; Mitigated requires a
mitigation link or a rationale.
```

#### Scenario working record

A scenario is worked over time by AppSec, engineering, and risk. That
conversation is part of the record, not a side channel in a chat tool.

```
THREAT_SCENARIO_COMMENT  := { scenario_id, parent_comment_id, body,
                              created_by, created_at }

THREAT_SCENARIO_EVIDENCE := { scenario_id, title, evidence_ref, evidence_type,
                              supports, notes, supersedes_id,
                              created_by, created_at }

RULE TSE-1: Evidence is APPEND-ONLY, enforced at the database layer, for the same
            reason control test history is (TST-1): evidence that can be edited
            after the fact is not evidence. Superseding an entry creates a new
            record referencing the original.
RULE TSE-2: evidence_ref is a REFERENCE, such as a scan result, design document, test
            report, or ticket. Storage of the artefact is the organisation's
            concern, not this specification's.
RULE TSE-3: The `supports` field records WHAT the evidence was offered for, so an
            assessor can see whether the claim and the proof match.
RULE TSE-4: Re-opening a resolved scenario REQUIRES a reason, recorded on the
            scenario and in the audit trail.
```

## §20 THREAT CASCADE ENGINE

### §20.1 Promotion to Risk Register

```
PROMOTE_THREAT_TO_RISK WHEN:
  inherent_severity IN (Medium, High, Critical) AND mitigation is infeasible
  OR status = Identified AND remediation_timeline exceeds 30 days without interim mitigation

POST_PROMOTE: 
  create_risk_record + assign_risk_owner(system_owner) 
  bidirectional_link created between threat_scenario and risk
```

### §20.2 Control Failure Cascade

```
TRIGGER tm_control_failure:
  WHEN: control_deployment linked via threat_mitigation_links transitions to Failure
  IF threat_scenario was previously Mitigated:
    threat_scenario.status = Identified
    threat_model.lifecycle_state = Review (reopened)
    notify(System_Owner, AppSec, Risk_Owner of any linked promoted risk)
    IF duration > 15bd → PROMOTE_THREAT_TO_RISK
```

### §20.3 Mitigation Success Cascade

```
TRIGGER tm_mitigation_success:
  WHEN: threat_scenario.status transitions to Mitigated
        (≥1 mitigation link, all Fully_Mitigated, so TINV-4 and TM-PARTIAL are satisfied)
  FOR EVERY risk record carrying this scenario
      (promoted_risk_id, OR any threat_scenario_risk_link):
    flag "Linked_Threat_Mitigated" → re-evaluation eligible
    notify(Risk_Owner, Risk_Analyst)

  # The cascade grants eligibility, never an outcome.
  Risk residual score NOT automatically updated: the full RINV-1 gate
  (all five conditions) is still required.
```

This is the mirror of §20.2, and the reason the loop is bidirectional. A control
failure re-opens a threat; a mitigation makes the corresponding risk eligible for
re-evaluation. Neither direction moves a score on its own.

---

# PART 6: COMPLIANCE AND ASSURANCE

## §21 FRAMEWORK REGISTER

### §21.1 Requirements Are Records, Not Names

§15 CF-2 had control objectives inherit their compliance mappings from the
policies that referenced them. That model cannot answer the only question an
assessor actually asks.

A policy mapped to three clauses passes all three to every control beneath it.
The system can then say a control is "ISO-mapped", but not *which clause* it
satisfies, and therefore not what evidence to produce for any one of them. CF-3
promises that coverage gaps become governance gaps, and that promise is
unkeepable under inheritance: a gap cannot be detected without the set to compare
against, and a list of framework **names** is not that set.

```
COMPLIANCE_FRAMEWORK := {
  id, name, version,               # version is IDENTITY, see 21.3
  authority, source_url,
  redistributable: bool,           # see 21.2
  licence_note: text,
  adopted: bool                    # see 21.4
}

COMPLIANCE_REQUIREMENT := {
  framework_id, ref,               # the identifier as the framework writes it
  title,
  requirement_text: text | NULL,   # NULL where the licence forbids carrying it
  category, sort_order
}

RULE CFR-1: A requirement is a first-class record. Coverage, gaps and evidence
            all attach to it, never to the framework as a whole.
RULE CFR-2: Requirement identifiers are the framework's own. Do not renumber.
RULE CFR-3: Catalogues are CONFIGURATION, loaded from a directory beside the
            operating model. Adding a framework is a file, not a migration.
```

**§15 CF-2 is superseded.** Policies keep their own framework mappings, which
answer a different question: which regimes this policy exists to serve. Control
coverage is now asserted directly against requirements and is not inherited from
anything.

### §21.2 Licensing (ENFORCED, NOT DOCUMENTED)

Most compliance frameworks worth mapping to are copyrighted. A specification
that ships their text is redistributing content it has no right to, and a
repository that says "do not add ISO content" in a README has written a policy,
not a control.

```
RULE LIC-1: A framework catalogue declares `redistributable`.
RULE LIC-2: redistributable = false MUST ship with NO requirement text. The
            framework record and its identifiers may ship; the prose may not.
RULE LIC-3: The loader REFUSES a catalogue violating LIC-2, at boot, naming the
            file. A refusal, not a warning: a warning at boot is a warning
            nobody reads.
RULE LIC-4: Licensed content is imported by the operator from their own copy,
            into the DATABASE. The importer never writes back into the
            repository, so licensed text cannot be committed by accident.

INVARIANT AINV-6: A framework whose content may not be redistributed never
carries requirement text in the repository.
  ENFORCEMENT: refused at catalogue load, before a single row is written.
```

AINV-6 is about the repository, so it is checked where the repository's files
are read. Text the operator imported into the database under LIC-4 is the rule
working as intended, and must not stop that framework being adopted.

| Framework | Ships with text | Why |
|---|---|---|
| NIST CSF 2.0, SP 800-53, SP 800-171 | **Yes** | US federal government works, not subject to domestic copyright |
| EU instruments (DORA, NIS2, GDPR, AI Act) | Yes, with attribution | Published in the Official Journal under the EU reuse notice |
| ISO/IEC 27001, 27002 | **No** | ISO copyright, sold per seat. Identifiers referenced only |
| CIS Controls | **No** | Distributed under terms requiring licence acceptance |
| PCI DSS | **No** | PCI SSC copyright |
| SOC 2 Trust Services Criteria | **No** | AICPA copyright |

This table is guidance for implementers, not legal advice. Confirm the current
terms of anything you load.

### §21.3 Version Is Identity

```
RULE CFV-1: (framework, version) is the identity of a requirement set.
RULE CFV-2: A framework's version is IMMUTABLE once requirements are loaded.
            Publishing a new version creates a NEW framework record.

INVARIANT AINV-7: A framework version is immutable once its requirements exist.
```

ISO 27001:2013 to :2022 renumbered, merged and retired Annex A controls. Editing
the version in place would silently re-point every existing coverage assertion at
a clause that may no longer mean the same thing, and the Statement of
Applicability would still look complete. A migration between versions is a
governed exercise, not a field update.

```
RULE CFV-3: A framework made or imported in the platform starts as a DRAFT.
            While it is a draft its details, version and requirements may
            change, and no control may be linked to a requirement and no
            position assessed. Adopting it PUBLISHES it, and from then on
            CFV-2 applies: its requirements and version are frozen.
RULE CFV-4: A change to a published framework is a NEW VERSION: a new draft
            record holding a copy of its requirements, which names the
            version it replaces. One draft successor at a time. Adopting the
            new version, in one act:
              - copies each control link on a ref present in both versions,
                with a rationale naming where it came from
              - moves every asset that declared the old version in scope to
                the new one
              - retires the old version (ADO-4)
            Positions do NOT carry: every requirement of the new version
            starts at Not_Assessed, because a clause that kept its number
            may not mean the same thing.
```

A draft exists so that a framework can be built, or an import checked, before
anything depends on it. Freezing on adoption is what keeps AINV-7 true: the
moment a coverage assertion could point at a requirement, the requirement stops
moving. Carrying links rather than positions is the line between work that
survives a new version (which control addresses which clause) and judgements
that must be made again (whether the clause is met).

### §21.4 Adoption

```
RULE ADO-1: A loaded framework is REFERENCE MATERIAL until adopted.
RULE ADO-2: Only an adopted framework carries assessed positions, and only
            adopted frameworks appear in a posture figure.
RULE ADO-3: Un-adopting does not delete assessments. It means the organisation
            is no longer making those claims, so they stop being counted.

RULE ADO-4: A framework is RETIRED, not deleted, while anything refers to
            it: a link, an assessed position, an asset scope, an adoption or
            publication in the audit trail, or a catalogue file (which would
            load it again). One nothing refers to is deleted. An adopted
            framework is dropped before it is retired. A retired framework
            cannot be adopted or linked, takes no part in a cascade, stays
            retired when the catalogue is reloaded, and may be restored
            unless the version that replaced it is published.
RULE ADO-5: compliance.adopt in governance.yml applies when a catalogue
            framework is FIRST loaded. After that, adoption is a decision
            recorded in the platform, and a restart does not undo it.

INVARIANT AINV-8: Only an adopted framework carries an assessed position.
```

Frameworks are managed by the roles that adopt them (GRC_Engineer, CISO,
Admin). Creating, importing, editing a draft, starting a new version, retiring
and restoring are each audited.

---

## §22 STATEMENT OF APPLICABILITY

### §22.1 Assessment States

Every requirement of an adopted framework carries exactly one position. `Not
Assessed` is a real state rather than a missing row, because "nobody has looked
at this" is itself a finding and has to be countable.

```
REQUIREMENT_ASSESSMENT_STATES:
  Not_Assessed     initial; nobody has taken a position
  Not_Applicable   excluded from scope, with justification (22.2)
  Applicable       in scope, coverage not yet established
  Covered          a live control satisfies it (23.1)
  Compensating     met by a time-bound compensating control (23.3)
  Gap              applicable and not covered. An honest answer.
```

Full transition table: [state-transitions.md §9](./state-transitions.md).

### §22.2 Exclusion Requires Justification

```
RULE SOA-1: Not_Applicable ALWAYS carries a documented rationale.
RULE SOA-2: Reversing an exclusion also carries a reason: it changes the SoA.

INVARIANT AINV-1: An excluded requirement always carries its justification.
  ENFORCEMENT: CHECK constraint plus a gate precondition.
```

ISO 27001 requires a documented justification for every excluded control. An
unexplained exclusion is the single most common finding raised against a
Statement of Applicability, which is exactly why this is a constraint rather than
a field somebody is encouraged to fill in.

---

## §23 COVERAGE

### §23.1 Coverage Is Asserted, and Must Be Live

```
CONTROL_REQUIREMENT_LINK := {
  objective_id, requirement_id,
  coverage_level: enum(...),       # [CUSTOMISE] see 23.2
  rationale, asserted_by, asserted_at
}

RULE COV-1: A link is a PERSON'S ASSERTION. Nothing infers coverage from a
            shared policy, a matching control family, or a keyword. The same
            argument as TINV-7: ambient presence is not mitigation.
RULE COV-2: Covered REQUIRES a satisfying link whose control objective is
            Operating AND which has a live deployment on an asset inside the
            framework's declared scope.
RULE COV-3: Coverage is re-checked on every write, not only on entry. A register
            that checks once reports a posture that was true once.
RULE COV-4: An adopted framework with NO asset in scope may not report coverage.

INVARIANT AINV-2: A requirement is Covered only while a satisfying control is
Operating and live where the requirement applies.

INVARIANT AINV-9: No requirement is Covered while no asset declares itself in
that framework's scope.
```

**Why deployment and not the objective.** An objective marked Operating proves
the control exists somewhere. It does not prove it exists on the estate the
requirement applies to, and an assessor samples the estate rather than the
register. This is TINV-4's argument, applied to compliance.

**Why "inside scope" and not "on every in-scope asset".** The stricter rule is
the more flattering one to write and an unusable one to live with. Requirements
apply to different parts of an estate, so a single global scope would leave
almost everything permanently uncovered, and the first thing anyone would do is
stop declaring scope at all. Asset-level shortfall is REPORTED against the
requirement instead, where it informs rather than blocks. The choice is the same
one made for environmental context in §19.4.

### §23.2 Partial Coverage Is a Gap

```
# [CUSTOMISE] Exactly what each level means is yours; that a non-satisfying
# level exists is not.
COVERAGE_LEVELS:
  Full           satisfies: true    time_bound: false
  Partial        satisfies: false   time_bound: false
  Compensating   satisfies: true    time_bound: true

RULE COV-5: A requirement resting only on non-satisfying links is NOT covered.
RULE COV-6: Status is derived from the WHOLE link set. Downgrading the last
            satisfying link re-opens the requirement rather than leaving a
            Covered position resting on nothing.

INVARIANT AINV-3:  Partial coverage is a gap, never coverage.
INVARIANT AINV-10: A coverage assertion always uses a configured level.
```

This is TM-PARTIAL for compliance, and it exists for the same reason: a
requirement half-satisfied is a requirement not satisfied. Giving partial
coverage a status of its own would let it close out a Statement of Applicability.

### §23.3 Compensating Coverage Is Never Permanent

```
RULE COV-7: A compensating position ALWAYS carries an expiry, within the
            configured maximum.
RULE COV-8: Expiry without replacement returns the requirement to Gap.

INVARIANT AINV-4: A compensating position is never permanent.
```

The same principle as RINV-4 for risk acceptance and TINV-5 for threat
acceptance. A temporary answer that never expires is a permanent answer nobody
agreed to.

---

## §24 CONTROL ASSURANCE ATTRIBUTES

### §24.1 Automation Caps Effectiveness

A control objective carrying only a title, family and owner cannot be assessed,
only admired. These attributes are the ones an assessor asks for, and two of them
constrain what the control may claim.

```
CONTROL_OBJECTIVE (additional attributes):
  objective_statement   what "working" means, in terms a test can be written against
  automation_level      enum(Manual, Semi_Automated, Automated)     # [CUSTOMISE]
  implementation_type   enum(Technical, Administrative, Physical)   # [CUSTOMISE]
  operating_frequency   how often the control RUNS                  # [CUSTOMISE]
  assurance_method      how its operation is evidenced (24.2)
  is_key_control        bool

CONTROL_ACTIVITY (additional attributes):
  automation_level      may differ from the objective's headline figure
  operating_frequency
  procedure_ref         where the runbook lives
  tooling               which system performs it
  evidence_type         what it produces when it runs               # [CUSTOMISE]

# [CUSTOMISE] The highest CE each automation level may hold.
AUTOMATION_CE_CEILING:
  Manual:          CE-Medium
  Semi_Automated:  CE-High
  Automated:       CE-High

RULE CA-1: operating_frequency is how often the control RUNS.
           test_frequency is how often somebody CHECKS that it ran.
           Conflating them is how "tested annually" gets read as
           "performed annually".

INVARIANT CINV-11: Control effectiveness never exceeds the ceiling its
automation level supports.
```

A manual control's evidence describes the last time a person performed it. That
says nothing about the occasion nobody does, which is the occasion the control
exists for. Without a ceiling, a spreadsheet reviewed quarterly can claim the
same effectiveness as an enforced platform policy, and buy the same likelihood
reduction under RINV-9.

### §24.2 Assurance Method

```
# [CUSTOMISE] Ordered weakest to strongest. The ORDER is what CINV-12 reads.
ASSURANCE_METHODS: Inquiry < Observation < Inspection < Re_Performance
KEY_CONTROL_MINIMUM_ASSURANCE: Inspection

RULE CA-2: A key control may not evidence a requirement on assurance weaker
           than the configured floor.

INVARIANT CINV-12: A key control never evidences a requirement on assurance
weaker than the floor.
```

Asking somebody whether a control works is not the same as watching it work, and
neither is the same as performing it yourself against a sample. The floor is
configurable; that there is a floor is not.

### §24.3 Compliance Cascade Engine

```
TRIGGER compliance_coverage_revoked:
  WHEN: a control objective enters Failure, or is Deprecated
  FOR EVERY requirement covered by a satisfying link to that objective:
    IF no OTHER Operating control satisfies it:
      assessment.state = Gap
      assessment.gap_reason = <the control and what happened>
      notify(requirement owner)

INVARIANT AINV-5: A failing or retired control revokes the compliance coverage
that rested on it.
```

This is the cascade that makes the module something other than a mapping table.
A control failing is not merely a control problem: every requirement whose
coverage rested on it stops being covered at the same moment, and a Statement of
Applicability that still reads *Covered* the next morning is asserting something
untrue.

Note the "no OTHER Operating control" clause. Revoking coverage a second control
still provides would report a gap that does not exist, and a compliance figure
loses trust faster from a false alarm than from a missed one.

## §25 COMPLEXITY PROFILES

Everything above is the full model: a risk committee, separate security teams,
a governance forum. A team of one cannot run it as written. Separation of duties
with one person means inventing a second person, and the forum that confirms a
readout does not exist. The answer is not an editable state machine. States
are referenced by database constraints, by the scoring code and by the
interface; gates, invariants and cascades are code. An editor that let a state
be renamed or a gate removed would produce an installation the engine cannot
reason about. So there is one engine, and a profile decides how much of it runs.

### §25.1 What a profile switches

```
PROFILE ∈ {Low, Medium, High}            # default High: everything in §1..§24
PROFILE = preset + overrides             # an Admin may override single items

MODULES     treatment, policy, threat, compliance, review   # risk and control always on
SWITCHES    named groups of process rules, each with the rule ids it relaxes
AUTOMATIC   gates the platform fires itself once their conditions hold
CASCADES    deadlines and queues that only mean something with a forum
```

| Switch | Rules it relaxes | What is lost when it is off |
|---|---|---|
| Separation of duties | SEP-1..SEP-5, RINV-3, CINV-3, PE-7, PINV-5.2, TINV-2.3 | One person can hold both sides of a decision |
| Control evidence before scoring | RINV-8.4 | A risk can be scored before a control is assessed |
| Formal readout | RINV-6 | No forum sees the risk before its residual is scored |
| Treatment validation | RINV-12, RINV-12.1, RINV-12.2 | A plan can be presented that nobody checked can be delivered |
| Governance approval of residual | RESIDUAL.4, RESIDUAL.5 | The analyst's evidenced residual stands without a second approval |

| Preset | Modules on | Switches on | Automatic steps | Optional cascades |
|---|---|---|---|---|
| Low | compliance | none | Intake, Preconditions, Readout, control activity activation | none |
| Medium | treatment, policy, compliance, review | separation of duties, control evidence, treatment validation | Intake, Readout, control activity activation, treatment start | policy re-alignment |
| High | all | all | none | all |

### §25.2 Rules (MANDATORY)

```
RULE PRF-1: A profile can only name what is in its catalogue. Integrity rules
            are never in it: CE evidence (CINV-1), CE ceilings, Critical never
            accepted (RINV-5), acceptance time-bound (RINV-4), residual needs
            evidence (RINV-1, RINV-9), append-only history, coverage (§23).
            A profile naming anything else is refused.
RULE PRF-2: A relaxed check is reported as relaxed, "Not required in the <X>
            profile", never as met. Explanations drop sentences that cite only
            relaxed rules, in the engine and in the interface alike.
RULE PRF-3: An automatic step is the same gate a person would fire: same
            preconditions, invariants, cascades and audit, marked automatic.
            Only the role check is waived. It is taken whenever its conditions
            hold: at the end of any write, when a profile is applied, and with
            the scheduled jobs.
RULE PRF-4: A module switched off is not served (404, code module_off) and is
            hidden from the interface. Its records are kept and come back when
            it is switched on. Rules that depend on a module that is off pass
            (a risk without treatment records needs none validated).
RULE PRF-5: The profile is held in the database and changed by an Admin under
            Settings, Complexity, without a restart. governance.yml engine.profile
            and engine.overrides set the profile an installation starts on.
            Every change is audited as PROFILE_CHANGED.
RULE PRF-6: The database follows the profile: separation of duties on risks
            (SEP-1), policies (PINV-5.2) and threat models (TINV-2.3) is a
            trigger that reads the relaxed rules, not a fixed CHECK constraint.
RULE PRF-7: Before a change is applied it can be previewed. The preview lists
            the records that break a rule being switched back on, the modules
            being hidden, and the records waiting at a step being made
            automatic. A record breaking a rule switched back on is not changed;
            it is refused at its next edit until it is put right.
```

### §25.3 What a profile does not change

Scoring numbers (rating bands, the 5x5 matrix, the CE model, appetite) are not
in a profile. They are read when the platform starts and are written into every
stored rating; changing them live would leave two scales in one register. They
stay in governance.yml, reviewed and applied with a restart. A profile governs
the process around scoring, never the arithmetic.

---

# APPENDICES

## Appendix A: Scoring Matrix (5x5)
```

              Impact →    1(Minimal) 2(Low)   3(Mod)   4(High)  5(Critical)
Likelihood ↓
5 (Almost Certain)          5         10       15       20       25
4 (Likely)                  4          8       12       16       20
3 (Possible)                3          6        9       12       15
2 (Unlikely)                2          4        6        8       10
1 (Rare)                    1          2        3        4        5

RATING BANDS:
  1-4:   Low           (Within Appetite)
  5-9:   Moderate-Low  (At Appetite)
  10-14: Moderate      (Above Appetite)
  15-19: High          (Above Appetite)
  20-25: Critical      (Above Appetite)

```

## Appendix B: SLA Quick Reference (Banking-Aligned)
```

TREATMENT DECISION SLA:       Critical: 7bd | High: 15bd | Moderate: 30bd | Mod-Low: 45bd
TREATMENT EXECUTION SLA:      Critical: 30d | High: 90d | Moderate: 180d | Mod-Low: 360d
RE-EVALUATION CADENCE:        Critical: 14d | High: 30d | Moderate: 60d | Mod-Low: 90d
ACCEPTANCE LIMITS:
  Critical: NOT PERMITTED
  High:     90d, max 1 renewal (180d total), C-level approval
  Moderate: 180d, max 1 renewal (360d total), VP+ approval
  Mod-Low:  360d, max 2 renewals (3yr total), Director+ approval
  Low:      Risk_Owner discretion, annual review
RISK OWNER ASSIGNMENT:        Critical: 3bd | All others: 5bd
CE RE-EVALUATION (degradation): Critical: 5bd | High: 10bd | Moderate: 20bd | Mod-Low: 30bd
ISSUE REMEDIATION SLA:        Critical: 5bd | High: 15bd | Moderate: 30bd | Mod-Low: 60bd | Low: 90bd

```

## Appendix C: Entity Relationship Summary
```

Policy ──────────────── 1:N ──── Standard
Policy ──────────────── M:M ──── Control_Objective
Policy ──────────────── M:M ──── Risk
Policy ──────────────── 1:N ──── Policy_Exception

Standard ────────────── M:M ──── Control_Objective
Standard ────────────── M:M ──── Control_Activity

Control_Objective ───── 1:N ──── Control_Activity
Control_Activity ────── 1:N ──── Control_Deployment
Control_Deployment ──── N:1 ──── Asset (via CMDB integration)
Control_Deployment ──── 1:N ──── Issue

Control_Objective ───── M:M ──── Risk (via risk_controls join)
Control_Objective ───── M:M ──── Treatment (via control mapping)

Policy_Exception ────── conditional ──── Risk (via promotion)

Threat_Model ────────── 1:N ──── Threat_Component
Threat_Component ────── 1:N ──── Threat_Scenario
Threat_Scenario ─────── M:M ──── Control_Deployment (via threat_mitigation_links)
Threat_Scenario ─────── conditional ──── Risk (via promotion)

```

## Appendix D: Lifecycle State Machines
```

RISK:        [Intake] → [Preconditions] → [Scoring] → [Treatment] → [Readout] → [Evidence+Residual] → [Monitoring]

OBJECTIVE:   [Design] → [Implementation] → [Operating] ⇄ [Failure] ⇄ [Redesign] → [Deprecated]

ACTIVITY:    [Draft] → [Active] ⇄ [Suspended] → [Retired]

DEPLOYMENT:  [Planned] → [Active] ⇄ [Degraded] ⇄ [Failed] → [Decommissioned]

POLICY:      [Draft] → [Under_Review] ⇄ [Approved] → [Active] ⇄ [Under_Revision] → [Deprecated]

EXCEPTION:   [Requested] → [Approved] → [Expired]
                         ↘ [Rejected]

THREAT_MODEL:[Scope] → [Decomposition] → [Threat_Analysis] → [Mitigation_Design] ⇄ [Review] ⇄ [Active] → [Deprecated]
                                                                                   ↓
                                                                              [Abandoned]*
*(Any state except Active can transition to Abandoned)

```

## Appendix E: NIST RMF Tier Alignment
```

  Tier 1 (Organisation):     enterprise-wide, cross-functional, systemic
  Tier 2 (Mission/Process):  business process, mission area, operational domain
  Tier 3 (Information System): specific system, platform, or application
  Tier 4 (Component):        individual component, service, interface

```

---

*This specification template is released under CC BY 4.0. Adapt freely with attribution.*
