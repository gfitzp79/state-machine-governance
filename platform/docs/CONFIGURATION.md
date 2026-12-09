# Configuring the platform for your organisation

Everything the specification marks `[CUSTOMISE]` lives in
[`config/governance.yml`](../config/governance.yml). Aligning the tool to your
operating model is a file edit and a restart, not a fork.

```bash
$EDITOR config/governance.yml
docker compose restart api
```

The file is bind-mounted, not baked into the image, so there is nothing to
rebuild. To keep your configuration outside the checkout entirely, point
`GOVERNANCE_CONFIG_FILE` in `.env` at a path of your own.

---

## What you can change

Every row below is a `[CUSTOMISE]` block in the specification. The
**Specification** column names the section of
[`codified-rules.md`](../../specification/codified-rules.md) that defines what
the setting means, so you can read the rule before you change the number.

| Section | Governs | Specification |
|---|---|---|
| `engine` | The complexity profile an installation starts on: Low, Medium or High, with overrides. Changed afterwards under Settings, Complexity | §25 |
| `organisation` | Name and tagline shown throughout the UI | None |
| `scoring.rating_bands` | Where each appetite band starts and stops | codified-rules §1.2 |
| `scoring.review_cadence_days` | Re-evaluation cadence per rating | §5.4 |
| `acceptance` | Which ratings may be accepted, for how long, by whom | §5.5 |
| `control_effectiveness.likelihood_reduction` | What each CE rating buys in likelihood | §4.6 |
| `control_effectiveness.expiry_months` | How long CE evidence stays valid | §10.2 |
| `control_effectiveness.degradation_sla_days` | Response window when a control degrades | §11.2 |
| `risk.tiers` | Your tier model and its scope boundaries | §3.7 |
| `risk.intake_sources` | Authoritative routes into the register | §3.2 |
| `controls.families` | Your control framework's taxonomy | §8.3 |
| `controls.types`, `test_frequencies`, `asset_tiers` | Control and asset vocabulary | §8.2 |
| `policy.types`, `review_cycles` | Policy taxonomy | §12 |
| `policy.compliance_frameworks` | Frameworks selectable as mappings | §15 |
| `policy.annual_audit_frameworks` | Which mappings force an Annual cycle | §15 (CF-4) |
| `policy.exceptions` | Exception windows and review triggers | §12.3 |
| `compliance.adopt` | Catalogue frameworks adopted on their first load. After that, adoption is decided on the Compliance page | §21.4 (ADO-5) |
| `threat.*` | Local acceptance window and promotion threshold | §19.3 |
| `roles.definitions` | Your roles and their seniority ordering | §2.1 |
| `roles.ownership_by_severity` | Minimum seniority to own a risk at each rating | §2.3 |
| `roles.presets` | One-click starting points for the New user form | §2.6 |
| `permissions.edit` | Which roles may change each kind of record | §2.5 (PERM-1) |
| `transitions` | Which roles may fire each lifecycle gate | §2.5 (PERM-8) |
| `escalation.*` | Escalation and re-alignment windows | §6, §14 |
| `treatment.*` | Effort bands and check-in cadence | §5.2 |

## What you cannot change, and why

Lifecycle state names, the 1-5 impact and likelihood scales, control
effectiveness rating names, treatment strategies and the five rating band names
are fixed.

The invariants and the database constraints reference them by name. RINV-5 says
a Critical risk cannot be accepted, and `ck_risks_critical_never_accepted` is a
`CHECK` constraint that enforces exactly that at the database layer. Renaming
`Critical` at runtime would leave the constraint pointing at a band that no
longer exists, and the enforcement would quietly stop working.

Band *boundaries* are fully configurable. If your appetite says anything at 16 or
above is Critical, move the boundary; the name stays.

The same reasoning is why the state machines themselves are not editable, and
why there are complexity profiles instead. A team of one does not need a
different lifecycle; it needs the parts of this one that exist to coordinate
a team to get out of the way. A profile switches modules off, relaxes named
groups of process rules (separation of duties, the formal readout, treatment
validation), makes some gates fire themselves, and turns off cascades that only
mean something with a forum to meet. Every state and every gate is still there,
and a relaxed check is shown as "not required", never as met. See
[codified-rules §25](../../specification/codified-rules.md#25-complexity-profiles).

---

## Worked example: a tighter appetite

Suppose your risk appetite is stricter than the shipped baseline. You want
Critical to start at 16 rather than 20, and you do not permit acceptance of High
risks at all.

```yaml
scoring:
  rating_bands:
    - { rating: Critical,     min: 16, max: 25, appetite: Above Appetite }
    - { rating: High,         min: 12, max: 15, appetite: Above Appetite }
    - { rating: Moderate,     min: 10, max: 11, appetite: Above Appetite }
    - { rating: Moderate-Low, min: 5,  max: 9,  appetite: At Appetite }
    - { rating: Low,          min: 1,  max: 4,  appetite: Within Appetite }

acceptance:
  Critical:     { acceptable: false, max_days: 0, approver: null }
  High:         { acceptable: false, max_days: 0, approver: null }   # tightened
  Moderate:     { acceptable: true,  max_days: 180, approver: VP }
  Moderate-Low: { acceptable: true,  max_days: 360, approver: Director }
  Low:          { acceptable: true,  max_days: 365, approver: Risk_Owner }
```

After `docker compose restart api`, RINV-5 refuses acceptance at High as well as
Critical. No code changed, and the invariant catalogue at `/api/engine/invariants`
reports the same rule with the new behaviour.

### Existing risks are not silently re-rated

A stored rating is a snapshot of the assessment that produced it (OUT-5). Moving
your bands does not retroactively re-rate risks that were already scored, for the
same reason a control effectiveness change does not silently rescore a residual:
the register would change underneath the people accountable for it.

Instead the platform surfaces the divergence. A risk whose stored rating differs
from what its score would rate today carries a `rating_drift` flag naming both,
so the analyst re-assesses deliberately. New assessments use the new bands
immediately.

---

## Worked example: your own control framework

Replace the taxonomy wholesale. Nothing else depends on these names.

```yaml
controls:
  families:
    - CC    # Common Criteria
    - AC    # Access Control
    - CM    # Change Management
    - SC    # System Communications
```

Control families are validated at the service layer rather than by a `CHECK`
constraint, precisely so this is a config change and not a schema migration.
A create or update naming a family you have not configured is refused with a
message that names the file to add it to.

---

## Worked example: adding a role

```yaml
roles:
  definitions:
    # ... existing roles ...
    - { id: Data_Protection_Officer, level: 4, description: Statutory DPO }
```

The role becomes assignable immediately. To make it *meaningful*, name it on the
gates it decides, under `transitions` (next section), or in `permissions.edit` for
the records it may change.

Two constraints the loader enforces:

- `Admin` and `CISO` must exist. The platform's own authorisation depends on them.
- `CISO` must hold the highest level of any non-Admin role, because PINV-5
  requires policy approval at CISO or above.

Removing a role is safe too. Anyone who held it keeps it on their account, where
it grants nothing; the Users page shows it struck through, to be unticked. The
loader refuses to start if a gate, an edit permission or a preset still names it.

## Worked example: presets for a small team

A small team has fewer people than roles, so one person usually holds several.
Presets fill in the New user form in one click; each role can still be changed
afterwards. They grant nothing themselves.

```yaml
roles:
  presets:
    - id: Everything
      description: "One person runs the whole programme"
      roles: "*"                      # every role
    - id: Approver
      description: "Makes the decisions"
      roles: [CISO, Risk_Owner, Risk_Stakeholder, AppSec_Lead]
```

The shipped file has five: Everything, GRC lead, Approver, Contributor and
Read-only. Even with every role, one person cannot fill every seat on the same
risk: the separation rules (SEP-1, SEP-2) keep its owner, stakeholder and
treatment owner apart, so a team of one still needs a second person for those
decisions.

---

## Worked example: a risk committee closes risks

Every lifecycle step is a gate, and `transitions` says who may fire each one. The
shipped file lists all 60 gates a person fires, with the roles the specification
recommends. Suppose your risk committee, not your CISO, decides when a risk is
closed and when a closed one is reopened:

```yaml
roles:
  definitions:
    # ... existing roles ...
    - { id: Risk_Committee, level: 5, description: Closes and reopens risks }

transitions:
  risk:
    GATE_CLOSURE: [Risk_Committee, Admin]
    GATE_REOPEN: [Risk_Committee, Admin]
```

Restart the API. A CISO who tries to close a risk is now refused, and the gate
panel and the Settings page both say the committee decides. Every other gate keeps
the roles the file gives it.

What changing the roles does not change:

- **What the gate checks.** Closure still needs a rationale, a recorded treatment
  decision, and exposure within appetite (GATE_CLOSURE.3). Roles decide who may ask;
  the gate decides whether the answer is yes.
- **Acts that belong to a named person.** The risk's own owner confirms its readout,
  an approver records their own approval, and an acceptance needs the seniority set
  under `acceptance`, whatever the transition roles say.
- **Transitions the platform makes.** An exception expiring on its date is not in
  the file and cannot be given to a person.

A gate left out of `transitions` keeps its default. A gate cannot be listed with no
roles, because nobody could then make that decision; delete the line instead.

---

## Validation

The configuration is validated strictly at boot. A misconfigured appetite model
is a governance defect, not a runtime inconvenience, so the API refuses to start
rather than scoring risks against a broken model.

It will refuse to start if, among other things:

- your rating bands leave a score between 1 and 25 unrated, or assign one to two
  bands
- a band is marked acceptable but given a zero-day window
- `CE-Unvalidated` is configured to buy a likelihood reduction (RINV-9)
- a likelihood reduction exceeds what a 1-5 scale can express
- a test frequency has no CE expiry window
- `annual_audit_frameworks` names a framework absent from `compliance_frameworks`
- `ownership_by_severity` names a seniority absent from the ladder
- `CISO` is missing or ranked below another role
- `transitions` names a lifecycle or a gate that does not exist (the message lists
  the ones that do), a role not in `roles.definitions`, a gate with no roles, or a
  transition only the platform makes
- a preset names a role that does not exist, has no roles, or shares its name with
  another

Each failure names the exact key and explains what is wrong.

```bash
docker compose exec api python config_test.py
```

That suite proves both halves: that invalid models are refused, and that valid
changes actually take effect.

---

## Where configuration ends and code begins

| Change | How |
|---|---|
| Appetite thresholds, SLAs, windows | `config/governance.yml` |
| Taxonomy: families, tiers, sources, frameworks, roles | `config/governance.yml` |
| Which roles may fire which transition | `config/governance.yml` (`transitions`) |
| Which modules, process rules, automatic steps and optional cascades run | Settings, Complexity (an Admin, no restart); `engine` sets the starting point |
| A new precondition on an existing gate | `modules/<domain>/machine.py` |
| A new invariant | `modules/<domain>/invariants.py` |
| A new cascade | `modules/cascades.py` |
| A new domain module | `models · machine · invariants · service · router` |

The dividing line is deliberate. Thresholds, taxonomy and who decides what are
one organisation's expression of the framework, so they are data. Which rule
guards which gate is the framework itself, so it is code that can be reviewed,
diffed and tested.

Who decides was code until December 2026, on the argument that separation of
duties should be reviewed beside the gate it guards. In practice it is the most
organisation-specific setting there is, and a file under version control is
reviewed too. What stays in code is what the gate checks: an organisation can
change who closes a risk, but not that a risk above appetite is not closed.

That has a consequence worth stating plainly: the rows below the first two are
not configuration changes but framework changes wearing different clothes. A new
invariant needs a row in
[`invariants-catalogue.md`](../../specification/invariants-catalogue.md) and a
`spec_ref` pointing at a real section of
[`codified-rules.md`](../../specification/codified-rules.md), or
`tools/check_invariant_drift.py` and `tools/check_spec_references.py` fail the
build. [CONTRIBUTING.md](../../CONTRIBUTING.md) sets out the route.
