# Changelog

This repository holds a framework and a reference implementation of it. They
version separately, because they change for different reasons.

- **The framework** (repository root: `specification/`, `architecture/`,
  `methodology/`) versions per document. Each carries its own version line.
- **The platform** (`platform/`) follows [semantic versioning](https://semver.org).

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

---

## [Unreleased]

### Fixed: the framework import tool could not run

`tools/import_framework.py` stopped on a model registration error before reading
its input, and its instructions ran it from a path the `api` image does not
contain. It now registers every model, and the instructions copy it into the
container first.

### Changed: documentation made ready for publication

- The root README leads with what the platform does and how to run it, and the
  employer disclaimer moves to the foot of the page. Agent identity, the DORA
  third-party register and NIST SP 800-207 are marked as specified, not built.
- Corrected figures that had fallen behind the code: ten state machines and 65
  invariants in the platform README, 50 tables across eight domains in the data
  model, and the DORA article for incident management (Article 17).
- The authentication sections of the reference and self-hosted architecture
  documents describe single sign-on as built, with roles assigned in the
  platform (USR-11), and name the settings that exist.
- Added a code of conduct, issue templates for platform bugs and framework
  change proposals, and a citation file. Removed a duplicate copy of the AI
  tool lifecycle model from the repository root.

### Added: Low, Medium and High complexity profiles (codified-rules §25)

The full model assumes a risk committee and separate security teams. A team of
one could not run it without inventing a second person. Now an Admin picks how
much of the engine runs under **Settings, Complexity**, without a restart.

- **Three presets.** Low is for one person or two: risks, controls and
  compliance, separation of duties off, and intake, scoring preconditions and
  readout passing by themselves. Medium is a small team: treatment plans,
  policies and reviews, with separation of duties. High, the default, is
  everything, so an existing installation behaves exactly as before.
- **Overrides** switch a single module, rule group, automatic step or optional
  cascade on or off on top of the preset. Only names in the catalogue are
  accepted. Rules that keep a record true (CE evidence, a Critical risk never
  accepted, append-only history) are in no profile (PRF-1).
- **One engine.** States and gates do not change. A relaxed check is reported as
  "not required", never as met, and explanations drop sentences that cite only
  relaxed rules, in the engine and on every page alike (PRF-2). An automatic
  step is the same gate a person would fire, audited and marked automatic
  (PRF-3). A module switched off is hidden and returns 404 `module_off`; its
  records are kept (PRF-4).
- **The database follows.** Separation of duties on risks, policies and threat
  models moves from `CHECK` constraints to a trigger that reads the relaxed
  rules from the new `engine_profile` row, raising the old constraint names when
  in force (PRF-6). Migration `b7e2d4f19a60`.
- **Preview before applying** (PRF-7): the records that break a rule being
  switched back on, the modules being hidden, and the records waiting at a step
  being made automatic. Applying moves those records on at once, and the
  scheduled jobs do the same for conditions that come true with time.
- `governance.yml` `engine.profile` and `engine.overrides` set the profile an
  installation starts on. Scoring numbers are not part of a profile: they are
  written into every stored rating, so they stay in the file, changed with a
  restart.
- Tests: 37 smoke and 13 configuration tests, including a solo user taking a
  risk from Intake to Monitoring in Low and the database refusing the same
  record once High is restored.

### Added: frameworks are made, imported, versioned and retired in the platform

The compliance module could only use the frameworks shipped as catalogue files.
Adding your own, loading a licensed one, or replacing a version meant editing
files and restarting. The Compliance page now does all of it, for the roles
that adopt frameworks (GRC Engineer, CISO, Admin).

- **New** makes a framework from scratch. **Import** reads a CSV (with the
  usual column names recognised: ref, control id, clause; title, name;
  description; domain) or a catalogue-format YAML file.
- A framework made or imported here is a **draft** (CFV-3). Its details and
  requirements can change freely, and nothing can be linked or assessed
  against it. **Adopt and publish** freezes it.
- **New version** starts a draft copy of a published framework (CFV-4).
  Adopting it carries each control link on a ref that is still there, moves
  the assets in scope across, and retires the old version. Positions start
  again at Not Assessed, because a clause that kept its number may not mean the
  same thing.
- **Retire** keeps a framework that anything refers to, out of the list and out
  of reach; one nothing refers to is deleted (ADO-4). **Restore** brings one
  back unless its replacement is in use.
- A licensed catalogue that shipped empty (ISO 27001, PCI DSS and the others)
  takes its text from **Import requirements**, as well as from
  `tools/import_framework.py`.

### Fixed: adoption and licensed imports

- **Adoption was reset at every restart.** The catalogue loader set `adopted`
  from `compliance.adopt` each time it ran, so adopting or dropping a framework
  in the platform lasted until the next boot. The list now applies on a
  framework's first load only (ADO-5).
- **A licensed framework could not be adopted once its text was imported.**
  AINV-6 was checked on adoption as well as at load, so importing your own
  licensed copy, as LIC-4 says to, then blocked adopting it. AINV-6 is about
  the repository and is now checked only where the repository is read.
- A retired framework's links are skipped by the cascade that revokes coverage
  when a control fails.
### Added: single sign-on through Okta, Entra ID or any OIDC provider (USR-11)

A handful of `OIDC_*` settings in `.env` put a "Sign in with …" button on the
sign-in page. It works with Okta, Microsoft Entra ID, Google Workspace, Keycloak
and ADFS, which covers on-premises Active Directory.

- The provider proves who someone is. What they may do is still decided under
  Users and roles: a sign-in is matched to an account by verified email, and
  roles never come from the provider's groups.
- Someone without an account is refused. The exception is a domain listed in
  `OIDC_ALLOWED_DOMAINS`, where the first sign-in creates a read-only account.
- People added for single sign-on need no password. `PASSWORD_SIGN_IN=false`
  makes it the only way in, and the API refuses that setting unless a provider
  is configured.
- The flow is the authorisation-code flow with PKCE, on the server. The ID token
  is checked against the provider's published keys, issuer, audience, expiry and
  nonce. The session reaches the browser through a one-use HttpOnly cookie,
  never a URL.
- `sso_test.py` (30 tests) runs the whole flow against a stand-in provider in
  CI. It includes a forged nonce, another app's token, a foreign key, a token
  signed with the client secret, an unverified email and a swapped state.

### Added: role presets, and a way out of the demo data

- **Presets** in `roles.presets` fill in the New user form in one click:
  Everything, GRC lead, Approver, Contributor and Read-only. They are validated
  at start-up and grant nothing themselves.
- **Security_SME is gone from the shipped roles.** No gate, edit right or code
  used it. A role removed from the configuration stays on accounts that held it,
  grants nothing, and no longer blocks editing those accounts.
- **Going live.** The demo users own the demo records, so they cannot be
  removed one by one. While demo data is loaded, Admins and CISOs see a banner
  with the steps to start a fresh installation, and the README's "Going live"
  section replaces "Going to production".

### Added: who makes each lifecycle decision is configurable (PERM-8)

Every gate's roles were written into its definition, so an organisation whose
risk committee closes risks, rather than its CISO, had to change code. A new
`transitions` section in `governance.yml` sets the roles per gate. The shipped
file lists all 60 gates a person fires, with the roles the specification
recommends, and a gate left out keeps its default.

- Changing the roles changes who may ask, never what the gate checks. Acts that
  belong to a named person, such as the owner's readout confirmation and an
  approver recording their own approval, still apply.
- The API refuses to start on a lifecycle, gate or role that does not exist, on
  a gate with no roles, and on giving a person a transition only the platform
  makes. Each message names the fix.
- The Settings page has a "Who moves records" tab, marking each gate that
  differs from the default. The engine's machine descriptions carry both.
- The compliance gate for reversing an exclusion is now
  `GATE_REQUIREMENT_RESCOPED`. It shared a name with first scoping a
  requirement in, which an assessor does, while reversing needs an approver,
  and one name cannot carry two sets of roles.
- 15 new configuration tests and 5 new smoke tests.

### Security: refusal is now the default (PERM-6), and five record types are protected

A review in December 2026 found that the edit permissions added in 0.3.0 covered
risks, controls and assets only. Every other write was open to any signed-in
user. Signed in with only the Auditor role, it was possible to:

- rewrite an Active, approved policy, with the approval still showing
- move an approved exception's expiry ten years out, or expire one
- downgrade a Critical threat scenario to Low and accept it, with no record of
  who accepted it and both sign-offs still standing
- move a treatment's deadline and approve a deadline extension
- drop an adopted framework, and run the scheduled jobs

Each check had lived inside a service method that had to remember to make it,
and a method with no check looks the same as one that needs none.

**Every write route now declares who may call it**, in the route itself
(`app/core/authz.py`), and the application refuses to start if one does not.
The routes open to every signed-in user are a short reviewed list, pinned by a
test. A new smoke test walks every other write route as a read-only user and
expects a refusal on each.

New edit permissions in `governance.yml`, each with its own rules:

- **Policies** (`policy: [Policy_Owner]`). Approved or Active text is frozen
  (PL-6). Editing text after approval voids the approval, and a revision needs
  its own (PL-5). Control links are audited.
- **Exceptions.** Corrected only by the requester, only while Requested (PE-6).
  Decided by somebody else, and expired only by the platform (PE-7).
- **Treatments** (`treatment: [Risk_Analyst]`). The plan is frozen once it
  leaves Proposed, and changing it earlier withdraws validation and commitment
  (TRT-6). Progress is the owner's to report (TRT-7). An approver must hold the
  authority to approve (TRT-8).
- **Threat models** (`threat_model: [AppSec_Lead, AppSec_Engineer]`, plus the
  model's own system owner). A sign-off covers what was signed (TINV-13). An
  accepted scenario records who accepted it.
- **Compliance.** Coverage links need an assessor, adoption an approver, and an
  asset's compliance scope follows the asset edit rule.
- **Scheduled jobs** run on demand for Admin, CISO and GRC Engineer only.

**If you keep your own `governance.yml`, add `permissions.edit.policy`,
`permissions.edit.treatment` and `permissions.edit.threat_model` before
upgrading.** The API validates the file at boot and will not start without them.

### Security: three ways round a gate, closed

- **The treatment decision is made in the Treatment phase only (DEC-1).** It
  could be rewritten in any phase. Switching Mitigate to Transfer mid-treatment
  made "all treatments complete" pass, and switching to Avoid in Monitoring let
  a High risk be closed on one line of text. Changing it after the readout is
  now a transition back to Treatment, with a reason, and the readout is held
  again (DEC-2, `GATE_TREATMENT_REVISED`). This adds three transitions.
- **Governance approval of a residual is recorded by the approver
  (RESIDUAL.4).** It was a box the analyst ticked. The risk's own owner, or the
  CISO, now records it in person, with a name and a time.
- **A finished record stays finished (PERM-7).** Closed risks, completed
  treatments and decommissioned deployments accepted edits, and a
  decommissioned deployment could be decommissioned again, re-running its
  cascades. The engine now refuses both.

### Security: accounts

- **A CISO could reset the only Admin's password and sign in as them.** An
  Admin's password is now reset only by an Admin (USR-8).
- **A password reset left existing sessions valid for up to twelve hours.** A
  reset or change now ends them.
- People change their own password with the current one (`POST /auth/password`).
- A deactivated person can no longer be named as an owner (USR-4).
- Signing in takes the same time whether or not the account exists.

### Fixed

- An effectiveness review could complete on a pass recorded before a later
  failure (REV-2).
- Unlinking a control from a risk skipped the invariants, leaving a residual
  nothing justified (RINV-9).
- Renewing an acceptance early never counted towards the renewal cap.
- Naming a treatment's owner as Risk Owner afterwards got round SEP-2.

### Fixed: the time-based rules now run, and one failure no longer undoes the rest

- **Nothing scheduled the scheduled jobs.** They ran when somebody pressed the
  button. A new `scheduler` container runs them every `JOBS_EVERY_MINUTES`.
- **A refused auto-promotion discarded every earlier job's work in that run**,
  and the response still listed it as done. Each job now commits on its own,
  and a failure is logged and named under `failed`.
- A run no longer repeats notices and audit entries an earlier run made.
- A lapsed acceptance on a risk already flagged for another reason was never
  recorded, and the SLA refresh reset the breach it had just set.
- Exception expiry goes through the state machine as the platform (PE-7).
- A database lock stops two runs overlapping.

### Fixed: two people acting on one record at once

A transition now locks the record and reads it again first. Before, an approval
and a rejection fired together both passed their gates and both ran their
cascades, and the last to commit won. Reference numbers (RISK-008) are
allocated one at a time, so concurrent creates no longer collide.

### Fixed: the upgrade path

- A database with no migration history was stamped at the latest revision,
  which skipped every later migration. It is now stamped at the first, and only
  if it matches it.
- **A 0.1.0 database cannot be upgraded in place, and never could**: 0.2.0
  added four tables and about a dozen columns without a migration. It was
  silently stamped as current. It is now refused at boot, with nothing changed.
- `upgrade_test.py` builds its old database from the migrations rather than
  from today's models, which is why it never saw either fault. It also runs
  every downgrade, and refuses to run outside development, since it drops the
  schema.
- A `%` in the database password no longer breaks boot.

### Security: defaults and sign-in

- **Unset now means production.** `ENVIRONMENT` defaulted to development, where
  the shipped secret and the demo Admin only warn. A bare `docker compose up`
  with no `.env` is now refused, with the reason. `cp .env.example .env`, as
  the README says, opts into development.
- `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD` create the first Admin
  of an empty installation (USR-10). There was no way to create one without
  the demo data.
- Five consecutive failed sign-ins lock an account for fifteen minutes (USR-9).
- An error inside a rule is logged and no longer returned to the caller, where
  it could include the SQL statement.

### Security: FastAPI 0.165 and Starlette 1.10

`pip-audit`, new in CI, found seven advisories in Starlette 0.41.3 that
Dependabot had not raised, because it is an indirect dependency. FastAPI moves
from 0.115.6 to 0.165.2 and Starlette is now pinned. The upgrade changed how
included routers are stored, and the permission check then found no routes at
all. It now walks the routers themselves and cross-checks against the API's own
schema, so finding too few routes fails the start rather than passing it.

### Changed: CI

- The business-scenario harness runs on every build. It found the defects the
  rule tests missed, and it was not in CI.
- New jobs: a Python lint (`ruff`, undefined names and unused imports) and a
  dependency audit (`pip-audit`, `npm audit`). The audit is not a required
  check, so an advisory published overnight is seen without blocking unrelated
  work.
- Dependabot is configured for pip, npm, Docker and Actions.
- Actions are pinned to commits. A newer push cancels the older run.
- The smoke test compares the live invariant catalogue and cascade registry with
  the code exactly. It accepted "at least 46" and "at least 24" while the
  README said 65 and 30.

### Fixed: interface

- **A page that failed to load span for ever.** A mistyped address, a deleted
  record and an unreachable API all looked like "still loading". The loader now
  says what happened and offers a retry, and one failing component no longer
  blanks the application.
- **A double click could submit twice.** An identical write made while the
  first is in flight now joins it.
- **Dialogs and form fields work with a keyboard and a screen reader.** A
  dialog takes focus, keeps Tab inside, closes on Escape and returns focus.
  Every field's label is joined to its control. Tabs and toasts are announced.
- A refusal message stays until dismissed. It vanished after nine seconds.
- Rating colours and the score preview follow the configured bands. They used
  a copy of the shipped boundaries.
- The browser no longer shows the previous release after an upgrade
  (`index.html` is not cached).
- The sign-in page lists the demo accounts only where demo data exists, and no
  longer ships a filled-in password.
- Roles in the menu follow the server, not what they were at sign-in.
- The audit page can load older entries. It stopped at the newest 300.

### Changed: behaviour you will notice

- Admin and CISO no longer edit policies, treatments or threat models unless you
  add them to the lists. They keep their approvals and transitions.
- A permission refusal on a route is `403` with rule `PERM-6`. Some refusals
  that were `409` are now `403`.
- Requesting a treatment approval needs a named approver.
- Migration `e8a1c5d27b94` adds five nullable columns. No data is changed.

### Added: users and roles (USR-1 to USR-7)

Users could be created and changed through the API, but there was no screen,
no way to deactivate or remove anyone, and nothing to stop a change breaking the
records that named them. Taking the Risk_Owner role from someone who owned open
risks did not fail at the time. It failed later, on the next write to each of
those risks, when RINV-15 found an owner without the role.

**Users and roles** is a new page for Admin and CISO. It lets them:

- create people and set their roles and seniority
- edit people, reset passwords, deactivate (with a reason) and reactivate

A role removal or deactivation is refused while the person is named on an open
record that needs it. The refusal lists the records to reassign, and each
account shows what it is accountable for.

Deletion is only for an account that has left no trace. Anyone who acted, or
whom a record or audit entry names, is deactivated instead, so their name stays
on the history. Other safeguards:

- Nobody changes their own roles or removes their own account.
- Only an Admin grants or removes Admin.
- The last active Admin cannot be removed.
- Every change is audited, and passwords never reach the audit trail.
- Emails are matched without regard to case.
- Everyone else sees a read-only directory.

The rules are `codified-rules` 2.5, §2.6. There are 40 new smoke tests, and the
total is now 268.

### Added: Settings, read-only

A Settings page shows the operating model exactly as the running API loaded it
from `governance.yml`: appetite bands, acceptance rules, control effectiveness,
taxonomies, roles, edit permissions and escalation windows. It is read-only on
purpose. These values change how the rules behave for every record, so changing
one is a reviewed edit to the file and a restart. Editing them in the app would
need its own approval step, and that is separate work.

### Fixed: any refusal signed you out

The interface cleared the session on every 403. That included refusals of
something the signed-in user may not do, such as an edit PERM-1 denies, and
the user lost their work. A missing, expired or revoked session now carries its
own code, `not_authenticated`, and only that signs you out.
### Fixed: the smoke test stopped passing on 1 November 2026

The suite hard-coded acceptance and exception expiry dates. When the first of
them passed, the platform refused an acceptance that had already expired
(RINV-11), which is the platform being right, and five checks failed. Nobody
saw it for five weeks, because CI only ran on a push. Every date is now a
number of days from today, and CI also runs nightly.

### Security: dependency upgrades

- PyJWT 2.13.0 to 2.15.1, clearing 13 advisories. Most concern key handling the
  platform does not use (it signs with one pinned HS256 secret), but two are
  denial-of-service faults in parsing a token before it is verified, which any
  caller can reach.
- react-router 7.18.4 to 7.18.7 (two high-severity advisories), plus Vite and
  source-map-js through `npm audit fix`. `npm audit` reports no vulnerabilities.

---

## [0.3.0] - Tested the way a business uses it

### Changed: framework, what running the platform taught the specification

The platform changes below were made code-first, with the rule written into
`codified-rules` alongside. This brings the rest of the framework into line, so
that the specification stands on its own without the platform beside it.

- **Re-assessment and reopening are a new cycle** (`codified-rules` 2.4, §7.5,
  CYC-1 to CYC-6). The rules existed only in code. The closing cycle goes to
  phase history, the treatment decision and acceptance are cleared, and the
  frozen inherent score stays visible until the preconditions pass again.
  `state-transitions` 2.5 corrects Phase 7, which said re-assessment could return
  to Phase 2 or Phase 3 (it is always Phase 2), and adds the reopen gate.
- **Appetite gates closure** (§1.2, APT-1 and APT-2), stated as an appetite rule
  rather than only as a closure precondition.
- **Control_Analyst** is defined in §2.1 alongside the other roles.
- **Scoring model** 2.1: RES-6 (locking the residual clears it), RES-7 and OUT-5
  (re-assessment re-opens the inherent score), OUT-6 (appetite at closure), and a
  new §11 listing what an organisation tunes and what the model holds fixed.
- **Reference architecture** 1.1: the RBAC table had the Risk Owner and Control
  Owner editing records PERM-1 now denies them, and its pseudocode let the Risk
  Owner update a risk score. It now describes three axes (transitions, edits,
  attestations) and why each needs the others.
- **Methodology**: Phase 4 adds business-scenario validation, and §5 adds the
  three failure modes it found: jointly unsatisfiable rules, gates without
  guarded inputs, and authority without identity.
- `invariants-catalogue` 2.3 explains why RINV-8 governs new scoring only;
  `data-model` adds `reassessment_count` and the `prior_cycle` snapshot.

### Fixed: the Engine page left out the compliance lifecycle

`/api/engine/machines` served nine machines and 55 transitions. The
requirement assessment machine (12 transitions) was defined and enforced but
never listed, so the page that says "if a rule is enforced, it is listed here"
disagreed with the published 10 and 67. The smoke test had pinned the wrong
figure; it now compares the endpoint with every machine and transition in the
code.

### Added: edit permissions (PERM-1)

Roles gated transitions and nothing else, so anyone signed in could rewrite a
risk's statement, change its owners, set its scores or link controls to it. A
gate that checks the record is only as good as the rule about who may write
the record.

`permissions.edit` in `governance.yml` now names who may change each kind of
record: risks by the Risk Analyst, controls (objectives, activities,
deployments, CE ratings) by a new Control_Analyst role, assets by a Control
Analyst or the asset's own system owner. Admin is absent by default; adding it
is one line. Transitions keep their per-gate roles and approvals keep ROLE-4,
so a VP still records an acceptance and the named Risk Owner confirms the
readout, now enforced (RINV-6). Raising a risk stays open to everyone, and test
results stay open to independent testers. The interface disables what the API
would refuse. Rules: `codified-rules` 2.5, PERM-1 to PERM-5.

### Added: effectiveness review after a repair (REV-1 to REV-5)

A repaired control was silent: the risk it held up stayed at its inherent
score, the scenario it mitigated stayed open and the requirement it evidenced
stayed in Gap, with nothing prompting anyone. A repair (Degraded or Failed back
to Active) now opens a review assigned to the Control Analysts, due in ten days.
It completes only on a passing test recorded after it opened, and completion
prompts every linked risk in scope, open threat scenario and requirement in Gap
to re-assess. Nothing is restored on anyone's behalf. Overdue reviews go to the
CISO. A tenth state machine; migration `d2f61a7c9e40`; `codified-rules` 10.3.

### Changed: a risk above appetite does not close on a sentence

`GATE_CLOSURE.3`: closing needs the reported rating at or within appetite, or
the activity avoided. Above appetite, the options are to reduce it, accept it
formally, or avoid it.

### Added: assets can be edited

`PATCH /assets/{id}` and an asset register on the Controls page. Registering an
asset now runs the invariants it always should have: CINV-14 (the named owner
holds System_Owner) never ran on a new asset, and creation was not audited.

228 enforcement tests (from 205). The business scenarios run with 0 failures
and five design gaps.

### Fixed: what a business found by using the platform end to end

The enforcement suite tests each rule in isolation against seed data. This
round drove a mid-sized company through the platform instead: a new customer
portal registered, threat modelled, controlled, its risk promoted, treated,
scored, accepted, closed and reopened, its policy drafted, revised and
excepted, its control failed and repaired. Every object was created from
nothing by the role whose job it is. 187 of 206 checked steps behaved; these did not.

**Lifecycles that could not complete**

- **No risk could be re-assessed or reopened.** The new assessment cycle was
  opened by a cascade, which runs after the invariants, so RINV-8 saw a scored
  risk back in Phase 2 and rolled the transition back. The cycle now opens
  before the invariants run. The previous cycle's scores stay visible, frozen,
  so a High risk under re-assessment does not drop off the heatmap, and they
  are written into the phase history. The treatment decision belongs to the
  cycle that made it and is asked for again.
- **A risk whose control failed could never be written to again.** Locking the
  residual left the old residual score in place, which RINV-1 forbids, so every
  later write was refused: the risk could not be closed, re-assessed or edited.
  Locking the residual now discards the residual score, at every call site.
- **Seven transitions could not be fired from the interface.** Closing,
  reopening and re-assessing a risk, deprecating and abandoning a threat model,
  cancelling a treatment, revising a policy: each is satisfied by a reason given
  when firing, and the gate panel only offered the reason box once the gate had
  already passed. Gates now report `inputs_needed`, and the panel asks. Four
  more gates read a rationale only from the record, with no field for it in the
  interface (suspending an activity, decommissioning a deployment, redesigning
  a failed control, rejecting an exception); they now take the reason given
  and keep it.
- **A failed control deployment could not honestly recover.** DL-4 requires a
  CE re-assessment before Failed returns to Active, and DL-2 forbade assessing
  CE on a Failed deployment. The gate passed anyway, on the evidence held
  before the failure. DL-2 now includes Failed and DL-4 requires an assessment
  recorded after the failing test (`codified-rules` 2.2, `state-transitions` 2.3).

**Approvals that nobody gave** (new rule ROLE-4: an approval is recorded by the
person giving it)

- The policy owner could record the CISO's approval of their own policy; the
  endpoint checked the named person's role, not the caller's.
- An analyst could accept a risk "on behalf of" a VP who never saw it.
- A treatment owner could approve their own treatment, and their own deadline
  extension, if the request was assigned to someone else. A decision could be
  overwritten with no trace, and decided through another treatment's URL.
- Exception approvals recorded no approver, and the requester could write any
  approver's id onto their own exception.
- Any signed-in user could set a risk's treatment decision.

**Records that did not say what happened**

- The residual unlock read five ticked booleans while the Monitoring gate read
  the treatments. Five ticks unlocked the residual and the risk reported the
  reduced score while its only treatment was still Proposed. The unlock now
  evaluates the gate's own preconditions.
- An expired exception's audit record said the CISO had been notified. Nobody
  was. The CISO, the policy owner and the requester now are. The expiry
  reminder reaches the policy owner as well as the requester (PE-4).
- A threat scenario could be filed against another model's component.
- The API's own log was switched off at boot by Alembic's `fileConfig`, so
  every warning after startup, constraint violations included, went nowhere.
  Foreign key violations now name the constraint.

205 enforcement tests (from 177); the 28 new ones are the regressions above.

### Added: a risk declares the assets it concerns (RINV-14)

Found by reading the scoring output rather than the code. A control deployed on
the Corporate Identity Provider was reducing the likelihood of a risk about the
Payments API, because nothing in the model connected a risk to a place. Threat
modelling has had this since `TINV-4` and compliance since `AINV-2`. Risk, the
oldest domain, had neither.

A new `risk_assets` table names the assets a risk concerns, and the scoring
engine discards any deployment outside them. Location is now assessed before
quality: a deployment out of scope is excluded whatever its CE rating and
however fresh its evidence, and the exclusion names the asset that caused it.

Scope is **declared**, and declaring it makes the check stricter rather than
looser. A risk that names no asset keeps the unfiltered behaviour, so no
existing score moves when the migration runs. That asymmetry is deliberate: an
organisational risk legitimately concerns no single system, and reinterpreting
every undeclared risk as concerning nothing would zero out control
effectiveness across an entire register at the moment the rule is adopted. The
CE panel says which of the two states a risk is in, because an empty exclusion
list means nothing on its own.

Removing an asset from scope widens what counts, so the invariants run after the
delete and the whole operation rolls back if a residual reduction stops being
earned.

Specification: `codified-rules` §4.6 `SCOPE_RULE`. Migration `b71c04e98d12`.

### Added: a named owner has to hold the role (§2.4, seven invariants)

Every owner dropdown in the platform listed all fourteen users. A risk could be
owned by the GRC Engineer, a policy by a Control Operator, an asset by somebody
with no system ownership anywhere in their role set. The roles were configured,
the role levels were configured, the ownership matrix was configured, and the
acting user's role gated every transition. The person the record named as
accountable was checked against nothing.

The failure is quiet, which is what makes it worth a rule. Nothing breaks. The
record asserts an accountability the person does not hold, and every gate
downstream that trusts the field inherits it.

`RINV-15`, `RINV-16`, `CINV-13`, `CINV-14`, `CINV-15`, `PINV-10` and `TINV-12`
are the same rule in seven places, built from one shared predicate so it reads
identically everywhere. `/users` gained a `?role=` filter and the pickers ask
for exactly the set the write will accept, so the interface stops offering what
the engine would refuse. Filtering the dropdown alone would have been
presentation, which is why the rule went in first.

Admin is accepted in any owner field: somebody has to be able to reassign a
record whose owner has left, and the audit trail records that it was the
administrator rather than the role they stood in for.

Two consequences worth naming:

- **Threat scenario promotion** defaulted the new risk's analyst to whoever
  clicked promote, usually an AppSec engineer. Both defaults are now filtered
  through the role they are about to fill, so a promotion is never refused for a
  reason unrelated to the threat. An unfilled owner is the honest outcome: the
  risk lands in Intake and the Phase 2 preconditions ask for a named analyst
  before scoring opens.
- **The seed data was wrong** in two places the rule caught: the identity
  provider and the build pipeline named a System Owner who did not hold
  `System_Owner`, and a test named a Risk Owner as the Risk Stakeholder.

Specification: `codified-rules` §2.4 `ROLE-1..3`, a section that did not exist.
The platform inherited the gap from the specification rather than diverging from
it.

### Changed: three Phase 2 preconditions are derived, not attested

Found by using the tool rather than testing it. RINV-8 says all four Phase 2
preconditions must hold before scoring opens. Three of them were booleans a user
ticked, so what the rule actually required was that somebody had ticked four
boxes. A risk with no owner, no tier rationale and no linked control satisfied
"all stakeholders identified", "tier assigned with documented rationale" and
"control effectiveness assessed with evidence" by assertion alone. Demonstrated
against a running instance: `control_effectiveness_assessed` accepted `true`
with zero linked controls.

They are now read from the record:

- **RINV-8.2** needs the tier AND a non-empty `tier_rationale`, because the rule
  says "with documented rationale" and a rule that accepts an empty rationale is
  not asking for one.
- **RINV-8.3** needs the Risk Owner, Risk Stakeholder and Risk Analyst named.
  Treatment and control owners are named on those records, so they are checked
  where they live.
- **RINV-8.4** uses the same filters the scoring engine applies: an Operating
  objective with a deployment above CE-Unvalidated carrying evidence. A control
  the engine would refuse to score with is not an assessment.

`true_risk_confirmed` remains attested. Whether an item belongs in the register
is a judgement, and the record cannot supply it.

The three columns are dropped by migration `aaa34e5fc638`. Every risk write
model now sets `extra="forbid"`, so a client still sending a removed field is
told rather than silently ignored.

### Fixed: a gate report could describe the state before the write

Adding a threat scenario left the lifecycle panel saying "1 blocking: at least
one threat scenario identified" while the server's own gate report said the
transition was open. The relationship was already loaded, so the gate was
evaluated against the model as it was before the insert, and the UI stayed
wrong until the page was reloaded. `detail()` now refreshes before evaluating,
which is the one place this state reaches a client and therefore the one place
it cannot be forgotten.

### Fixed: a disabled control now says why it is disabled

The threat module already did this: `Accept locally` on a Critical scenario
carries `TINV-3` in its tooltip. The shared gate panel did not, so every
lifecycle in the product had a greyed-out Advance button with no explanation and
the user had to expand the gate to guess. The pattern existed; it was not
applied.

---

## [0.2.0] - Schema migrations and the compliance domain

### Added: schema migrations

- **Alembic owns the schema.** `alembic upgrade head` runs on every boot. This
  was the headline limitation of 0.1.0, which said in its own release notes that
  upgrading meant exporting data, recreating the schema and re-importing.
- **An 0.1.0 database is adopted, not replayed.** It was built by `create_all`
  and has no migration history, so replaying the initial migration against it
  would fail on the first `CREATE TABLE`. The first boot stamps it instead and
  carries on, leaving the data alone. `upgrade_test.py` exercises that path and
  runs in CI.
- **The initial migration installs the append-only triggers**, so
  `alembic upgrade head` on its own produces a correct database rather than one
  with `control_tests` that anybody can UPDATE.
- **Boot verifies the triggers are present** rather than assuming the statement
  that created them worked, and refuses to start if any is missing. Applying a
  control and evidencing it are different acts.
- `alembic check` runs in CI: a model changed without a migration is a schema
  the history no longer describes.

### Fixed: every timestamp default was frozen at schema-creation time

Fifteen columns declared `server_default="now()"` as a plain Python string.
SQLAlchemy treats that as a literal, so PostgreSQL evaluated it once while
running the DDL and stored the result as a constant. Every row written to
`control_tests`, `audit_log`, `policy_versions`, `threat_scenario_evidence`,
`treatment_checkins` and the link tables took the moment the schema was created
as its timestamp, not the moment it was written, unless the application happened
to set the value in Python.

`control_tests.tested_at` is the date an assessor reads when checking when a
control was last tested. It was the date the database was built.

Now `func.now()`, matching the `Timestamped` mixin that was always correct.
Proven by inserting a row two seconds after the seed and confirming the
timestamp advanced.

### Added: Compliance and Assurance (Domain 8)

- **Requirements are records, not framework names.** §15 CF-2 had controls
  inherit compliance mappings from linked policies, which cannot say *which*
  clause a control satisfies, and left CF-3's promise of gap detection
  unkeepable: a gap cannot be found without the set to compare against.
- **Coverage is asserted against a live control.** A requirement is Covered only
  while a satisfying control is Operating and deployed inside the framework's
  declared scope (AINV-2): TINV-4's argument applied to compliance.
- **§24.3, the cascade that makes it more than a mapping table.** A control
  entering Failure revokes every compliance position that rested on it, unless
  another Operating control still satisfies the requirement.
- **Licensing enforced, not documented (AINV-6).** ISO 27001, CIS, PCI DSS and
  the AICPA criteria ship as framework records with zero requirements, and the
  loader refuses at boot any catalogue declaring `redistributable: false` while
  carrying requirement text. NIST CSF 2.0 ships complete, all 106 subcategories.
  `tools/import_framework.py` loads licensed content into the database, never
  back into the tree.
- **Control attributes** an assessor actually asks for: objective statement,
  automation level, implementation type, operating frequency, assurance method,
  key-control flag; procedure reference, tooling and evidence type on the
  activity. CINV-11 caps CE by automation level, so a manual control cannot buy
  the likelihood reduction of an enforced one under RINV-9.
- `Cascade` added as a fourth enforcement layer in the invariants catalogue.
- Specification: `codified-rules` Part 6 (§21-24), `state-transitions` §9,
  `data-model` Domain 8. 11 new invariants, all catalogued and cross-referenced.

### Fixed

- **Nested cascades lost their effects.** A handler calling `cascades.emit` built
  a new event, so everything the downstream handlers recorded was discarded when
  it returned. The work still happened, so nothing looked broken; the audit trail
  simply stopped mentioning it.
- **Every control write model silently dropped unknown fields**, so the new
  attributes were unreachable through the API and a `PATCH` setting one returned
  200 having done nothing. Control write models now refuse extra fields.

---

## [0.1.0] - First public release

The first release of the reference implementation, alongside the specification
changes needed to describe what it actually does.

> **Why 0.1.0 and not 1.0.0.** There is no schema migration path yet: the schema
> is created by `create_all` on first boot, so upgrading between versions means
> exporting data, recreating the schema and re-importing. A 1.0 declares that
> upgrades are safe, and they are not yet. See *Known limitations* in
> [platform/README.md](./platform/README.md).

### Added: platform

- **The engine.** Domain-agnostic primitives: `StateMachine` for declarative
  gated lifecycles, `InvariantRegistry`, a deterministic 5×5 `ScoringEngine`,
  `CascadeBus` for in-transaction propagation, and `AuditTrail`.
- **One write path.** `LifecycleService` runs mutate → enforce invariants →
  cascade → audit, in that order, in one transaction. Routers never touch the
  session, which is what lets the platform claim a rule holds on every path
  rather than on the paths someone remembered.
- **Seven domains**: identity, risk, control, treatment, policy, threat
  management, and the scheduled jobs that carry the time-based invariants.
- **8 state machines, 53 gated transitions, 46 invariants, 24 cascade events.**
- **Configuration as the operating model.** Everything the specification marks
  `[CUSTOMISE]` lives in `config/governance.yml`, bind-mounted and strictly
  validated at boot. Appetite bands, SLAs, role definitions, control families,
  CE ceilings and the threat taxonomy are configuration; the band *names* and
  the 1–5 scales are fixed, because invariants and `CHECK` constraints reference
  them by name.
- **Append-only tables enforced by database trigger**, not by convention:
  `audit_log`, `risk_phase_history`, `policy_versions`, `control_tests`,
  `treatment_checkins`, `threat_scenario_evidence`.
- **Threat modelling connected to GRC in both directions.** A scenario is
  Mitigated only while the control deployment that mitigates it is operating;
  when that deployment fails the scenario re-opens and the model loses its
  sign-off. When a threat is mitigated, every risk record carrying it becomes
  eligible for re-evaluation. Neither direction moves a score on its own.
- **Environmental context for threat models**, read-only by construction: the
  control coverage and risk posture of the asset a model sits on, classified
  using the same filters the scoring engine applies. Informative, never
  determinative (TINV-7).
- **Interactive threat scenarios**: threaded comments, append-only evidence,
  status changes that require a rationale, and links to existing risk records
  that resolve a scenario without duplicating the register (TINV-8).
- **Component decomposition attributes**: data classification, data types,
  trust zone, exposure, and the asset a component actually sits on.
- `docker compose up -d` and a browser. Docker is the only prerequisite.

### Added: framework

- **`codified-rules.md` §19.4**, *Environmental Context*: the LKH-3 analogue for
  threat modelling. Identification runs against the architecture as designed,
  not as currently defended, so a well-controlled system does not look
  threat-free and the record of a threat survives the control that covered it.
- **`codified-rules.md` §19.5**, *Risk Register Linkage*: linking and promoting
  as distinct operations, plus the scenario working record.
- Component decomposition taxonomy in §19.1.
- **`state-transitions.md` §8**, the Treatment state machine, previously
  undocumented.
- `tools/check_invariant_drift.py` and `tools/check_spec_references.py`, both
  wired into CI: an invariant enforced in code and absent from the documents now
  fails the build.

### Fixed: framework

- §20.3 sat outside its code fence, and the stray fence that followed swallowed
  the `APPENDICES` heading and Appendix A.
- The invariants catalogue listed 33 of 46 invariants, and overstated the
  enforcement layer on twelve of them.
- TINV-4's foreign key targets `control_deployments`, not `controls`.
- `data-model.md` described a flat `controls` table, contradicting the
  three-level hierarchy in `codified-rules.md` §8.1, and used a CE vocabulary
  (`CE-Effective`/`CE-Partially`/`CE-Ineffective`) that no longer existed.
- CINV-7 was attributed to `risk_phase_history`; it is the control-testing
  immutability rule and attaches to `control_tests`.
- Two contradictions in `state-transitions.md`: Planned → Active required a CE
  that DL-2 makes unassessable, and Implementation → Operating demanded *all*
  deployments while citing an invariant that requires one.
- PINV-3 and PINV-7 cited §14.1, which did not exist.

### Fixed: platform

- The API client had no network-failure path. `fetch` rejects rather than
  resolving when the API is unreachable, and nginx answers a dead upstream with
  an HTML 502 that `JSON.parse` throws on. Neither produced an `ApiError`, and
  pages discard anything that is not one, so a stopped API left the sign-in
  button dead with no message.
- The Content-Security-Policy blocked the theme bootstrap inlined in
  `index.html`. A saved dark-mode preference was not merely ignored on load; it
  was overwritten with `light` on mount. Moved to `public/theme-init.js`.

### Security

- **The application refuses to start** with a shipped default `JWT_SECRET`
  unless `ENVIRONMENT` is explicitly `development`. Documentation is a policy;
  refusing to boot is the control.
- Demo seeding, which includes a published password and an `Admin` account, is
  refused outside a development environment.
- Fifteen engine and configuration endpoints that were anonymously readable now
  require authentication. They carry no record data, but machine definitions
  describe which roles may fire which gate: the separation-of-duties design.
- The nginx `/assets/` location declared its own `add_header`, which silently
  dropped every security header for the entire JavaScript bundle. Added CSP and
  Permissions-Policy, and `server_tokens off`.
- Both containers run unprivileged.

[Unreleased]: https://github.com/gfitzp79/state-machine-governance/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/gfitzp79/state-machine-governance/releases/tag/v0.3.0
[0.2.0]: https://github.com/gfitzp79/state-machine-governance/releases/tag/v0.2.0
[0.1.0]: https://github.com/gfitzp79/state-machine-governance/releases/tag/v0.1.0
