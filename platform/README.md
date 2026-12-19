# State Machine Governance: Reference Implementation

An open-source GRC platform that enforces the [state machine governance
framework](../README.md) natively. Modular, object-oriented, dockerised.

This is not a spreadsheet with a web front end. Governance here is a set of
interconnected state machines: every lifecycle transition is gated, every hard
rule is an invariant checked before commit, and a state change in one entity
propagates to every entity it affects.

**This directory implements a specification; it does not define one.** The rules
live in [`specification/codified-rules.md`](../specification/codified-rules.md),
their lifecycles in
[`state-transitions.md`](../specification/state-transitions.md), and their
enforcement layers in
[`invariants-catalogue.md`](../specification/invariants-catalogue.md). Every
invariant registered below carries a `spec_ref` back to the section that
justifies it, and CI fails if one points at a section that does not exist. Where
the code and the specification disagree, the specification is right. The
repository root has a [worked example](../README.md#one-rule-end-to-end) that
follows one rule from the specification through to the test that proves it.

## Install

Requires Docker with Compose v2. Nothing else: no Python, Node or PostgreSQL on
the host. On macOS (Apple Silicon or Intel) or Windows, install
[Docker Desktop](https://www.docker.com/products/docker-desktop/) and start it
before running anything; on Linux, Docker Engine plus the Compose plugin.

```bash
git clone https://github.com/gfitzp79/state-machine-governance.git
cd state-machine-governance/platform
cp .env.example .env
docker compose up -d --build
```

Keep the `cp` step: without a `.env` the compose file defaults to production
mode, which refuses the shipped `JWT_SECRET` and the demo data.

Open <http://localhost:8080> and sign in as `analyst@example.com` /
`changeme123`. First boot builds three images (allow a few minutes), creates
the schema, installs the immutability triggers and seeds a demo dataset.
`docker compose ps` shows when `api` and `web` are healthy. If port 8080 is in
use, set `WEB_PORT` in `.env`. Stop with `docker compose down`; add `-v` to
also delete the database.

**macOS: `failed to connect to the docker API at unix:///Users/<you>/.docker/run/docker.sock ... no such file or directory`.**
Docker Desktop is not running (or not installed), so there is no Docker socket
yet. Install it (`brew install --cask docker`, or from docker.com), open it from
Applications, wait until the whale icon reports it is running, then re-run
`docker compose up -d --build` in this folder. Nothing in the repository needs
changing.

Change `JWT_SECRET` in `.env` before this is reachable by anyone but you.

*Why:* the secret is the platform's private signing key. Every sign-in is
stamped with it, which is how the platform tells a real session from a forged
one. The value that ships is public on GitHub, so anyone who knows it could
pose as any user, Admin included. That is why the platform refuses to start in
production with it. Generate your own and paste the output after `JWT_SECRET=`
in `.env` (keep it private; changing it later signs everyone out):

```bash
openssl rand -hex 32
```

## Make it yours

Your operating model lives in [`config/governance.yml`](./config/governance.yml),
not in the code. Risk appetite bands, acceptance windows, control families,
roles, compliance frameworks, escalation SLAs: everything the specification
marks `[CUSTOMISE]` is configuration.

```bash
$EDITOR config/governance.yml
docker compose restart api
```

The file is bind-mounted rather than baked into the image, so there is nothing to
rebuild. It is validated strictly at boot: a rating band that leaves a score
unrated, or a `CE-Unvalidated` rating configured to buy a likelihood reduction,
stops the API from starting rather than silently scoring risks against a broken
model.

Full guide: [docs/CONFIGURATION.md](./docs/CONFIGURATION.md).

### Low, Medium or High complexity

The full model assumes a risk committee and separate security teams. Under
**Settings, Complexity** an Admin picks how much of it runs, without a restart:

| Profile | For | What runs |
|---|---|---|
| Low | One person or two | Risks, controls and compliance. Separation of duties off; intake, scoring preconditions and readout pass by themselves once their conditions hold |
| Medium | A small team | Adds treatment plans, policies and effectiveness reviews, with separation of duties. No threat modelling, no formal readout |
| High | The default | Every lifecycle, gate and cascade in the specification |

Any single module, rule group, automatic step or optional cascade can be
overridden on top of the preset, and the change can be previewed first: the
preview lists records that would break a rule being switched back on and
records that would move on automatically. It is one engine either way. The
states and gates do not change, the Engine page and every gate panel show what
the profile relaxed, and rules that keep a record true (CE evidence, a Critical
risk never accepted, append-only history) are in no profile. Scoring numbers
stay in `governance.yml`, because they are written into every stored rating.
See [codified-rules §25](../specification/codified-rules.md#25-complexity-profiles).

---

## What "enforced" means here

Three things are true of every rule in this system, and they are what separate it
from configuration:

**Gates refuse, and say why.** A transition that cannot happen returns HTTP 409
with every precondition it evaluated, each identified by its specification
reference. The UI renders that list directly, so "why can't I advance this?" is
answered on screen rather than in a support ticket.

**Invariants run before commit, on every write path.** Not in the UI, not in one
service method, but in the invariant registry, evaluated on every write to the
entity regardless of which endpoint reached it.

**The schema backs the service layer.** `CHECK` constraints, conditional
`NOT NULL`s and immutability triggers mean a direct `psql` session cannot create
an open-ended risk acceptance, accept a Critical threat scenario, or edit the
audit log. The smoke test proves this by trying.

### The cascade

The clearest demonstration ships in the seed data. `CTL-001` (MFA on privileged
access) is Operating. It reduces `RISK-001` from Critical to High, and it
mitigates `THR-001` in threat model `TM-001`, which is Active with dual sign-off.

Open `CTL-001`, open deployment `DEP-002`, record a **failing** control test. In
one transaction:

| | before | after |
|---|---|---|
| `DEP-002` | Active | **Failed** |
| `CTL-001` | Operating | **Failure** (DL-1 propagation) |
| `RISK-001` residual | unlocked, 15 High | **re-locked** (CINV-5) |
| `RISK-001` reported score | 15 High | **20 Critical**: reverts to inherent (RES-2) |
| `THR-001` | Mitigated | **Identified**: re-opened (TINV-4) |
| `TM-001` | Active, dual sign-off | **Review**, both signatures stripped (TINV-2) |

Nobody clicked six buttons. One piece of evidence changed, and every conclusion
that rested on it was withdrawn.

---

## Architecture

```
platform/
├── docker-compose.yml          postgres + fastapi + nginx
├── config/
│   └── governance.yml          your operating model, bind-mounted and hot-reloadable
├── docs/
│   └── CONFIGURATION.md        how to align the platform to your framework
├── backend/
│   └── app/
│       ├── engine/             the framework, domain-agnostic
│       │   ├── state_machine.py   declarative lifecycles, gates, preconditions
│       │   ├── invariants.py      the invariant registry
│       │   ├── scoring.py         deterministic 5x5 scoring engine
│       │   ├── cascade.py         cross-lifecycle event bus
│       │   └── audit.py           immutable trail + notifications
│       ├── core/
│       │   ├── governance.py      loads and validates config/governance.yml
│       │   ├── authz.py           every write route declares who may call it
│       │   ├── profile.py         the Low, Medium and High complexity profiles
│       │   └── service.py         the single write path every module shares
│       ├── modules/            one package per domain
│       │   ├── risk/           models · machine · invariants · service · router
│       │   ├── control/        objective → activity → deployment
│       │   ├── policy/         policies, standards, exceptions
│       │   ├── treatment/
│       │   ├── threat/         STRIDE models bound to GRC state
│       │   ├── compliance/     frameworks, requirements, the Statement of Applicability
│       │   ├── review/         effectiveness review after a control is repaired
│       │   ├── identity/       users, roles, sign-in and single sign-on
│       │   ├── dashboard/      the Engine page, settings and scheduled-job endpoints
│       │   ├── cascades.py     every cross-module propagation, in one file
│       │   └── jobs.py         the time-based invariants
│       └── seed.py
└── frontend/                   React · TypeScript · Tailwind, served by nginx
```

### The engine

`app/engine/` knows nothing about risk, controls or policy. It provides four
primitives that every module composes:

**`StateMachine`**: a lifecycle declared as states plus gated edges. Each edge
names its gate, its preconditions (each with a specification ID), the roles
permitted to fire it, and the cascade events it emits. `fire()` is the only
sanctioned way to change a lifecycle field anywhere in the codebase.

```python
Transition(
    source="Evidence_Residual",
    target="Monitoring",
    gate="GATE_RESIDUAL_VALIDATED",
    roles=("Risk_Analyst", "GRC_Engineer", "CISO", "Admin"),
    preconditions=(
        Precondition("RESIDUAL.1", "Mitigations fully implemented", _treatments_complete,
                     "Every linked treatment must be Complete. Planned mitigations do "
                     "not reduce residual risk (RINV-9)."),
        ...
    ),
    cascades=("risk.monitoring_started",),
)
```

**`InvariantRegistry`**: each invariant carries its ID, the rule in plain
English, its enforcement layer, its mechanism, its violation behaviour, and its
specification reference. `/api/engine/invariants` serves the live catalogue, and
the Engine page in the UI renders it straight from the running registry.

**`ScoringEngine`**: stateless and deterministic. Resolves control effectiveness
through objective → activity → deployment, discarding everything that does not
qualify and returning the reason for each exclusion. Worst case across qualifying
deployments, never an average, never best case.

**`CascadeBus`**: handlers registered per event, running inside the caller's
transaction so state change, propagation and audit commit atomically or not at
all. Every effect is returned to the caller, so the API response tells you what
else changed.

### The one write path

`LifecycleService` gives every module the same four steps in the same order, and
routers never touch the session directly:

1. **mutate**: apply the caller's change
2. **enforce**: run every invariant registered for the entity
3. **cascade**: propagate to related entities
4. **audit**: record it, including the full gate evaluation

Adding a module means writing `models.py`, `machine.py`, `invariants.py`,
`service.py`, `router.py`. The enforcement behaviour comes from the base class.

---

## What is implemented

**10 state machines · 70 gated transitions · 65 invariants · 30 cascade events**

Ten state machines, one per row, each declared in
`modules/<domain>/machine.py` and specified in the section named beside it.

| Lifecycle | States | Specification |
|---|---|---|
| Risk | 7 phases + Closed | [state-transitions §1](../specification/state-transitions.md#1-risk-lifecycle-7-phases) |
| Control objective | Design → Implementation → Operating ⇄ Failure ⇄ Redesign → Deprecated | [§2](../specification/state-transitions.md#2-control-objective-lifecycle-6-states) |
| Control activity | Draft → Active ⇄ Suspended → Retired | [§3](../specification/state-transitions.md#3-control-activity-lifecycle-4-states) |
| Control deployment | Planned → Active ⇄ Degraded ⇄ Failed → Decommissioned | [§4](../specification/state-transitions.md#4-control-deployment-lifecycle-5-states) |
| Policy | Draft → Under_Review → Approved → Active ⇄ Under_Revision → Deprecated | [§5](../specification/state-transitions.md#5-policy-lifecycle-6-states) |
| Policy exception | Requested → Approved → Expired / Rejected | [§6](../specification/state-transitions.md#6-policy-exception-lifecycle-4-states) |
| Threat model | Scope → Decomposition → Threat_Analysis → Mitigation_Design → Review ⇄ Active → Deprecated, or Abandoned | [§7](../specification/state-transitions.md#7-threat-model-lifecycle-8-states) |
| Treatment | Proposed → Validated → Approved → In_Progress → Complete, or Cancelled | [§8](../specification/state-transitions.md#8-treatment-lifecycle-6-states) |
| Requirement assessment | Not_Assessed → Applicable ⇄ Covered ⇄ Gap ⇄ Compensating, or Not_Applicable | [§9](../specification/state-transitions.md#9-requirement-assessment-lifecycle-6-states) |
| Control effectiveness review | Open → Completed, or Cancelled | [§11](../specification/state-transitions.md#11-control-effectiveness-review-lifecycle-3-states) |

Invariants: **RINV-1..16**, **CINV-1..15**, **PINV-1..10**, **TINV-1..12**,
**AINV-1..4** and **AINV-6..10**, plus **SEP-1**, **PE-5** and **TM-PARTIAL**.
That is 65, and it matches the
[invariants catalogue](../specification/invariants-catalogue.md) because CI
compares the two on every push. Every one is listed at
`/api/engine/invariants` with its enforcement layer and mechanism, and the
layer it declares is the layer it actually uses.

AINV-5 is in the catalogue but not in that list, deliberately: it is a `Cascade`
rule, something that must *happen* when a control fails rather than a condition
an entity must satisfy, so it has a handler in `modules/cascades.py` instead of
a predicate in an invariant registry.

### Enforced at the database layer

Append-only tables, guarded by triggers that reject `UPDATE` and `DELETE`
regardless of how the row is reached: `audit_log`, `risk_phase_history`,
`policy_versions`, `control_tests`, `treatment_checkins`,
`threat_scenario_evidence`.

Named `CHECK` constraints that back service-layer rules, including
`ck_risks_acceptance_time_bound` (RINV-4), `ck_risks_critical_never_accepted`
(RINV-5), `ck_control_deployments_ce_evidence_required` (CINV-1) and
`ck_threat_scenarios_no_local_acceptance_above_low` (TINV-3).

Separation of duties on risks (SEP-1), policies (PINV-5) and threat models
(TINV-2) is a trigger rather than a `CHECK` constraint, because a complexity
profile can relax it: `grc_separation_of_duties()` reads the relaxed rules from
the `engine_profile` row and refuses the write with the old constraint name
when the rule is in force.

### The time-based invariants

Rules that cannot be enforced per-transaction, because nothing happens at the
moment they become true. The `scheduler` container runs them every
`JOBS_EVERY_MINUTES` (60 by default). An Admin, CISO or GRC Engineer can also
run them on demand with `POST /api/engine/jobs/run` or the **Run scheduled
jobs** button, which reports what fired:

- **CINV-10** expired control effectiveness auto-downgrades to CE-Unvalidated
- **RINV-11** expired acceptances escalate; no silent expiry
- **PE-4 / PE-5** exception expiry notification and governance-gap flagging
- **CINV-5** control failures persisting past 15 business days escalate
- Risk review SLA tracking

Each job commits on its own, so one that fails is reported under `failed` and
does not undo the others. A database lock keeps two runs from overlapping, and a
run does not repeat a notice or an audit entry an earlier run already made.
Exposing them as an endpoint as well makes them observable and testable rather
than invisible background behaviour.

---

## Verifying it

The smoke test walks every claim above against a live API, including the full
cascade and direct-SQL attempts to bypass the service layer.

```bash
docker compose exec api python config_test.py     # 77 tests: the configuration layer
docker compose exec api python smoke_test.py      # 402 tests: the enforcement layer
```

`config_test.py` proves both halves of configurability: that invalid governance
models are refused at boot, and that valid changes actually take effect.

`smoke_test.py` mutates state deliberately, because failing a control test is
the point, so it needs a freshly seeded database and refuses to start otherwise:

```bash
docker compose down -v && docker compose up -d
docker compose exec api python smoke_test.py
```

Expect zero failures. CI asserts the state machine, transition, invariant and
cascade counts published above against the code, and each suite total in the
comments above against what that suite reports when it runs.

Two further checks run against the schema rather than the API:

```bash
docker compose exec api alembic check           # models and migrations agree
docker compose exec api python upgrade_test.py  # 19 tests: migrations run forward and back. DROPS THE DATABASE; development only
```

Single sign-on is tested against a stand-in OIDC provider the test runs itself,
inside the API container, so it needs the API started pointing at it:

```bash
export OIDC_CLIENT_SECRET=$(openssl rand -hex 32)
OIDC_ISSUER=http://127.0.0.1:9123 OIDC_CLIENT_ID=smg-test OIDC_ALLOWED_DOMAINS=partner.test PASSWORD_SIGN_IN=false PUBLIC_URL=http://localhost:8000 docker compose up -d --wait api
docker compose exec -e OIDC_CLIENT_SECRET api python sso_test.py  # 30 tests: the full flow, and the forged answers it refuses
docker compose up -d --wait api                                    # back to the normal settings
```

### Checking the code against the specification

These run from the **repository root**, not this directory, and need no Docker
and no running stack. They compare the documents with the code, which is the
half of the argument the smoke test cannot make.

```bash
python tools/check_invariant_drift.py    # every invariant in code has a catalogue row, same layer
python tools/check_spec_references.py    # every spec_ref names a section that exists
python tools/check_em_dashes.py          # the editorial rule, enforced
```

The first two are what make the
[worked example in the repository root](../README.md#one-rule-end-to-end)
checkable rather than aspirational: a rule cannot be enforced in code and absent
from the specification without failing the build.

One more check needs a frontend build first, because `dist/` is not committed:

```bash
cd platform/frontend && npm ci && npm run build
python ../../tools/check_no_inline_script.py dist/index.html
```

---

## Demo accounts

Password for all: `changeme123`. Roles determine which transitions you can fire
and which records you can edit: only Priya edits risks and only Nadia edits
controls (`permissions.edit` in `config/governance.yml`), so sign in as
different people to see the gates and the edit rules behave differently.

| Email | Who | Roles |
|---|---|---|
| `analyst@example.com` | Priya Raman | Risk_Analyst |
| `grc@example.com` | Tomas Lindqvist | GRC_Engineer |
| `ciso@example.com` | Marcus Bell | CISO, Risk_Stakeholder |
| `control@example.com` | Jonah Weiss | Control_Owner, Control_Operator, System_Owner |
| `controlanalyst@example.com` | Nadia Haddad | Control_Analyst |
| `appsec@example.com` | Ines Ferreira | AppSec_Lead |
| `sysowner@example.com` | Dmitri Sokolov | System_Owner, Risk_Owner |
| `owner@example.com` | Elena Vasquez | Risk_Owner |
| `delivery@example.com` | Sam Okonkwo | Risk_Treatment_Owner |
| `policy@example.com` | Aoife Byrne | Policy_Owner |
| `admin@example.com` | Ada Okafor | Admin, GRC_Engineer |

Other things worth trying:

- **RISK-002** sits at the residual gate with three of five conditions met. The
  gate panel shows exactly what is missing and why each condition exists.
- **RISK-003** is Critical. Try to accept it (RINV-5).
- **POL-002** is Active with linked controls. Remove them all (PINV-1).
- **POL-003** is a draft. Try approving it as its own owner (PINV-5).
- **TRT-003** is unvalidated. Try to commit as someone other than its owner.
- **DEP-006** has evidence more than a year old. Run the scheduled jobs (CINV-10).

---

## Configuration

Everything is environment-driven, so the same image runs unchanged from
docker-compose to a managed cloud deployment.

Two separate concerns, deliberately kept apart.

**`.env` is infrastructure.** Where the database is, what the secret is, which
port to serve on.

| Variable | Default | Notes |
|---|---|---|
| `DATABASE_URL` | local postgres | Point at managed PostgreSQL for cloud |
| `JWT_SECRET` | `dev-secret-change-me` | **Change this.** `openssl rand -hex 32` |
| `JWT_TTL_MINUTES` | `720` | Session lifetime |
| `SEED_DEMO_DATA` | `true` | Set `false` for a real deployment |
| `CORS_ORIGINS` | `http://localhost:8080` | Only consulted if something calls the API from another origin. The bundled UI goes through the nginx proxy on the same origin, so in the default topology this is unused. |
| `WEB_PORT` | `8080` | Host port for the UI |
| `POSTGRES_USER` / `_PASSWORD` / `_DB` | `grc` | Database credentials |
| `GOVERNANCE_CONFIG_FILE` | `./config/governance.yml` | Point at your own file to keep it outside the checkout |
| `PUBLIC_URL` | `http://localhost:8080` | The address people open. Single sign-on returns to it |
| `OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET` | unset | Single sign-on. See [Signing in with Okta, Entra ID or another provider](#signing-in-with-okta-entra-id-or-another-provider) |
| `OIDC_NAME` | `single sign-on` | The button reads "Sign in with …" |
| `OIDC_ALLOWED_DOMAINS` | unset | A first sign-in from these domains creates a read-only account |
| `OIDC_EMAIL_CLAIM` | `email` | Falls back to `preferred_username` and `upn` |
| `PASSWORD_SIGN_IN` | `true` | `false` makes single sign-on the only way in |

**`config/governance.yml` is your operating model.** Appetite, taxonomy, roles,
SLAs. See [docs/CONFIGURATION.md](./docs/CONFIGURATION.md).

### Going live

The demo dataset is for looking around. Its people own its records, so they
cannot be deleted (USR-5) or deactivated while named on them (USR-3). Going live
is a fresh database without it. An Admin or CISO signed in to the demo sees
these steps in a banner too.

1. In `.env`, set `ENVIRONMENT=production` (the default when unset),
   `SEED_DEMO_DATA=false`, and a real `JWT_SECRET` (`openssl rand -hex 32`). The
   API refuses to start in production otherwise.
2. Set `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD`. They create the
   first Admin, once, while there are no users. Or set up single sign-on (below)
   with the same email, and sign in through your provider.
3. Start from an empty database. **This deletes everything in the current one:**

   ```bash
   docker compose down -v
   docker compose up -d
   ```

4. Sign in, then add your team under **Users and roles**. A preset (Everything,
   GRC lead, Approver, Contributor, Read-only) ticks a sensible set of roles for
   each person. Remove the bootstrap lines from `.env`.

Then:

- Terminate TLS in front of nginx, and set `PUBLIC_URL` to the `https://`
  address.
- Keep the `scheduler` container running, or run `python -m app.modules.jobs`
  from your own scheduler. Without it, expiries and escalations do not happen.
- Take the [AI tool lifecycle model](../architecture/ai-tool-lifecycle.md)
  seriously. A tool without a named owner does not advance to Build; a tool
  without prompt telemetry in the SIEM does not enter Production.

### Signing in with Okta, Entra ID or another provider

Any OpenID Connect provider works: Okta, Microsoft Entra ID (formerly Azure AD),
Google Workspace, Keycloak, and on-premises Active Directory through ADFS. The
provider proves who someone is; their roles are still given under **Users and
roles** (USR-11).

1. In the provider, register a **web application** with this sign-in redirect URI:
   `<PUBLIC_URL>/api/auth/oidc/callback`, for example
   `http://localhost:8080/api/auth/oidc/callback`.
2. Put what it gives you in `.env`:

   ```bash
   PUBLIC_URL=http://localhost:8080
   OIDC_ISSUER=https://your-org.okta.com
   OIDC_CLIENT_ID=...
   OIDC_CLIENT_SECRET=...
   OIDC_NAME=Okta
   ```

   | Provider | `OIDC_ISSUER` |
   |---|---|
   | Okta | `https://<your-org>.okta.com`, or `.../oauth2/default` for a custom authorisation server |
   | Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0` |
   | Google | `https://accounts.google.com` |
   | ADFS | `https://<adfs-host>/adfs` |

3. `docker compose up -d`. The sign-in page now has a **Sign in with Okta** button.

Who gets in:

- **Someone already added under Users and roles**, matched by email. Add people
  without a password; they will not need one.
- **Someone from a domain in `OIDC_ALLOWED_DOMAINS`**, on their first sign-in,
  with a read-only account an administrator then gives roles to. Leave it unset
  to admit only people you have added.
- **Nobody else.** They are told to ask an administrator.

When single sign-on works for an Admin, set `PASSWORD_SIGN_IN=false` to make it
the only way in. The API refuses to start with passwords off and no provider
configured, so this cannot lock everyone out.

The sign-in is the authorisation-code flow with PKCE, done on the server. The ID
token's signature is checked against the provider's published keys, along with
its issuer, audience, expiry and nonce. The platform's own session reaches the
browser through a one-use HttpOnly cookie, never a URL.

---

## Schema migrations

The schema is owned by Alembic. `alembic upgrade head` runs on every boot, so a
container started against an older database brings it forward rather than
running against a schema it does not match.

```bash
docker compose exec api alembic current     # where this database is
docker compose exec api alembic history     # how it got there
docker compose exec api alembic check       # do the models and migrations agree
```

Changing a model means writing a migration:

```bash
docker compose exec api alembic revision --autogenerate -m "what changed"
```

Read what it generated before committing it. Autogenerate is good at columns and
constraints and blind to three things that matter here:

- **triggers.** The append-only tables (CINV-7, PINV-9, TSE-1) are enforced by
  trigger, and autogenerate cannot see one. A migration adding an append-only
  table must add it to `APPEND_ONLY_TABLES` in `app/db_init.py` as well, which is
  the authoritative list and is re-asserted and verified at every boot.
- **data.** A column that gains a `NOT NULL` needs a backfill written by hand.
- **intent.** The generated message is whatever you typed. A governance system's
  migration history gets read by people reconstructing when a rule changed.

**Upgrading from 0.1.0.** That release built its schema with `create_all` and
had no migrations. 0.2.0 then added four tables and about a dozen columns
without one, so a 0.1.0 database does not match any revision and cannot be
upgraded in place. Earlier releases stamped it as up to date and started
against a schema that was not. The API now recognises it at boot and refuses,
changing nothing. Start this release against an empty database and re-enter the
records. 0.1.0 was current for two days.

A database with no migration history that does match the first migration is
stamped there and upgraded normally. `upgrade_test.py` exercises both, and runs
every downgrade.

## Known limitations

**Vendor and third-party risk** (data-model §7) is specified but not built. The
engine makes it a follow-on module rather than a rework: the same five files as
any other domain.

**Sign-in** is a local password or any OpenID Connect provider. Raw LDAP to an
on-premises Active Directory is not built: use ADFS, or Entra ID synced from it.
Roles are given in the platform, never read from the provider's groups (USR-11).

---

## Licence

The reference implementation in this directory is licensed under the
**Apache License 2.0**. See [LICENSE](./LICENSE) and [NOTICE](./NOTICE).

The governance framework it implements, meaning the specification, architecture
and methodology documents in the parent directory, is released separately under
**CC BY 4.0**. See the [repository root](../README.md) and
[DISCLAIMER](../disclaimer.md).

The two are licensed differently on purpose: CC BY 4.0 suits the documents, and
Creative Commons advises against applying its licences to software.
