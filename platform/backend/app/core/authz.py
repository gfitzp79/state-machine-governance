"""Who may call each write route (codified-rules 2.5, PERM-6).

Permission checks used to live only inside service methods, and each method had
to remember to make one. Risk and control records were guarded; policies,
exceptions, treatments, threat models and compliance links were not, and nothing
noticed, because a route with no check looks exactly like a route that needs
none. A user whose only role was Auditor could rewrite an approved policy.

So the rule is stated where it cannot be forgotten. Every route that writes
declares one guard from this module:

    @router.patch("/{policy_id}", dependencies=[authz.editors("policy")])

and `register`, which `main.py` uses to include every router, refuses to go on
if one does not. The application then does not start, so the default is refusal.

A guard is deliberately coarse. It answers "could somebody holding these roles
ever be allowed to do this?" and refuses everyone else before the request body
is validated or the record is fetched. The precise rule, such as "the named
owner of this treatment" or "not once the policy is approved", stays in the
service, next to the record it concerns.
"""

# No `from __future__ import annotations` here: FastAPI has to see the real
# CurrentUser type on Guard.__call__, and cannot resolve a string annotation on
# a callable instance. It would treat `user` as a query parameter.
from collections.abc import Iterable
from typing import Any

from fastapi import Depends
from fastapi.routing import APIRoute

from app.core.errors import Forbidden
from app.core.security import CurrentUser

WRITE_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


class Guard:
    """One route's declared permission. Callable, so FastAPI runs it as a
    dependency; inspectable, so the boot check and the tests can read it."""

    def __init__(self, what: str, *, roles: Iterable[str] = (), edit: str | None = None,
                 open_reason: str | None = None) -> None:
        self.what = what
        self._roles = tuple(roles)
        self.edit = edit
        self.open_reason = open_reason

    @property
    def is_open(self) -> bool:
        return self.open_reason is not None

    def allowed(self) -> tuple[str, ...]:
        """Read at request time, so the edit lists follow config/governance.yml."""
        roles = list(self._roles)
        if self.edit:
            from app.core.governance import governance

            roles = list(governance.edit_permissions.get(self.edit, ())) + roles
        return tuple(dict.fromkeys(roles))

    def describe(self) -> dict[str, Any]:
        return {"what": self.what, "open": self.is_open, "reason": self.open_reason,
                "edit": self.edit, "roles": list(self.allowed())}

    def __call__(self, user: CurrentUser) -> None:
        if self.is_open:
            return
        allowed = self.allowed()
        if any(r in user.role_names for r in allowed):
            return
        raise Forbidden(
            "PERM-6: " + self.what + " requires one of: "
            + (", ".join(allowed) or "no role (none is configured)") + ".",
            detail={"rule": "PERM-6", "allowed": list(allowed)},
        )


def roles(what: str, *names: str) -> Any:
    """A fixed list of roles."""
    return Depends(Guard(what, roles=names))


def editors(kind: str, *also: str, what: str | None = None) -> Any:
    """The roles in permissions.edit.<kind>, plus `also`: roles whose holders may
    be the one named person the service additionally admits, such as the
    System_Owner who owns this particular asset."""
    noun = kind.replace("_", " ")
    article = "an " if noun[0] in "aeiou" else "a "
    return Depends(Guard(what or "changing " + article + noun, roles=also, edit=kind))


class _GateGuard(Guard):
    """Read from the machine each time, so the route admits whoever the
    configured gates admit (PERM-8) rather than a copy taken at import."""

    def __init__(self, machine: Any, also: tuple[str, ...]) -> None:
        super().__init__("moving a " + machine.entity.replace("_", " ") + " through its lifecycle")
        self._machine = machine
        self._also = also

    def allowed(self) -> tuple[str, ...]:
        names: list[str] = []
        for transition in self._machine.transitions:
            names.extend(transition.roles)
        return tuple(dict.fromkeys(names + list(self._also)))


def gate(machine: Any, *also: str) -> Any:
    """A lifecycle transition: anyone who could fire some gate of this machine.
    The machine then checks the roles of the specific gate (PERM-2)."""
    return Depends(_GateGuard(machine, also))


def anyone(reason: str) -> Any:
    """Deliberately open to every signed-in user. The reason is mandatory, and
    the set of open routes is pinned by a test, so opening one is a decision
    somebody reviews rather than an omission nobody sees."""
    if not reason.strip():
        raise ValueError("an open route must say why it is open")
    return Depends(Guard("this action", open_reason=reason))


def public(reason: str) -> Any:
    """Callable without signing in: only signing in itself."""
    return Depends(_Public(reason))


class _Public(Guard):
    def __init__(self, reason: str) -> None:
        super().__init__("this action", open_reason=reason)

    def __call__(self) -> None:  # type: ignore[override]
        return None


def guard_of(route: APIRoute) -> Guard | None:
    for dep in route.dependencies:
        if isinstance(dep.dependency, Guard):
            return dep.dependency
    return None


# Filled by `register`. The routers are walked directly, through their public
# `routes` list, rather than through the application's own route table: how a
# framework stores included routers is its private business, and it changed
# between releases in a way that made a walk of `app.routes` find nothing, at
# which point "no unguarded routes" was true of an empty list.
_REGISTERED: list[tuple[str, str, APIRoute]] = []


def register(app: Any, routers: Iterable[Any], prefix: str = "") -> None:
    """Include `routers` in `app` under `prefix`, and refuse to go on unless
    every write the application serves has a declared permission (PERM-6).

    Two checks, because the first can be defeated by looking in the wrong
    place: each write route found on the routers declares a guard, and every
    write operation the application documents was found on the routers. If the
    walk ever misses routes again, the second check fails rather than passes.
    """
    _REGISTERED.clear()
    for item in routers:
        # A router, or (router, dependencies) for one served only under a
        # condition, such as its module being switched on (PRF-4).
        router, extra = item if isinstance(item, tuple) else (item, [])
        app.include_router(router, prefix=prefix, dependencies=list(extra))
        for route in router.routes:
            if not isinstance(route, APIRoute):
                continue
            for method in sorted(route.methods & WRITE_METHODS):
                _REGISTERED.append((method, prefix + route.path, route))

    unguarded = [m + " " + p for m, p, r in _REGISTERED if guard_of(r) is None]
    if unguarded:
        raise RuntimeError(
            "PERM-6: these write routes declare no permission. Add a guard from "
            "app.core.authz to each: " + "; ".join(unguarded)
        )
    known = {(m, p) for m, p, _ in _REGISTERED}
    served = {
        (method.upper(), path)
        for path, operations in app.openapi().get("paths", {}).items()
        for method in operations
        if method.upper() in WRITE_METHODS
    }
    unseen = sorted(served - known)
    if unseen:
        raise RuntimeError(
            "PERM-6: the application serves write routes the permission check did "
            "not find, so it cannot say they are guarded: "
            + "; ".join(m + " " + p for m, p in unseen)
            + ". Register their router through app.core.authz.register."
        )
    # The schema is rebuilt on first request, after any later route is added.
    app.openapi_schema = None


def permission_map() -> list[dict[str, Any]]:
    """Every write route and its declared guard, for the Engine page and the tests."""
    rows = []
    for method, path, route in _REGISTERED:
        guard = guard_of(route)
        rows.append({"method": method, "path": path, **(guard.describe() if guard else {"what": None})})
    return sorted(rows, key=lambda r: (r["path"], r["method"]))
