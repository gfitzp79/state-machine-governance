"""Single sign-on through any OpenID Connect provider (USR-11).

Okta, Microsoft Entra ID, Google Workspace, Keycloak and ADFS all speak OIDC,
so one integration covers them. It is configured with a handful of environment
variables and nothing else (see `OIDC_*` in `.env.example`).

The provider answers one question: who is this? Everything the platform then
decides about that person, which roles they hold and whether they are active,
stays on the Users page, as it does for a password account. A sign-in is
matched to an account by email address. A person with no account is refused,
unless their email domain is in `OIDC_ALLOWED_DOMAINS`, in which case they get a
read-only account an administrator can then give roles to.

The flow is the authorisation-code flow with PKCE, done entirely on the server:

1. `GET /auth/oidc/start` sends the browser to the provider. The state, nonce
   and PKCE verifier travel in a short-lived signed cookie, not in server memory,
   so any API replica can finish the flow.
2. The provider sends the browser back to `GET /auth/oidc/callback` with a code.
   The server exchanges it for an ID token, verifies the token's signature
   against the provider's published keys, its issuer, audience, expiry and
   nonce, and finds the account.
3. The platform's own session token is put in a second cookie, HttpOnly and
   scoped to one path, and the browser is sent to the sign-in page, which
   collects it once with `POST /auth/oidc/session`. The token never appears in a
   URL, so it is not in browser history, server logs or a Referer header.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

import jwt
from fastapi import APIRouter, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import func, select

from app.core import authz
from app.core.config import settings
from app.core.errors import NotAuthenticated
from app.core.governance import governance
from app.core.security import DbSession, create_token, decode_token, hash_password
from app.engine import AuditTrail
from app.modules.identity.models import User, UserRole

logger = logging.getLogger(__name__)

router = APIRouter(tags=["identity"])

FLOW_COOKIE = "smg_oidc"
SESSION_COOKIE = "smg_sso"
COOKIE_PATH = "/api/auth/oidc"
FLOW_SECONDS = 600
SESSION_SECONDS = 60
# Asymmetric only. A provider's ID token is never accepted on a shared-secret
# algorithm, so the client secret cannot be used to forge one.
SIGNING_ALGORITHMS = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512")


class SignInRefused(Exception):
    """Why a single sign-on attempt ended, in words fit to show the person."""


# -- the provider ---------------------------------------------------------------


_discovery: dict[str, Any] = {"at": 0.0, "doc": None}
_jwks: dict[str, Any] = {"uri": None, "client": None}


def _fetch_json(url: str, data: dict[str, str] | None = None, headers: dict[str, str] | None = None) -> dict[str, Any]:
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, headers={"Accept": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as res:  # noqa: S310 - URL comes from configuration
            return json.loads(res.read())
    except urllib.error.HTTPError as exc:
        detail = exc.read()[:300].decode(errors="replace")
        logger.warning("OIDC provider answered %s for %s: %s", exc.code, url, detail)
        raise SignInRefused("the identity provider refused the request (" + str(exc.code) + ")") from exc
    except (urllib.error.URLError, TimeoutError, ValueError) as exc:
        logger.warning("OIDC provider unreachable at %s: %s", url, exc)
        raise SignInRefused("the identity provider could not be reached") from exc


def provider() -> dict[str, Any]:
    """The provider's discovery document, cached for an hour."""
    if _discovery["doc"] is None or time.time() - _discovery["at"] > 3600:
        url = settings.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration"
        doc = _fetch_json(url)
        # OIDC Discovery 4.3: the issuer in the document must be the one asked for.
        if doc.get("issuer", "").rstrip("/") != settings.oidc_issuer.rstrip("/"):
            raise SignInRefused("the identity provider's issuer does not match OIDC_ISSUER")
        _discovery.update(at=time.time(), doc=doc)
    return _discovery["doc"]


def _signing_key(id_token: str) -> Any:
    uri = provider()["jwks_uri"]
    if _jwks["uri"] != uri:
        _jwks.update(uri=uri, client=jwt.PyJWKClient(uri, cache_keys=True, lifespan=3600, timeout=10))
    try:
        return _jwks["client"].get_signing_key_from_jwt(id_token).key
    except jwt.PyJWKClientError as exc:
        raise SignInRefused("the identity provider's signing key could not be found") from exc


def redirect_uri() -> str:
    return settings.public_url.rstrip("/") + "/api/auth/oidc/callback"


# -- the browser's half of the flow ---------------------------------------------


def _seal(claims: dict[str, Any], seconds: int) -> str:
    now = int(time.time())
    return jwt.encode({**claims, "iat": now, "exp": now + seconds}, settings.jwt_secret, algorithm="HS256")


def _unseal(value: str | None, purpose: str) -> dict[str, Any]:
    if not value:
        raise SignInRefused("the sign-in took too long or was started in another browser; try again")
    try:
        claims = jwt.decode(value, settings.jwt_secret, algorithms=["HS256"], options={"require": ["exp"]})
    except jwt.InvalidTokenError as exc:
        raise SignInRefused("the sign-in took too long; try again") from exc
    if claims.get("purpose") != purpose:
        raise SignInRefused("the sign-in could not be verified; try again")
    return claims


def _cookie_args(max_age: int, path: str) -> dict[str, Any]:
    return {
        "max_age": max_age,
        "path": path,
        "httponly": True,
        "samesite": "lax",
        "secure": settings.public_url.startswith("https://"),
    }


def _back_to_sign_in(error: str | None = None) -> RedirectResponse:
    # The interface routes on the fragment, so the sign-in page is /#/login.
    where = "/#/login?sso=" + ("1" if error is None else "error&message=" + urllib.parse.quote(error))
    response = RedirectResponse(where, status_code=302)
    response.delete_cookie(FLOW_COOKIE, path=COOKIE_PATH)
    return response


@router.get("/auth/oidc/start", dependencies=[authz.public("starting single sign-on is how a caller becomes known")])
def start() -> RedirectResponse:
    if not settings.oidc_enabled:
        return _back_to_sign_in("single sign-on is not configured")
    try:
        endpoint = provider()["authorization_endpoint"]
    except (SignInRefused, KeyError) as exc:
        return _back_to_sign_in(str(exc) if isinstance(exc, SignInRefused) else "the identity provider has no authorisation endpoint")
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    query = urllib.parse.urlencode({
        "response_type": "code",
        "client_id": settings.oidc_client_id,
        "redirect_uri": redirect_uri(),
        "scope": settings.oidc_scopes,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    response = RedirectResponse(endpoint + ("&" if "?" in endpoint else "?") + query, status_code=302)
    response.set_cookie(
        FLOW_COOKIE,
        _seal({"purpose": "oidc-flow", "state": state, "nonce": nonce, "verifier": verifier}, FLOW_SECONDS),
        **_cookie_args(FLOW_SECONDS, COOKIE_PATH),
    )
    return response


@router.get("/auth/oidc/callback", dependencies=[authz.public("the identity provider returns here to finish signing in")])
def callback(request: Request, session: DbSession) -> RedirectResponse:
    params = request.query_params
    try:
        if not settings.oidc_enabled:
            raise SignInRefused("single sign-on is not configured")
        flow = _unseal(request.cookies.get(FLOW_COOKIE), "oidc-flow")
        if not hmac.compare_digest(str(params.get("state", "")), str(flow["state"])):
            raise SignInRefused("the sign-in could not be verified; try again")
        if params.get("error"):
            raise SignInRefused("the identity provider said: " + str(params.get("error_description") or params["error"])[:200])
        code = params.get("code")
        if not code:
            raise SignInRefused("the identity provider sent no authorisation code")
        claims = _exchange(code, flow)
        user = _account_for(session, claims)
    except SignInRefused as exc:
        return _back_to_sign_in(str(exc))
    session.commit()
    response = _back_to_sign_in()
    response.set_cookie(
        SESSION_COOKIE,
        _seal({"purpose": "oidc-session", "token": create_token(user.id, user.email, list(user.role_names))},
              SESSION_SECONDS),
        **_cookie_args(SESSION_SECONDS, COOKIE_PATH + "/session"),
    )
    return response


@router.post("/auth/oidc/session", dependencies=[authz.public("collecting the session single sign-on has just created")])
def collect_session(request: Request, session: DbSession) -> JSONResponse:
    """Hands the browser the session the callback made, once."""
    try:
        sealed = _unseal(request.cookies.get(SESSION_COOKIE), "oidc-session")
    except SignInRefused as exc:
        raise NotAuthenticated("no single sign-on session to collect") from exc
    from app.modules.identity.router import _user_dict

    claims = decode_token(sealed["token"])
    user = session.get(User, claims.get("sub"))
    if user is None or not user.is_active:
        raise NotAuthenticated("user not found or deactivated")
    response = JSONResponse(jsonable_encoder({"token": sealed["token"], "user": _user_dict(user)}))
    response.delete_cookie(SESSION_COOKIE, path=COOKIE_PATH + "/session")
    return response


# -- the server's half ----------------------------------------------------------


def _exchange(code: str, flow: dict[str, Any]) -> dict[str, Any]:
    """Trade the code for an ID token and verify it. Returns the token's claims."""
    doc = provider()
    form = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": redirect_uri(),
        "code_verifier": flow["verifier"],
    }
    headers: dict[str, str] = {}
    methods = doc.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
    if "client_secret_basic" in methods:
        pair = urllib.parse.quote(settings.oidc_client_id, safe="") + ":" + urllib.parse.quote(settings.oidc_client_secret, safe="")
        headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode()
    else:
        form.update(client_id=settings.oidc_client_id, client_secret=settings.oidc_client_secret)
    tokens = _fetch_json(doc["token_endpoint"], form, headers)
    id_token = tokens.get("id_token")
    if not id_token:
        raise SignInRefused("the identity provider returned no ID token; is the openid scope allowed?")
    offered = doc.get("id_token_signing_alg_values_supported") or ["RS256"]
    algorithms = [a for a in offered if a in SIGNING_ALGORITHMS] or ["RS256"]
    try:
        claims = jwt.decode(
            id_token,
            _signing_key(id_token),
            algorithms=algorithms,
            audience=settings.oidc_client_id,
            issuer=doc["issuer"],
            leeway=60,
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
    except jwt.InvalidTokenError as exc:
        raise SignInRefused("the identity provider's token did not verify: " + str(exc)) from exc
    if not hmac.compare_digest(str(claims.get("nonce", "")), str(flow["nonce"])):
        raise SignInRefused("the identity provider's token was not issued for this sign-in")
    return claims


def email_from(claims: dict[str, Any]) -> str:
    """The person's email. Entra ID often sends no `email` claim, so the
    configured claim is tried first, then the usual alternatives."""
    if claims.get("email_verified") is False:
        raise SignInRefused("the identity provider has not verified this email address")
    for name in dict.fromkeys((settings.oidc_email_claim, "email", "preferred_username", "upn")):
        value = claims.get(name)
        if isinstance(value, str) and "@" in value:
            return value.strip().lower()
    raise SignInRefused("the identity provider sent no email address; set OIDC_EMAIL_CLAIM")


def _account_for(session: Any, claims: dict[str, Any]) -> User:
    email = email_from(claims)
    user = session.execute(select(User).where(func.lower(User.email) == email)).scalar_one_or_none()
    if user is not None:
        if not user.is_active:
            raise SignInRefused("this account is deactivated")
        return user
    domain = email.rsplit("@", 1)[1]
    if domain not in settings.oidc_allowed_domain_list:
        raise SignInRefused(
            "there is no account for " + email + ". Ask an administrator to add you under Users and roles."
        )
    # A first sign-in from an allowed domain: a read-only account, which an
    # administrator then gives roles to. Nobody grants themselves anything.
    name = str(claims.get("name") or "").strip() or email.split("@", 1)[0]
    roles = ["Auditor"] if "Auditor" in governance.roles else []
    user = User(
        email=email,
        full_name=name[:200] if len(name) >= 2 else email,
        # No password signs in to this account: it is a random one nobody holds.
        password_hash=hash_password(secrets.token_urlsafe(32)),
        seniority=governance.seniority_ladder[0],
    )
    session.add(user)
    session.flush()
    for role in roles:
        session.add(UserRole(user_id=user.id, role=role))
    AuditTrail.record(session, actor_id=user.id, entity_type="user", entity_id=user.id,
                      action="USER_CREATED",
                      changed_fields={"email": email, "roles": roles, "via": "single sign-on",
                                      "rule": "USR-11", "domain": domain})
    session.flush()
    session.refresh(user)
    return user


def sign_in_methods() -> dict[str, Any]:
    """What the sign-in page offers. Public, and says nothing about the provider
    beyond the name an administrator chose to show."""
    return {
        "password": settings.password_sign_in,
        "sso": {"name": settings.oidc_name} if settings.oidc_enabled else None,
    }
