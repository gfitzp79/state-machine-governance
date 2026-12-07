"""Authentication and request-scoped identity.

Local password auth with JWT bearer tokens. The token says who is calling and
nothing more: roles, active status and the time the password last changed are
read from the database on every request, so a role change, a deactivation or a
password reset takes effect on the next call rather than when the token expires.

In a deployment with an OIDC provider, swap `authenticate` for token validation
against the provider and map group claims onto the same role list. Nothing else
in the codebase changes.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Annotated, Any

from fastapi import Depends, Header
import jwt
from jwt import InvalidTokenError
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.db import get_session
from app.core.errors import NotAuthenticated

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(plain: str) -> str:
    return pwd_context.hash(plain)


def verify_password(plain: str, hashed: str) -> bool:
    try:
        return pwd_context.verify(plain, hashed)
    except Exception:
        return False


def create_token(user_id: str, email: str, roles: list[str]) -> str:
    expires = datetime.now(timezone.utc) + timedelta(minutes=settings.jwt_ttl_minutes)
    payload: dict[str, Any] = {
        "sub": user_id,
        "email": email,
        "roles": roles,
        "exp": expires,
        "iat": datetime.now(timezone.utc),
    }
    return jwt.encode(payload, settings.jwt_secret, algorithm=settings.jwt_algorithm)


def decode_token(token: str) -> dict[str, Any]:
    """Decode and verify. The algorithm allow-list is a single pinned value, so
    the `alg` header in the token is never trusted: neither `alg: none` nor
    RS256-to-HS256 confusion is reachable."""
    try:
        return jwt.decode(
            token,
            settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["exp", "sub"]},
        )
    except InvalidTokenError as exc:
        raise NotAuthenticated("invalid or expired token") from exc


def get_current_user(
    session: Annotated[Session, Depends(get_session)],
    authorization: Annotated[str | None, Header()] = None,
):
    from app.modules.identity.models import User

    if not authorization or not authorization.lower().startswith("bearer "):
        raise NotAuthenticated("authentication required")
    claims = decode_token(authorization.split(" ", 1)[1])
    user = session.get(User, claims.get("sub"))
    if user is None or not user.is_active:
        raise NotAuthenticated("user not found or deactivated")
    # USR-8: a token from before the last password change is no longer a
    # session. A reset used to leave every existing token valid for up to
    # twelve hours, including one held by whoever the reset was meant to stop.
    changed = user.credentials_changed_at
    if changed is not None and int(claims.get("iat") or 0) < int(changed.timestamp()):
        raise NotAuthenticated("the password changed after this session began; sign in again")
    return user


def stamp_credentials_changed(user: Any) -> None:
    """Record a password change, to the whole second, so a token issued in the
    same second by the sign-in that follows is still accepted."""
    user.credentials_changed_at = datetime.now(timezone.utc).replace(microsecond=0)


# Verified when the email is unknown, so an unknown account takes as long to
# refuse as a wrong password does and the timing does not reveal which it was.
_DUMMY_HASH = pwd_context.hash("no account has this password")


def verify_password_or_dummy(plain: str, hashed: str | None) -> bool:
    if hashed is None:
        pwd_context.verify(plain, _DUMMY_HASH)
        return False
    return verify_password(plain, hashed)


CurrentUser = Annotated[Any, Depends(get_current_user)]
DbSession = Annotated[Session, Depends(get_session)]
