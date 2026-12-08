"""Runtime configuration. Every value is environment-driven so the same image
runs unchanged from a laptop docker-compose to a managed cloud deployment."""

import logging
from functools import lru_cache

from pydantic import model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger(__name__)

# Secrets that ship in this repository. None of them may protect a deployment
# that is not explicitly marked as development.
SHIPPED_SECRETS = frozenset(
    {"", "change-me-in-production", "dev-secret-change-me", "changeme", "secret"}
)


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    app_name: str = "State Machine Governance"
    # Production unless told otherwise. The default used to be development,
    # where the shipped secret and the demo Admin account only warn, so a
    # deployment that set nothing at all ran with forgeable tokens and a
    # published password. Development is now something you opt into.
    environment: str = "production"

    database_url: str = "postgresql+psycopg://grc:grc@db:5432/grc"

    jwt_secret: str = "change-me-in-production"
    jwt_algorithm: str = "HS256"
    jwt_ttl_minutes: int = 12 * 60

    cors_origins: str = "http://localhost:8080,http://localhost:5173"

    # Seeds a demo dataset on first boot. Never enable outside development.
    seed_demo_data: bool = True

    # The first Admin of an empty installation (USR-10). Without the demo data
    # there is no user at all, and creating one needs an Admin: read once, at
    # boot, only while the users table is empty.
    bootstrap_admin_email: str = ""
    bootstrap_admin_password: str = ""

    # USR-9: consecutive failed sign-ins before an account is locked, and for
    # how long. Zero failures disables the lock.
    login_max_failures: int = 5
    login_lock_minutes: int = 15

    # Where people reach the platform, as their browser sees it. Single sign-on
    # sends the identity provider back to PUBLIC_URL/api/auth/oidc/callback.
    public_url: str = "http://localhost:8080"

    # Single sign-on through any OpenID Connect provider (USR-11): Okta, Entra
    # ID, Google, Keycloak, ADFS. Off until OIDC_ISSUER is set.
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    # What the sign-in button says: "Sign in with <name>".
    oidc_name: str = "single sign-on"
    oidc_scopes: str = "openid email profile"
    # The ID token claim that carries the email address. Entra ID often has
    # none, in which case preferred_username or upn is used.
    oidc_email_claim: str = "email"
    # A first sign-in from one of these domains creates a read-only account.
    # Empty: only people an administrator has already added may sign in.
    oidc_allowed_domains: str = ""
    # Turn off to make single sign-on the only way in.
    password_sign_in: bool = True

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer.strip())

    @property
    def oidc_allowed_domain_list(self) -> list[str]:
        return [d.strip().lower().lstrip("@") for d in self.oidc_allowed_domains.split(",") if d.strip()]

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def is_development(self) -> bool:
        return self.environment.strip().lower() in ("development", "dev", "local")

    @model_validator(mode="after")
    def _refuse_shipped_defaults_outside_development(self) -> "Settings":
        """Refuse to start on a secret that is published in this repository.

        This platform's own argument is that a policy describes intent and a
        specification enforces it. Telling operators in the README to change the
        JWT secret is a policy. Refusing to boot without it is the enforcement,
        and the same reasoning that makes `governance.py` reject an invalid
        appetite model applies here: a deployment protected by a secret anyone
        can read from GitHub is a defect, not a configuration choice.

        Development is the one place the defaults are useful, so they warn there
        rather than fail.
        """
        problems: list[str] = []

        if self.jwt_secret.strip().lower() in SHIPPED_SECRETS:
            problems.append(
                "JWT_SECRET is still the value shipped in this repository. Anyone "
                "who can read the repo can forge a token for any role. Generate "
                "one with: openssl rand -hex 32"
            )
        if self.seed_demo_data:
            problems.append(
                "SEED_DEMO_DATA is true. The demo dataset ships a published "
                "password and an account holding the Admin role. Set it to false."
            )
        if "*" in self.cors_origin_list:
            problems.append(
                "CORS_ORIGINS contains a wildcard. Name the origins the UI is "
                "actually served from."
            )

        # Single sign-on settings that cannot work are refused in every
        # environment: there is no useful development version of a broken one.
        broken: list[str] = []
        if self.oidc_enabled:
            if not self.oidc_client_id.strip() or not self.oidc_client_secret.strip():
                broken.append("OIDC_ISSUER is set, so OIDC_CLIENT_ID and OIDC_CLIENT_SECRET are needed too.")
            if not self.oidc_issuer.startswith("https://") and not self.is_development:
                broken.append("OIDC_ISSUER must be an https:// address outside development.")
            if not self.public_url.startswith(("http://", "https://")):
                broken.append("PUBLIC_URL must be the address people open, e.g. https://grc.example.org")
        if not self.password_sign_in and not self.oidc_enabled:
            broken.append(
                "PASSWORD_SIGN_IN is false but single sign-on is not configured, so nobody could sign in. "
                "Set OIDC_ISSUER, or turn password sign-in back on."
            )
        if broken:
            raise ValueError("refusing to start:\n  - " + "\n  - ".join(broken))

        if not problems:
            return self

        if self.is_development:
            for problem in problems:
                logger.warning("insecure default in use (development): %s", problem)
            return self

        raise ValueError(
            "refusing to start in environment '"
            + self.environment
            + "' with insecure defaults:\n  - "
            + "\n  - ".join(problems)
            + "\n\nSet ENVIRONMENT=development to run with these locally."
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()


settings = get_settings()
