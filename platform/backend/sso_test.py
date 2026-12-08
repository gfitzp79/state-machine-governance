"""Single sign-on, end to end, against a stand-in identity provider (USR-11).

Runs inside the api container, with the API started for single sign-on:

    OIDC_ISSUER=http://127.0.0.1:9123 OIDC_CLIENT_ID=smg-test OIDC_CLIENT_SECRET=<anything> \\
    OIDC_ALLOWED_DOMAINS=partner.test PASSWORD_SIGN_IN=false PUBLIC_URL=http://localhost:8000 \\
    docker compose up -d --wait api
    docker compose exec -T -e OIDC_CLIENT_SECRET=<same> api python sso_test.py

The provider is a few dozen lines of standard library on 127.0.0.1:9123,
in this process, so the API reaches it from the same container. It signs ID
tokens with a key made at start-up, and can be told to misbehave in each of the
ways a real one could be made to: a wrong nonce, a foreign key, another
audience, an unverified email, a token signed with the client secret.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

API = "http://localhost:8000"
ISSUER = "http://127.0.0.1:9123"
CLIENT_ID = os.environ.get("OIDC_CLIENT_ID", "smg-test")
CLIENT_SECRET = os.environ["OIDC_CLIENT_SECRET"]

PASSED: list[str] = []
FAILED: list[str] = []


def check(name: str, condition: bool, detail: object = "") -> None:
    (PASSED if condition else FAILED).append(name)
    print(("  PASS  " if condition else "  FAIL  ") + name + ("" if condition or not detail else "  ->  " + str(detail)))


def section(title: str) -> None:
    print("\n" + title + "\n" + "-" * len(title))


# -- the stand-in provider ------------------------------------------------------

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
FOREIGN_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KID = "test-key-1"


class Provider:
    """What the next sign-in will look like, and what the provider was sent."""

    email = "analyst@example.com"
    claims: dict = {}
    misbehave: str | None = None
    codes: dict[str, dict] = {}
    token_requests: list[dict] = []


def _id_token(grant: dict) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER, "sub": "idp-" + Provider.email, "aud": CLIENT_ID, "iat": now, "exp": now + 300,
        "nonce": grant["nonce"], "email": Provider.email, "email_verified": True, "name": "Person From Provider",
        **Provider.claims,
    }
    bad = Provider.misbehave
    if bad == "nonce":
        claims["nonce"] = "not-the-one-sent"
    if bad == "audience":
        claims["aud"] = "some-other-app"
    if bad == "unverified":
        claims["email_verified"] = False
    if bad == "expired":
        claims["iat"], claims["exp"] = now - 3600, now - 1800
    if bad == "client-secret":
        # The classic confusion: sign with the shared secret, claim HS256.
        return jwt.encode(claims, CLIENT_SECRET, algorithm="HS256", headers={"kid": KID})
    key = FOREIGN_KEY if bad == "foreign-key" else KEY
    return jwt.encode(claims, key, algorithm="RS256", headers={"kid": KID})


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # quiet
        pass

    def _json(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(url.query))
        if url.path == "/.well-known/openid-configuration":
            return self._json(200, {
                "issuer": ISSUER,
                "authorization_endpoint": ISSUER + "/authorize",
                "token_endpoint": ISSUER + "/token",
                "jwks_uri": ISSUER + "/jwks",
                "id_token_signing_alg_values_supported": ["RS256"],
                "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            })
        if url.path == "/jwks":
            public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
            return self._json(200, {"keys": [{**public, "kid": KID, "use": "sig", "alg": "RS256"}]})
        if url.path == "/authorize":
            # Signs everyone straight in, as whoever Provider.email says.
            code = secrets.token_urlsafe(16)
            Provider.codes[code] = q
            back = q["redirect_uri"] + "?" + urllib.parse.urlencode({"code": code, "state": q["state"]})
            self.send_response(302)
            self.send_header("Location", back)
            self.end_headers()
            return None
        return self._json(404, {})

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = dict(urllib.parse.parse_qsl(self.rfile.read(length).decode()))
        Provider.token_requests.append({"form": form, "auth": self.headers.get("Authorization")})
        expected = "Basic " + base64.b64encode((CLIENT_ID + ":" + CLIENT_SECRET).encode()).decode()
        if self.headers.get("Authorization") != expected:
            return self._json(401, {"error": "invalid_client"})
        grant = Provider.codes.pop(form.get("code", ""), None)
        if grant is None or form.get("redirect_uri") != grant["redirect_uri"]:
            return self._json(400, {"error": "invalid_grant"})
        challenge = base64.urlsafe_b64encode(hashlib.sha256(form.get("code_verifier", "").encode()).digest()).rstrip(b"=").decode()
        if challenge != grant.get("code_challenge"):
            return self._json(400, {"error": "invalid_grant", "error_description": "PKCE verifier mismatch"})
        return self._json(200, {"access_token": "unused", "token_type": "Bearer", "id_token": _id_token(grant)})


# -- a browser, by hand ----------------------------------------------------------


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


OPENER = urllib.request.build_opener(NoRedirect)


class Browser:
    """Follows redirects and keeps cookies by path, the way a browser does,
    with nothing hidden: each hop is visible to the test."""

    def __init__(self) -> None:
        self.cookies: dict[str, tuple[str, str]] = {}  # name -> (value, path)

    def request(self, method: str, url: str, body: dict | None = None, headers: dict | None = None):
        path = urllib.parse.urlparse(url).path
        jar = "; ".join(n + "=" + v for n, (v, p) in self.cookies.items() if path.startswith(p) and url.startswith(API))
        req = urllib.request.Request(url, method=method, data=json.dumps(body).encode() if body is not None else None)
        if body is not None:
            req.add_header("Content-Type", "application/json")
        if jar:
            req.add_header("Cookie", jar)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            res = OPENER.open(req, timeout=15)
        except urllib.error.HTTPError as exc:
            res = exc
        for raw in res.headers.get_all("Set-Cookie") or []:
            parts = [p.strip() for p in raw.split(";")]
            name, value = parts[0].split("=", 1)
            attrs = {p.split("=", 1)[0].lower(): (p.split("=", 1)[1] if "=" in p else True) for p in parts[1:]}
            if value in ("", '""') or attrs.get("max-age") == "0":
                self.cookies.pop(name, None)
            else:
                self.cookies[name] = (value, attrs.get("path", "/"))
        return res.status, res.headers, res.read()

    def sign_in(self, tamper=None):
        """Start at the API, go through the provider and come back. Returns where
        the browser ended up on the sign-in page, as its query parameters."""
        status, headers, _ = self.request("GET", API + "/api/auth/oidc/start")
        assert status == 302, status
        to_provider = headers["Location"]
        if tamper:
            to_provider = tamper(to_provider)
        status, headers, _ = self.request("GET", to_provider)
        back = headers["Location"]
        status, headers, _ = self.request("GET", back)
        assert status == 302, status
        landing = headers["Location"]
        return landing, dict(urllib.parse.parse_qsl(landing.split("?", 1)[1] if "?" in landing else ""))

    def collect(self):
        status, _, body = self.request("POST", API + "/api/auth/oidc/session", {})
        return status, json.loads(body or b"{}")


def api(method, path, token=None, body=None):
    req = urllib.request.Request(API + "/api" + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=15) as res:
            return res.status, json.loads(res.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


def signed_in_as(email: str, **kw) -> tuple[Browser, dict, int, dict]:
    Provider.email, Provider.claims, Provider.misbehave = email, kw.get("claims", {}), kw.get("misbehave")
    browser = Browser()
    _, landing = browser.sign_in(kw.get("tamper"))
    status, body = browser.collect() if landing.get("sso") == "1" else (None, {})
    return browser, landing, status, body


def main() -> int:
    server = ThreadingHTTPServer(("127.0.0.1", 9123), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    section("The sign-in page is told what to offer")
    _, config = api("GET", "/config")
    check("single sign-on is offered, under the configured name",
          (config.get("sign_in") or {}).get("sso") is not None, config.get("sign_in"))
    check("and password sign-in is reported as off", (config.get("sign_in") or {}).get("password") is False)
    status, body = api("POST", "/auth/login", body={"email": "admin@example.com", "password": "changeme123"})
    check("a correct password is refused while password sign-in is off",
          status == 403 and "turned off" in (body.get("message") or ""), (status, body.get("message")))

    section("A known person signs in through the provider")
    browser = Browser()
    Provider.email, Provider.claims, Provider.misbehave = "admin@example.com", {}, None
    status, headers, _ = browser.request("GET", API + "/api/auth/oidc/start")
    to_provider = urllib.parse.urlparse(headers.get("Location", ""))
    sent = dict(urllib.parse.parse_qsl(to_provider.query))
    check("the start sends the browser to the provider's authorisation endpoint",
          status == 302 and headers["Location"].startswith(ISSUER + "/authorize"), (status, headers.get("Location")))
    check("with PKCE (S256), a state and a nonce",
          sent.get("code_challenge_method") == "S256" and len(sent.get("state", "")) >= 32
          and len(sent.get("nonce", "")) >= 32, sent)
    check("asking to come back to PUBLIC_URL/api/auth/oidc/callback",
          sent.get("redirect_uri") == API + "/api/auth/oidc/callback", sent.get("redirect_uri"))
    flow_cookie = browser.cookies.get("smg_oidc")
    check("the flow's secrets ride in a cookie scoped to the sign-in paths",
          flow_cookie is not None and flow_cookie[1] == "/api/auth/oidc", flow_cookie)
    status, headers, _ = browser.request("GET", headers["Location"])
    status, headers, _ = browser.request("GET", headers["Location"])
    landing = headers.get("Location", "")
    check("the callback returns the browser to the sign-in page, with no token in the address",
          status == 302 and landing == "/#/login?sso=1", landing)
    check("the client authenticated to the provider with its secret, and sent the PKCE verifier",
          Provider.token_requests[-1]["auth"] and "code_verifier" in Provider.token_requests[-1]["form"])
    check("the session waits in an HttpOnly cookie for one path only",
          browser.cookies.get("smg_sso", ("", ""))[1] == "/api/auth/oidc/session", browser.cookies)
    status, body = browser.collect()
    token = body.get("token")
    check("the sign-in page collects it", status == 200 and token, (status, body))
    status, me = api("GET", "/auth/me", token)
    check("and it is a session for the matching account, with that account's roles",
          status == 200 and me.get("email") == "admin@example.com" and "Admin" in me.get("roles", []), me)
    status, _ = browser.collect()
    check("the session can be collected once only", status == 403, status)

    section("Who gets in, and who does not")
    _, landing, _, _ = signed_in_as("stranger@elsewhere.test")
    check("someone with no account, from a domain not allowed, is refused and told why",
          landing.get("sso") == "error" and "no account" in landing.get("message", ""), landing)
    _, landing, status, body = signed_in_as("New.Partner@Partner.test", claims={"name": "Nia Partner"})
    token = body.get("token")
    status, me = api("GET", "/auth/me", token)
    check("someone from an allowed domain gets an account on first sign-in",
          me.get("email") == "new.partner@partner.test" and me.get("full_name") == "Nia Partner", (landing, me))
    check("a read-only one: nobody grants themselves a role", me.get("roles") == ["Auditor"], me.get("roles"))
    _, admin_body = signed_in_as("admin@example.com")[2:]
    admin = admin_body.get("token")
    _, trail = api("GET", "/audit?entity_type=user&entity_id=" + me.get("id", ""), admin)
    created = [e for e in trail if e.get("action") == "USER_CREATED"] if isinstance(trail, list) else []
    check("its creation is audited, saying it came through single sign-on",
          created and (created[0].get("changed_fields") or {}).get("via") == "single sign-on", trail)
    _, landing, status, body = signed_in_as("new.partner@partner.test")
    check("the second sign-in finds the same account", status == 200 and body.get("user", {}).get("id") == me.get("id"))

    status, pre = api("POST", "/users", admin, {"email": "pre.added@example.com", "full_name": "Pre Added",
                                                "roles": ["Risk_Analyst"]})
    check("an administrator adds someone with no password, since single sign-on is how they will get in",
          status == 201, (status, pre))
    _, _, status, body = signed_in_as("PRE.ADDED@example.com")
    check("they sign in through the provider with the roles they were given, email matched case-insensitively",
          status == 200 and body.get("user", {}).get("roles") == ["Risk_Analyst"], body)
    status, _ = api("POST", "/users/" + pre.get("id", "") + "/deactivate", admin, {"reason": "left"})
    _, landing, _, _ = signed_in_as("pre.added@example.com")
    check("a deactivated account is refused at the provider's door too",
          status == 200 and landing.get("sso") == "error" and "deactivated" in landing.get("message", ""), landing)

    section("A provider's answer that is not for us is refused")
    for misbehave, what in (
        ("nonce", "a token issued for a different sign-in (nonce)"),
        ("audience", "a token issued to another application (audience)"),
        ("foreign-key", "a token signed with a key the provider never published"),
        ("expired", "an expired token"),
        ("client-secret", "a token signed with the client secret instead of the provider's key"),
        ("unverified", "an email the provider has not verified"),
    ):
        _, landing, _, _ = signed_in_as("admin@example.com", misbehave=misbehave)
        check(what + " is refused", landing.get("sso") == "error", landing)

    def swap_state(url):
        u = urllib.parse.urlparse(url)
        q = dict(urllib.parse.parse_qsl(u.query))
        q["state"] = secrets.token_urlsafe(32)
        return u._replace(query=urllib.parse.urlencode(q)).geturl()

    _, landing, _, _ = signed_in_as("admin@example.com", tamper=swap_state)
    check("a callback whose state is not the one this browser started is refused",
          landing.get("sso") == "error" and "verified" in landing.get("message", ""), landing)

    stray = Browser()
    status, headers, _ = stray.request("GET", API + "/api/auth/oidc/callback?code=x&state=y")
    check("a callback with no sign-in started in this browser is refused",
          "sso=error" in headers.get("Location", ""), headers.get("Location"))
    status, body = Browser().collect()
    check("there is no session to collect without a sign-in", status == 403 and body.get("code") == "not_authenticated",
          (status, body))

    server.shutdown()
    print("\n" + "=" * 62)
    print("passed: " + str(len(PASSED)) + "   failed: " + str(len(FAILED)))
    print("=" * 62)
    return 1 if FAILED else 0


if __name__ == "__main__":
    sys.exit(main())
