import base64
import hashlib
import json
import time
from urllib.parse import parse_qsl, urlsplit

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from okta_client.authfoundation import HTTPRequest, OAuth2Client, RawResponse
from redis.auth.token_manager import RetryPolicy, TokenManagerConfig

ISSUER = "https://okta.test/oauth2/default"
CLIENT_ID = "client-id"
REDIRECT_URI = "http://localhost:3000/redirect"
SUB = "user@example.com"
REFRESH_TOKEN = "refresh-token-0"

# Two retries, 10 ms apart
TOKEN_MANAGER_CONFIG = TokenManagerConfig(0.7, 0, 100, RetryPolicy(2, 10))

INVALID_GRANT = (400, {"error": "invalid_grant", "error_description": "refused"})


class FakeOkta:
    """
    Stands in for an Okta authorization server. It replaces the Okta SDK's network
    layer, so the SDK itself runs in the tests.
    """

    def __init__(self, key: rsa.RSAPrivateKey):
        self._key = key
        self._sign_ins: dict[str, dict[str, str]] = {}
        self._issued = 0
        # The forms of the token requests, in the order they arrived
        self.token_requests: list[dict[str, str]] = []
        # The access tokens that were issued, in the order they were issued
        self.access_tokens: list[str] = []
        # Answers to the next token requests, before any token is issued: a
        # (status, body) pair, or an exception that the network raises
        self.token_failures: list[tuple[int, dict | str] | Exception] = []
        # The number of pushed authorization requests (PAR) that arrived
        self.pushed_authorization_requests = 0
        self.refresh_token: str | None = REFRESH_TOKEN
        self.rotate_refresh_tokens = False
        self.expires_in = 3600

    def sign_in(self, auth_code_url: str) -> str:
        """
        Simulate a user signing in at the sign-in page URL in a browser, and return
        the authorization code that Okta redirects the browser back with.
        """
        url = urlsplit(auth_code_url)
        assert f"{url.scheme}://{url.netloc}{url.path}" == f"{ISSUER}/v1/authorize"
        code = f"code-{len(self._sign_ins)}"
        self._sign_ins[code] = dict(parse_qsl(url.query))
        return code

    def send(self, request: HTTPRequest) -> RawResponse:
        path = urlsplit(request.url).path
        if path.endswith("/.well-known/openid-configuration"):
            return _reply(
                200,
                {
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/v1/authorize",
                    "token_endpoint": f"{ISSUER}/v1/token",
                    "jwks_uri": f"{ISSUER}/v1/keys",
                    # Okta advertises this endpoint
                    "pushed_authorization_request_endpoint": f"{ISSUER}/v1/par",
                    "grant_types_supported": ["authorization_code", "refresh_token"],
                },
            )
        if path.endswith("/v1/keys"):
            jwk = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self._key.public_key()))
            return _reply(200, {"keys": [{**jwk, "kid": "key-1", "alg": "RS256"}]})
        if path.endswith("/v1/token"):
            return self._token(dict(parse_qsl(request.body.decode())))
        if path.endswith("/v1/par"):
            self.pushed_authorization_requests += 1
            return _reply(
                201, {"request_uri": "urn:okta:pushed-request", "expires_in": 60}
            )
        return _reply(404, {})

    def _token(self, form: dict[str, str]) -> RawResponse:
        self.token_requests.append(form)
        if self.token_failures:
            failure = self.token_failures.pop(0)
            if isinstance(failure, Exception):
                raise failure
            return _reply(*failure)
        if form["client_id"] != CLIENT_ID:
            return _reply(401, {"error": "invalid_client"})

        nonce = None
        if form["grant_type"] == "authorization_code":
            sign_in = self._sign_ins.pop(form["code"], None)
            if sign_in is None or sign_in["redirect_uri"] != form["redirect_uri"]:
                return _reply(*INVALID_GRANT)
            challenge = hashlib.sha256(form["code_verifier"].encode()).digest()
            if _base64url(challenge) != sign_in["code_challenge"]:
                return _reply(*INVALID_GRANT)
            nonce = sign_in["nonce"]
            scope = sign_in["scope"]
        elif form["grant_type"] == "refresh_token":
            if form["refresh_token"] != self.refresh_token:
                return _reply(*INVALID_GRANT)
            scope = form.get("scope", "openid offline_access")
            if self.rotate_refresh_tokens:
                self.refresh_token = f"refresh-token-{self._issued + 1}"
        else:
            return _reply(400, {"error": "unsupported_grant_type"})

        self._issued += 1
        now = int(time.time())
        claims = {"iss": ISSUER, "sub": SUB, "iat": now, "exp": now + 3600}
        self.access_tokens.append(
            self._jwt({**claims, "aud": "api://default", "jti": str(self._issued)})
        )
        body = {
            "token_type": "Bearer",
            "expires_in": self.expires_in,
            "scope": scope,
            "access_token": self.access_tokens[-1],
            "id_token": self._jwt({**claims, "aud": CLIENT_ID, "nonce": nonce}),
        }
        if self.refresh_token is not None:
            body["refresh_token"] = self.refresh_token
        return _reply(200, body)

    def _jwt(self, claims: dict) -> str:
        claims = {name: value for name, value in claims.items() if value is not None}
        return jwt.encode(claims, self._key, "RS256", headers={"kid": "key-1"})


def _reply(status: int, body: dict | str) -> RawResponse:
    if isinstance(body, dict):
        body = json.dumps(body)
    return RawResponse(status, {"Content-Type": "application/json"}, body.encode())


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


@pytest.fixture(scope="session")
def signing_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture
def okta(signing_key):
    okta = FakeOkta(signing_key)
    OAuth2Client.set_default_network(okta)
    yield okta
    OAuth2Client.set_default_network(None)


@pytest.fixture
def managed():
    """Returns the credential provider it is given, and stops it after the test."""
    providers = []

    def manage(provider):
        providers.append(provider)
        return provider

    yield manage
    for provider in providers:
        provider.stop()
