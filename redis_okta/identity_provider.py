import asyncio
import base64
import hashlib
import threading
import time
import uuid
from collections.abc import Awaitable, Callable, Coroutine, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from http.client import HTTPException
from typing import Any, TypeVar
from urllib.parse import urlencode

import jwt
from okta_client.authfoundation import (
    ClientIdAuthorization,
    DefaultNetworkInterface,
    HTTPRequest,
    OAuth2Client,
    OAuth2ClientConfiguration,
    OAuth2Error,
    PKCEData,
    RawResponse,
    Token,
    generate_pkce,
)
from okta_client.oauth2auth import AuthorizationCodeContext, AuthorizationCodeFlow
from redis.auth.err import RequestTokenErr
from redis.auth.idp import IdentityProviderInterface
from redis.auth.token import SimpleToken, TokenInterface

T = TypeVar("T")

# `offline_access` makes Okta return a refresh token, which is needed to renew the
# access token.
REQUIRED_SCOPES = ("openid", "offline_access")


@dataclass(frozen=True)
class PKCECodes:
    """The PKCE codes for a single sign-in."""

    verifier: str
    challenge: str
    challenge_method: str = "S256"


class OktaIdentityProvider(IdentityProviderInterface):
    """
    Identity provider that obtains access tokens from Okta using the Okta Client
    SDK.

    Tokens are requested with the most recent refresh token returned by Okta. If
    there is no refresh token yet, the first token is obtained through ``sign_in``.
    """

    def __init__(
        self,
        configuration: OAuth2ClientConfiguration,
        refresh_token: str | None = None,
        scopes: Sequence[str] | None = None,
        sign_in: Callable[[OAuth2Client], Awaitable[Token]] | None = None,
        on_refresh_token_change: Callable[[str], None] | None = None,
    ):
        """
        Initialize a new OktaIdentityProvider.

        Args:
            configuration: Configuration for the Okta SDK client.
            refresh_token: A previously issued refresh token.
            scopes: Scopes to request with the refresh token. Defaults to the
                scopes granted to the refresh token.
            sign_in: Coroutine function that obtains the first token from Okta.
                It receives the Okta SDK client and is only called when there is
                no refresh token.
            on_refresh_token_change: Called with the new refresh token when Okta
                replaces the current one.
        """
        if refresh_token is None and sign_in is None:
            raise ValueError("A refresh token or a sign-in is required")
        self._configuration = configuration
        self._refresh_token = refresh_token
        self._scopes = scopes
        self._sign_in = sign_in
        self._on_refresh_token_change = on_refresh_token_change
        self._lock = threading.Lock()

    def request_token(self, force_refresh=False) -> TokenInterface:
        """
        Request a token from Okta.

        Every call requests a new token, so ``force_refresh`` has no effect.

        Raises:
            RequestTokenErr: The request could not be sent, or Okta reported that
                it is temporarily unavailable. The request can be retried.
            OAuth2Error: Okta rejected the request.
        """
        # One request at a time: a rotated refresh token can be used only once
        with self._lock:
            try:
                okta_token = _run(self._request_token())
            except (OSError, HTTPException) as e:
                raise RequestTokenErr(e) from e

            refresh_token = okta_token.refresh_token
            # Okta returns the same refresh token when rotation is disabled
            if refresh_token and refresh_token != self._refresh_token:
                self._refresh_token = refresh_token
                if self._on_refresh_token_change is not None:
                    self._on_refresh_token_change(refresh_token)

            return _to_token(okta_token)

    async def _request_token(self) -> Token:
        client = _create_client(self._configuration)
        if self._refresh_token is not None:
            return await OAuth2Client.from_refresh_token(
                self._refresh_token, scope=self._scopes, client=client
            )

        token = await self._sign_in(client)
        if not token.refresh_token:
            # Without this check the sign-in would succeed and the first renewal
            # would fail
            raise OAuth2Error(
                error="missing_refresh_token",
                error_description="Okta returned no refresh token, so the access "
                "token cannot be renewed. Enable the Refresh Token grant on the Okta "
                "application and allow the offline_access scope.",
            )
        return token


class _Network:
    """
    Network layer for the Okta SDK that raises ``RequestTokenErr`` for responses
    that are worth retrying: HTTP 429 (rate limited) and 5xx (server error).

    The SDK's own errors (as of 0.3) include the HTTP status for only some of these
    responses, and a non-JSON response surfaces as a parsing error. At this level
    the status is always available.
    """

    def __init__(self):
        # Use the network the application configured for the SDK, for example a proxy
        self._network = OAuth2Client.get_default_network() or DefaultNetworkInterface()

    def send(self, request: HTTPRequest) -> RawResponse:
        response = self._network.send(request)
        if response.status_code == 429 or response.status_code >= 500:
            raise RequestTokenErr(f"Okta answered with HTTP {response.status_code}")
        return response


def _create_configuration(
    issuer: str,
    client_id: str,
    timeout: float | None,
    redirect_uri: str | None = None,
    scopes: Sequence[str] | None = None,
) -> OAuth2ClientConfiguration:
    return OAuth2ClientConfiguration(
        issuer=issuer,
        client_authorization=ClientIdAuthorization(id=client_id),
        redirect_uri=redirect_uri,
        scope=list(scopes) if scopes is not None else None,
        timeout=timeout,
    )


def _create_client(configuration: OAuth2ClientConfiguration) -> OAuth2Client:
    """
    Create an Okta SDK client for a single request.

    The client is not reused between requests: it holds asyncio locks, which are
    bound to one event loop, and each request runs on its own event loop (see
    ``_run``).
    """
    return OAuth2Client(configuration, network=_Network())


def _run(coroutine: Coroutine[Any, Any, T]) -> T:
    """
    Run an Okta SDK coroutine and wait for its result.

    The Okta SDK's functions are coroutines, but an identity provider is called
    synchronously. The coroutine runs on its own event loop in a separate thread,
    because the calling thread may already be running an event loop: either the
    asyncio client's, or the one the token manager uses to schedule renewals.
    """
    with ThreadPoolExecutor(max_workers=1, thread_name_prefix="redis-okta") as executor:
        return executor.submit(asyncio.run, coroutine).result()


def _to_token(okta_token: Token) -> TokenInterface:
    received_at_ms = time.time() * 1000
    return SimpleToken(
        okta_token.access_token,
        # Use the lifetime Okta returned, counted from now. The `exp` claim is not
        # used because it is based on Okta's clock, which may differ from the local
        # clock.
        received_at_ms + okta_token.expires_in * 1000,
        received_at_ms,
        # The claims are read without verifying the token; Redis verifies it.
        jwt.decode(okta_token.access_token, options={"verify_signature": False}),
    )


def _get_pkce_codes() -> PKCECodes:
    pkce = generate_pkce()
    return PKCECodes(
        pkce.code_verifier, pkce.code_challenge, pkce.code_challenge_method
    )


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _nonce_of(challenge: str) -> str:
    """
    Return the nonce for a sign-in. Okta copies it into the ID token, where the SDK
    validates it.

    The nonce is derived from the PKCE challenge, so it can be recomputed from the
    verifier when the code is exchanged and does not need to be stored.
    """
    return _base64url(hashlib.sha256(f"nonce:{challenge}".encode("ascii")).digest())


async def _get_auth_code_url(
    configuration: OAuth2ClientConfiguration, pkce_codes: PKCECodes
) -> str:
    """Return the URL of Okta's sign-in page for a sign-in with the given PKCE codes."""
    flow = AuthorizationCodeFlow(_create_client(configuration))
    # Only the challenge goes into the URL. The SDK generates the `state`, which is
    # not checked when the browser returns: PKCE already binds the code to this
    # sign-in.
    return await flow.start(
        context=AuthorizationCodeContext(
            pkce=PKCEData(
                pkce_codes.verifier, pkce_codes.challenge, pkce_codes.challenge_method
            ),
            nonce=_nonce_of(pkce_codes.challenge),
            # Okta advertises pushed authorization requests, and the SDK would
            # then send the challenge to Okta and return a URL that only refers
            # to it
            pushed_authorization_request_enabled=False,
        )
    )


async def _exchange_code(client: OAuth2Client, code: str, verifier: str) -> Token:
    """Exchange the authorization code from a sign-in for tokens."""
    challenge = _base64url(hashlib.sha256(verifier.encode("ascii")).digest())
    state = str(uuid.uuid4())
    redirect_uri = client.configuration.redirect_uri

    # The SDK exchanges a code with `resume()`, which reads the PKCE codes and the
    # nonce from the context that `start()` stored on the same flow object. The
    # sign-in may have started in another process, so `start()` is called here with
    # that sign-in's values. It sends no request: the URL it returns is discarded
    # and pushed authorization requests are disabled.
    flow = AuthorizationCodeFlow(client)
    await flow.start(
        context=AuthorizationCodeContext(
            pkce=PKCEData(verifier, challenge),
            nonce=_nonce_of(challenge),
            state=state,
            pushed_authorization_request_enabled=False,
        )
    )
    separator = "&" if "?" in redirect_uri else "?"
    return await flow.resume(
        redirect_uri + separator + urlencode({"code": code, "state": state})
    )
