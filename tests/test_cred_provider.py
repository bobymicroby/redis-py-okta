import asyncio
import time
from urllib.parse import parse_qsl, urlsplit

import pytest
from okta_client.authfoundation import OAuth2Error
from redis.auth.err import RequestTokenErr

from redis_okta import (
    DEFAULT_MAX_ATTEMPTS,
    AuthorizationCodeWithPKCE,
    create_from_refresh_token,
)
from tests.conftest import (
    CLIENT_ID,
    INVALID_GRANT,
    ISSUER,
    REDIRECT_URI,
    REFRESH_TOKEN,
    SUB,
    TOKEN_MANAGER_CONFIG,
)

# Replies and network errors that say "try again later"
UNAVAILABLE = [
    pytest.param((429, {"errorCode": "E0000047"}), id="429"),
    pytest.param((503, {"error": "temporarily_unavailable"}), id="503"),
    pytest.param((502, "<html>Bad Gateway</html>"), id="502 that is not JSON"),
    pytest.param(ConnectionResetError("reset"), id="connection reset"),
    pytest.param(TimeoutError("timed out"), id="timeout"),
]


def from_refresh_token(**kwargs):
    kwargs.setdefault("token_manager_config", TOKEN_MANAGER_CONFIG)
    return create_from_refresh_token(ISSUER, CLIENT_ID, REFRESH_TOKEN, **kwargs)


def authorization_code_with_pkce(**kwargs):
    kwargs.setdefault("token_manager_config", TOKEN_MANAGER_CONFIG)
    return AuthorizationCodeWithPKCE(ISSUER, CLIENT_ID, REDIRECT_URI, **kwargs)


def wait_for(condition):
    deadline = time.monotonic() + 5
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.01)


class TestRefreshToken:
    def test_first_token_is_requested_with_the_refresh_token(self, okta, managed):
        provider = managed(from_refresh_token())

        assert provider.get_credentials() == (SUB, okta.access_tokens[0])
        assert okta.token_requests[0] == {
            "client_id": CLIENT_ID,
            "grant_type": "refresh_token",
            "refresh_token": REFRESH_TOKEN,
        }

    async def test_first_token_is_requested_from_a_running_event_loop(
        self, okta, managed
    ):
        provider = managed(from_refresh_token())

        assert await provider.get_credentials_async() == (SUB, okta.access_tokens[0])

    def test_scopes_are_requested(self, okta, managed):
        provider = managed(from_refresh_token(scopes=["openid", "offline_access"]))

        provider.get_credentials()

        assert okta.token_requests[0]["scope"] == "openid offline_access"

    def test_credentials_mapper_decides_the_credentials(self, okta, managed):
        provider = managed(
            from_refresh_token(credentials_mapper=lambda token: (token.get_value(),))
        )

        assert provider.get_credentials() == (okta.access_tokens[0],)

    def test_token_lives_as_long_as_okta_answered(self, okta, managed):
        # The `exp` claim of the access token is an hour away
        okta.expires_in = 120
        tokens = []
        provider = managed(
            from_refresh_token(
                credentials_mapper=lambda token: tokens.append(token) or ("token",)
            )
        )

        provider.get_credentials()

        lifetime_ms = tokens[0].get_expires_at_ms() - tokens[0].get_received_at_ms()
        assert lifetime_ms == 120_000

    def test_renewed_credentials_are_passed_to_the_callback(self, okta, managed):
        okta.expires_in = 0.2
        renewed = []
        provider = managed(from_refresh_token())
        provider.on_next(renewed.append)

        username, password = provider.get_credentials()
        wait_for(lambda: renewed)

        assert renewed[0][0] == SUB
        assert renewed[0][1] in okta.access_tokens
        assert renewed[0][1] != password

    async def test_renewed_credentials_are_passed_to_the_async_callback(
        self, okta, managed
    ):
        okta.expires_in = 0.2
        renewed = asyncio.Event()
        credentials = []

        async def on_next(renewed_credentials):
            credentials.append(renewed_credentials)
            renewed.set()

        provider = managed(from_refresh_token())
        provider.on_next(on_next)

        username, password = await provider.get_credentials_async()
        await asyncio.wait_for(renewed.wait(), 5)

        assert credentials[0][0] == SUB
        assert credentials[0][1] in okta.access_tokens
        assert credentials[0][1] != password

    def test_rotated_refresh_token_is_used_and_reported(self, okta, managed):
        okta.rotate_refresh_tokens = True
        changes = []
        provider = managed(from_refresh_token(on_refresh_token_change=changes.append))

        # One request for the credentials, one when the token manager starts
        provider.get_credentials()

        assert [request["refresh_token"] for request in okta.token_requests] == [
            REFRESH_TOKEN,
            "refresh-token-1",
        ]
        assert changes == ["refresh-token-1", "refresh-token-2"]

    def test_refresh_token_that_is_not_rotated_is_not_reported(self, okta, managed):
        changes = []
        provider = managed(from_refresh_token(on_refresh_token_change=changes.append))

        provider.get_credentials()

        assert changes == []

    def test_refused_request_is_not_repeated(self, okta, managed):
        okta.token_failures = [INVALID_GRANT]
        provider = managed(from_refresh_token())

        with pytest.raises(OAuth2Error, match="invalid_grant"):
            provider.get_credentials()

        assert len(okta.token_requests) == 1

    @pytest.mark.parametrize("failure", UNAVAILABLE)
    def test_request_is_repeated_when_okta_is_not_available(
        self, okta, managed, failure
    ):
        okta.token_failures = [failure, failure]
        provider = managed(from_refresh_token())

        assert provider.get_credentials() == (SUB, okta.access_tokens[0])
        # Two failed requests, the one for the credentials, and one when the token
        # manager starts
        assert len(okta.token_requests) == 4

    @pytest.mark.parametrize("failure", UNAVAILABLE)
    def test_request_fails_when_okta_stays_unavailable(self, okta, managed, failure):
        okta.token_failures = [failure, failure, failure]
        provider = managed(from_refresh_token())

        with pytest.raises(RequestTokenErr):
            provider.get_credentials()

        assert len(okta.token_requests) == 3


class TestDefaultTokenManagerConfig:
    def test_every_provider_has_its_own_config(self, managed):
        first = managed(create_from_refresh_token(ISSUER, CLIENT_ID, REFRESH_TOKEN))
        second = managed(create_from_refresh_token(ISSUER, CLIENT_ID, REFRESH_TOKEN))

        first._token_mgr._config.get_retry_policy().max_attempts = 7

        retry_policy = second._token_mgr._config.get_retry_policy()
        assert retry_policy.get_max_attempts() == DEFAULT_MAX_ATTEMPTS

    def test_every_sign_in_has_its_own_config(self, okta, managed):
        flow = AuthorizationCodeWithPKCE(ISSUER, CLIENT_ID, REDIRECT_URI)
        first = managed(flow.create_credential_provider("code-0", "verifier"))
        second = managed(flow.create_credential_provider("code-1", "verifier"))

        first._token_mgr._config.get_retry_policy().max_attempts = 7

        retry_policy = second._token_mgr._config.get_retry_policy()
        assert retry_policy.get_max_attempts() == DEFAULT_MAX_ATTEMPTS


class TestAuthorizationCodeWithPKCE:
    def test_auth_code_url_carries_the_challenge_and_not_the_verifier(self, okta):
        flow = authorization_code_with_pkce(scopes=["profile"])
        pkce_codes = flow.get_pkce_codes()

        url = flow.get_auth_code_url(pkce_codes)

        assert url.startswith(f"{ISSUER}/v1/authorize?")
        query = dict(parse_qsl(urlsplit(url).query))
        assert query["client_id"] == CLIENT_ID
        assert query["redirect_uri"] == REDIRECT_URI
        assert query["response_type"] == "code"
        assert query["scope"] == "profile openid offline_access"
        assert query["code_challenge"] == pkce_codes.challenge
        assert query["code_challenge_method"] == "S256"
        assert pkce_codes.verifier not in url
        assert okta.pushed_authorization_requests == 0

    def test_sign_in(self, okta, managed):
        flow = authorization_code_with_pkce()
        pkce_codes = flow.get_pkce_codes()
        code = okta.sign_in(flow.get_auth_code_url(pkce_codes))

        provider = managed(flow.create_credential_provider(code, pkce_codes.verifier))

        # Okta copies the nonce of the sign-in into the ID token, where the SDK
        # checks it, so this also covers that the same nonce is derived both times
        assert provider.get_credentials() == (SUB, okta.access_tokens[0])
        assert okta.token_requests[0] == {
            "client_id": CLIENT_ID,
            "grant_type": "authorization_code",
            "code": code,
            "code_verifier": pkce_codes.verifier,
            "redirect_uri": REDIRECT_URI,
            "scope": "openid offline_access",
        }
        # The code works once: the next token is requested with the refresh token
        assert okta.token_requests[1]["grant_type"] == "refresh_token"
        assert okta.token_requests[1]["refresh_token"] == REFRESH_TOKEN

    async def test_sign_in_from_a_running_event_loop(self, okta, managed):
        flow = authorization_code_with_pkce()
        pkce_codes = flow.get_pkce_codes()
        code = okta.sign_in(flow.get_auth_code_url(pkce_codes))

        provider = managed(flow.create_credential_provider(code, pkce_codes.verifier))

        assert await provider.get_credentials_async() == (SUB, okta.access_tokens[0])

    def test_sign_in_can_be_finished_by_another_instance(self, okta, managed):
        pkce_codes = authorization_code_with_pkce().get_pkce_codes()
        url = authorization_code_with_pkce().get_auth_code_url(pkce_codes)
        code = okta.sign_in(url)

        provider = managed(
            authorization_code_with_pkce().create_credential_provider(
                code, pkce_codes.verifier
            )
        )

        assert provider.get_credentials() == (SUB, okta.access_tokens[0])

    def test_credentials_mapper_decides_the_credentials(self, okta, managed):
        flow = authorization_code_with_pkce(
            credentials_mapper=lambda token: (token.get_value(),)
        )
        pkce_codes = flow.get_pkce_codes()
        code = okta.sign_in(flow.get_auth_code_url(pkce_codes))

        provider = managed(flow.create_credential_provider(code, pkce_codes.verifier))

        assert provider.get_credentials() == (okta.access_tokens[0],)

    def test_sign_in_without_a_refresh_token_fails(self, okta, managed):
        okta.refresh_token = None
        flow = authorization_code_with_pkce()
        pkce_codes = flow.get_pkce_codes()
        code = okta.sign_in(flow.get_auth_code_url(pkce_codes))
        provider = managed(flow.create_credential_provider(code, pkce_codes.verifier))

        with pytest.raises(OAuth2Error, match="no refresh token"):
            provider.get_credentials()

        assert len(okta.token_requests) == 1

    def test_refused_code_is_not_sent_again(self, okta, managed):
        flow = authorization_code_with_pkce()
        code = okta.sign_in(flow.get_auth_code_url(flow.get_pkce_codes()))
        verifier_of_another_sign_in = flow.get_pkce_codes().verifier
        provider = managed(
            flow.create_credential_provider(code, verifier_of_another_sign_in)
        )

        with pytest.raises(OAuth2Error, match="invalid_grant"):
            provider.get_credentials()

        assert len(okta.token_requests) == 1
