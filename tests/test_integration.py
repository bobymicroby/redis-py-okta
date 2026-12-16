"""
These tests require a real Okta authorization server and a Redis database that
accepts its tokens. They are skipped unless the following environment variables are
set:

  OKTA_ISSUER          issuer URL, e.g. https://example.okta.com/oauth2/default
  OKTA_CLIENT_ID       client ID of the Okta application
  OKTA_REFRESH_TOKEN   a refresh token issued to that application for a signed-in
                       user
  OKTA_USERNAME        the user's login, which is the `sub` claim of the access token
  REDIS_HOST           default: localhost
  REDIS_PORT           default: 12000
  REDIS_CA_CERT        path to the database's CA certificate (PEM). If unset, the
                       server certificate is not verified.

Access tokens are assumed to live for an hour, the Okta default.

Every test starts from OKTA_REFRESH_TOKEN, so the Okta application must not rotate
refresh tokens ("Refresh token behavior: Use persistent token"). With rotation, the
first test consumes the token and the remaining tests fail with `invalid_grant`.
"""

import asyncio
import os
import time

import pytest
import redis
import redis.asyncio
from redis.auth.token_manager import RetryPolicy, TokenManagerConfig

from redis_okta import AuthorizationCodeWithPKCE, create_from_refresh_token

ENV = os.environ
pytestmark = pytest.mark.skipif(
    not all(
        ENV.get(name)
        for name in (
            "OKTA_ISSUER",
            "OKTA_CLIENT_ID",
            "OKTA_REFRESH_TOKEN",
            "OKTA_USERNAME",
        )
    ),
    reason="needs an Okta authorization server and a Redis database, see above",
)

# Renew about every two seconds, given tokens that live for an hour
RENEWING_OFTEN = TokenManagerConfig(2 / 3600, 0, 100, RetryPolicy(3, 1000))


def create_provider(**kwargs):
    return create_from_refresh_token(
        ENV["OKTA_ISSUER"],
        ENV["OKTA_CLIENT_ID"],
        ENV["OKTA_REFRESH_TOKEN"],
        token_manager_config=RENEWING_OFTEN,
        **kwargs,
    )


def client_kwargs(provider, protocol=3):
    kwargs = dict(
        host=ENV.get("REDIS_HOST", "localhost"),
        port=int(ENV.get("REDIS_PORT", 12000)),
        protocol=protocol,
        credential_provider=provider,
        decode_responses=True,
        ssl=True,
    )
    if ENV.get("REDIS_CA_CERT"):
        # A local test cluster's certificate is not issued for the host name
        kwargs.update(ssl_ca_certs=ENV["REDIS_CA_CERT"], ssl_check_hostname=False)
    else:
        kwargs.update(ssl_cert_reqs="none", ssl_check_hostname=False)
    return kwargs


@pytest.fixture
def auth_commands(monkeypatch):
    """The arguments of every AUTH command that a connection sends."""
    sent = []
    send = redis.connection.AbstractConnection.send_command
    send_async = redis.asyncio.connection.AbstractConnection.send_command

    def send_command(self, *args, **kwargs):
        if args[0] == "AUTH":
            sent.append(args[1:])
        return send(self, *args, **kwargs)

    async def send_command_async(self, *args, **kwargs):
        if args[0] == "AUTH":
            sent.append(args[1:])
        return await send_async(self, *args, **kwargs)

    monkeypatch.setattr(
        redis.connection.AbstractConnection, "send_command", send_command
    )
    monkeypatch.setattr(
        redis.asyncio.connection.AbstractConnection, "send_command", send_command_async
    )
    return sent


def assert_renewed_tokens_were_sent(auth_commands):
    usernames = {username for username, token in auth_commands}
    tokens = {token for username, token in auth_commands}
    assert usernames == {ENV["OKTA_USERNAME"]}
    assert len(tokens) == len(auth_commands), "a token was sent twice"


@pytest.mark.parametrize("protocol", [3, 2])
def test_authenticates_and_re_authenticates_on_the_same_connection(
    protocol, auth_commands
):
    provider = create_provider()
    client = redis.Redis(**client_kwargs(provider, protocol))
    try:
        # Redis Enterprise appends the name of the role mapping to the user
        assert client.acl_whoami().startswith(ENV["OKTA_USERNAME"])
        connection_id = client.client_id()
        # What follows the handshake is a re-authentication
        auth_commands.clear()

        deadline = time.monotonic() + 20
        while len(auth_commands) < 2 and time.monotonic() < deadline:
            assert client.ping() is True
            time.sleep(0.1)

        assert len(auth_commands) >= 2
        assert_renewed_tokens_were_sent(auth_commands)
        assert client.client_id() == connection_id, "the connection was replaced"
        assert client.acl_whoami().startswith(ENV["OKTA_USERNAME"])
    finally:
        provider.stop()
        client.close()


@pytest.mark.parametrize("protocol", [3, 2])
async def test_async_authenticates_and_re_authenticates_on_the_same_connection(
    protocol, auth_commands
):
    provider = create_provider()
    client = redis.asyncio.Redis(**client_kwargs(provider, protocol))
    try:
        assert (await client.acl_whoami()).startswith(ENV["OKTA_USERNAME"])
        connection_id = await client.client_id()
        auth_commands.clear()

        deadline = time.monotonic() + 20
        while len(auth_commands) < 2 and time.monotonic() < deadline:
            assert await client.ping() is True
            await asyncio.sleep(0.1)

        assert len(auth_commands) >= 2
        assert_renewed_tokens_were_sent(auth_commands)
        assert await client.client_id() == connection_id, "the connection was replaced"
        assert (await client.acl_whoami()).startswith(ENV["OKTA_USERNAME"])
    finally:
        provider.stop()
        await client.aclose()


def test_authenticates_with_the_token_alone():
    provider = create_provider(credentials_mapper=lambda token: (token.get_value(),))
    client = redis.Redis(**client_kwargs(provider))
    try:
        assert client.acl_whoami().startswith(ENV["OKTA_USERNAME"])
    finally:
        provider.stop()
        client.close()


def test_is_refused_with_a_username_other_than_the_sub_claim():
    provider = create_provider(
        credentials_mapper=lambda token: ("someone-else", token.get_value())
    )
    client = redis.Redis(**client_kwargs(provider))
    try:
        with pytest.raises(redis.AuthenticationError):
            client.ping()
    finally:
        provider.stop()
        client.close()


def test_auth_code_url_is_the_sign_in_page_of_the_issuer():
    flow = AuthorizationCodeWithPKCE(
        ENV["OKTA_ISSUER"],
        ENV["OKTA_CLIENT_ID"],
        ENV.get("OKTA_REDIRECT_URI", "http://localhost:3000/redirect"),
    )

    url = flow.get_auth_code_url(flow.get_pkce_codes())

    assert url.startswith(ENV["OKTA_ISSUER"].rstrip("/") + "/v1/authorize?")
