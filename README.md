# redis-okta

Secure token-based authentication for [redis-py](https://github.com/redis/redis-py)
using Okta.

## Features

- Token-based authentication using Okta
- Automatic token refresh before expiration
- Automatic re-authentication of all connections after a token refresh
- Support for two Okta flows:
  - Authorization Code flow with PKCE (a user signs in to Okta in a browser)
  - Refresh Token grant (start from a previously issued refresh token)
- Retries for transient failures
- Works with both the sync and the asyncio client

## Requirements

- Python `>= 3.11`
- redis-py `>= 8.3.0b1`
- A Redis server configured to accept access tokens from your Okta authorization
  server
- An Okta application and authorization server set up as described in
  [Okta setup](#okta-setup)

`redis-okta` is built on the
[Okta Client SDK for Python](https://github.com/okta/okta-client-python)
(`okta-client-python`), which is currently in alpha.

## Installation

```bash
pip install redis-okta
```

## Getting started

Choose how the first token is obtained:

- `AuthorizationCodeWithPKCE`: for applications where a user signs in
- `create_from_refresh_token()`: when you already have a refresh token and no
  browser is available

Both take the issuer URL of your Okta authorization server (for example
`https://example.okta.com/oauth2/default`) and the client ID of your Okta
application. Both produce an `OktaCredentialsProvider`, which you pass to the
client as `credential_provider`.

### Supported Okta flows

The names in the two right-hand columns are the ones Okta uses in its
documentation and in the Admin Console.

| | Okta flow | Grant types to enable on the Okta application |
| --- | --- | --- |
| `AuthorizationCodeWithPKCE` | [Authorization Code flow with PKCE](https://developer.okta.com/docs/guides/implement-grant-type/authcodepkce/main/) | **Authorization Code** and **Refresh Token** |
| `create_from_refresh_token()` | Refresh Token grant | **Refresh Token** |

In both cases the access token is renewed with the Refresh Token grant, which
requires the `offline_access` scope.

### Okta setup

The following must be configured in the Okta Admin Console.

| Setting | Where | What happens if it is missing |
| --- | --- | --- |
| Application type **Native Application** or **Single-Page Application**, with client authentication **None** | Applications > your application > General | Token requests are rejected. This package does not send a client secret. |
| Grant types **Authorization Code** and **Refresh Token** enabled | Applications > your application > General | The sign-in is rejected, or no refresh token is returned and the token cannot be renewed. |
| **Proof of possession (DPoP)** disabled | Applications > your application > General | Token requests fail with `invalid_dpop_proof`. |
| Your `redirect_uri` listed under **Sign-in redirect URIs**, exactly as you pass it | Applications > your application > General | The sign-in page reports that the `redirect_uri` parameter must be a Login redirect URI. Only needed for `AuthorizationCodeWithPKCE`. |
| An access policy assigned to the application, with a rule that allows the grant type used for sign-in and the `offline_access` scope | Security > API > your authorization server > Access Policies | Every token request is rejected. A new Okta org has no access policy. |

Use a custom authorization server, such as the one named `default` (issuer
`https://example.okta.com/oauth2/default`). Whether Redis accepts its tokens
depends on how your Redis server is configured.

## Usage

### Authorization Code flow with PKCE (browser sign-in)

A runnable example is available in
[examples/auth_code_pkce.py](./examples/auth_code_pkce.py).

A user signs in to Okta in a browser. Your application redirects the browser to
Okta, Okta redirects it back to your `redirect_uri` with an authorization code,
and the provider exchanges that code for tokens. From then on, the access token
is renewed with the refresh token, without another sign-in.

```python
from redis import Redis
from redis_okta import AuthorizationCodeWithPKCE

flow = AuthorizationCodeWithPKCE(
    issuer="https://example.okta.com/oauth2/default",
    client_id="your-client-id",
    redirect_uri="http://localhost:3000/redirect",
)

# 1. Generate the PKCE codes and store the verifier for this user, for example
#    in their session
pkce_codes = flow.get_pkce_codes()
session["verifier"] = pkce_codes.verifier

# 2. Redirect the user's browser to Okta
auth_code_url = flow.get_auth_code_url(pkce_codes)

# 3. Okta redirects the browser to redirect_uri with `code` in the query string.
#    In your handler for /redirect, pass it on with the verifier from step 1:
credential_provider = flow.create_credential_provider(
    code=request.args["code"],
    verifier=session["verifier"],
)

client = Redis(host="your-host", ssl=True, credential_provider=credential_provider)
client.ping()
```

`redirect_uri` must be one of the Okta application's sign-in redirect URIs.

The `openid` and `offline_access` scopes are always requested. Any scopes you
pass in `scopes` are added to them.

The package keeps no state between the steps: your application holds the PKCE
codes. The redirect can therefore be handled by a different process or instance
than the one that started the sign-in, as long as both can read the session. An
authorization code can be used only once.

### Refresh Token grant

A runnable example is available in
[examples/refresh_token.py](./examples/refresh_token.py).

Use this when you already have a refresh token, for example from a one-time
sign-in, and the application runs without a browser. The first access token and
every renewal are obtained with the refresh token.

```python
from redis import Redis
from redis_okta import create_from_refresh_token


def store(refresh_token: str) -> None:
    """Persist the new refresh token."""


credential_provider = create_from_refresh_token(
    issuer="https://example.okta.com/oauth2/default",
    client_id="your-client-id",
    refresh_token="your-refresh-token",
    on_refresh_token_change=store,
)

client = Redis(host="your-host", ssl=True, credential_provider=credential_provider)
client.ping()
```

The refresh token must have been issued to `client_id` by `issuer`. `scopes`
defaults to the scopes granted to the refresh token and must be a subset of
them.

#### Refresh token rotation

If the Okta application rotates refresh tokens, each refresh token can be used
only once, and Okta returns a new one with every renewal. The provider always
uses the latest one while it is running. Use `on_refresh_token_change` to
persist it; otherwise the refresh token you started with will no longer work the
next time your application starts.

### asyncio

The same provider works with `redis.asyncio.Redis`:

```python
from redis.asyncio import Redis

client = Redis(host="your-host", ssl=True, credential_provider=credential_provider)
await client.ping()
```

See [Limitations](#limitations) for how token requests affect the event loop.

### Stopping the provider

The provider renews the token in the background until it is stopped. Call
`credential_provider.stop()` when you close the client.

## Username

By default, the provider authenticates with the access token's `sub` claim as
the username and the access token as the password. Pass a `credentials_mapper`
to send something else, for example the token without a username:

```python
credential_provider = create_from_refresh_token(
    # ... other arguments ...
    credentials_mapper=lambda token: (token.get_value(),),
)
```

The mapper receives a `redis.auth.token.TokenInterface` and returns
`(password,)` or `(username, password)`. Use `token.try_get(name)` to read a
claim from the access token.

## Token renewal and retries

`token_manager_config` controls when the token is renewed and how failed
requests are retried. By default, the token is renewed after 70% of its lifetime
and a failed request is retried up to 3 times, one second apart:

```python
from redis.auth.token_manager import RetryPolicy, TokenManagerConfig

credential_provider = create_from_refresh_token(
    # ... other arguments ...
    token_manager_config=TokenManagerConfig(
        expiration_refresh_ratio=0.8,
        lower_refresh_bound_millis=0,
        # Required by redis-py, but not used
        token_request_execution_timeout_in_ms=100,
        retry_policy=RetryPolicy(max_attempts=5, delay_in_ms=500),
    ),
)
```

## Timeouts

`http_timeout` is the timeout in seconds for each HTTPS request to Okta. The
default is 10, and `None` disables it.

A token request makes two HTTPS requests one after the other: one for the
authorization server's discovery document and one for the token. An attempt can
therefore take up to twice `http_timeout`. When Okta is unavailable, the attempt
is repeated according to the retry policy, so with the defaults a token request
can take up to four attempts of 20 seconds each, plus one second between them.

## Error handling

A token request can fail in one of two ways:

- **Retryable**: the request could not be sent, timed out, or Okta responded
  with HTTP 429 (rate limited) or 5xx. The identity provider raises
  `redis.auth.err.RequestTokenErr`, and the token manager retries the request
  according to the retry policy.
- **Final**: Okta rejected the request, for example with `invalid_grant` for a
  refresh token that is no longer valid. The Okta SDK's error is raised
  unchanged, usually `okta_client.authfoundation.OAuth2Error`, and the request
  is not retried.

If the first token request fails, the error is raised by the command that opens
the connection.

If a renewal fails, redis-py logs a warning and tries again: first after about
one second, then after longer waits of up to 30 seconds, until a renewal
succeeds. This applies to final errors too. Existing connections keep their
current token in the meantime.

Each failed renewal is also passed to the callback registered on the credential
provider:

```python
credential_provider.on_error(lambda error: print("Token renewal failed:", error))
```

With the asyncio client, the callback must be a coroutine function.

## Limitations

### Token requests are blocking

redis-py calls identity providers synchronously, while the Okta SDK's functions
are coroutines. Each token request therefore runs on its own event loop in a
short-lived thread, and the caller waits for it to finish:

- With the sync client, the thread that opens the first connection waits.
  Renewals run in the token manager's background thread.
- With the asyncio client, **the event loop is blocked** for the duration of
  each token request, as it is with redis-py's other credential providers.

A token request consists of three HTTPS requests made by the Okta SDK: one for
the authorization server's discovery document, then one for the token and one
for Okta's signing keys. Expect it to take between one and two seconds.

`get_auth_code_url()` also sends a request to Okta and blocks in the same way.
In an asyncio application, call it with `asyncio.to_thread()`.

### Clock skew

When the token response includes an ID token, the Okta SDK validates it and
rejects an ID token that appears to have been issued in the future. This happens
when the local clock is more than about a second behind Okta's. The token
request then fails with
`ImmatureSignatureError: The token is not yet valid (iat)`. Keep the system
clock synchronized.

### Spurious log output when Okta is unreachable

When the token request and the request for Okta's signing keys fail at the same
time, the Okta SDK (0.3) leaves the second error unhandled, and asyncio logs
`Task exception was never retrieved` with a traceback. The token request itself
still fails and is retried as described above.

### RESP2 Pub/Sub

With RESP2, a connection in Pub/Sub mode cannot be re-authenticated, so the
server closes it when its token expires. Use RESP3 (`protocol=3`), where Pub/Sub
connections are re-authenticated like any other connection.

### Unsupported Okta flows

- **Device Authorization** and **Client Credentials**: the Okta Client SDK for
  Python does not provide them. For the Client Credentials flow, see
  [`redis-oauth`](https://github.com/redis/redis-py-oauth).
- **Resource Owner Password**: intentionally left out, because the application
  would have to handle the user's password.
- Authenticating the Okta application with a client secret or a private key is
  not supported.

## Running the tests

```bash
pip install -r dev_requirements.txt
pip install -e .
pytest
```

The unit tests run the Okta SDK against a stand-in for Okta and need no network
access. The tests in `tests/test_integration.py` require a real Okta
authorization server and a Redis database that accepts its tokens. They are
skipped unless the environment variables described in that file are set.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md) for how to
set up a development environment, run the tests and submit a pull request. To
report a security vulnerability, follow the [security policy](./SECURITY.md).

## License

redis-okta is released under the [MIT license](./LICENSE).
