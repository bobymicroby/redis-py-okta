from collections.abc import Callable, Sequence
from functools import partial

from redis.auth.idp import IdentityProviderInterface
from redis.auth.token_credential_provider import (
    CredentialsMapper,
    TokenCredentialProvider,
    claim_credentials_mapper,
)
from redis.auth.token_manager import RetryPolicy, TokenManagerConfig

from redis_okta.identity_provider import (
    REQUIRED_SCOPES,
    OktaIdentityProvider,
    PKCECodes,
    _create_configuration,
    _exchange_code,
    _get_auth_code_url,
    _get_pkce_codes,
    _run,
)

DEFAULT_EXPIRATION_REFRESH_RATIO = 0.7
DEFAULT_LOWER_REFRESH_BOUND_MILLIS = 0
DEFAULT_MAX_ATTEMPTS = 3
DEFAULT_DELAY_IN_MS = 1000
DEFAULT_HTTP_TIMEOUT_IN_SEC = 10

# redis-py requires this argument but never reads it
_UNUSED_TOKEN_REQUEST_EXECUTION_TIMEOUT_IN_MS = 100


def _default_token_manager_config() -> TokenManagerConfig:
    """
    Create the default token manager config. Every provider gets its own, so a
    change to one provider's config does not reach another provider.
    """
    return TokenManagerConfig(
        expiration_refresh_ratio=DEFAULT_EXPIRATION_REFRESH_RATIO,
        lower_refresh_bound_millis=DEFAULT_LOWER_REFRESH_BOUND_MILLIS,
        token_request_execution_timeout_in_ms=(
            _UNUSED_TOKEN_REQUEST_EXECUTION_TIMEOUT_IN_MS
        ),
        retry_policy=RetryPolicy(
            max_attempts=DEFAULT_MAX_ATTEMPTS, delay_in_ms=DEFAULT_DELAY_IN_MS
        ),
    )


# The username is the access token's `sub` claim and the password is the access
# token. Redis accepts an Okta token with no username, with `default`, or with the
# value of the claim the cluster maps to roles, which is `sub` in the documented
# setup.
SUB_CREDENTIALS_MAPPER = claim_credentials_mapper("sub")


class OktaCredentialsProvider(TokenCredentialProvider):
    """
    A streaming credential provider that obtains its tokens from Okta.

    Use ``create_from_refresh_token()`` or ``AuthorizationCodeWithPKCE`` to create
    an instance for a specific authentication flow.
    """

    def __init__(
        self,
        identity_provider: IdentityProviderInterface,
        token_manager_config: TokenManagerConfig | None = None,
        credentials_mapper: CredentialsMapper = SUB_CREDENTIALS_MAPPER,
    ):
        """
        Initialize a new OktaCredentialsProvider.

        Args:
            identity_provider: The identity provider to request tokens from.
            token_manager_config: Controls when tokens are renewed and how failed
                requests are retried. Defaults to renewing after 70% of the
                token's lifetime and retrying up to 3 times, one second apart.
            credentials_mapper: Maps a token to the credentials used to
                authenticate with Redis. By default, the access token's ``sub``
                claim is the username and the access token is the password.
        """
        if token_manager_config is None:
            token_manager_config = _default_token_manager_config()
        super().__init__(identity_provider, token_manager_config, credentials_mapper)


def create_from_refresh_token(
    issuer: str,
    client_id: str,
    refresh_token: str,
    scopes: Sequence[str] | None = None,
    on_refresh_token_change: Callable[[str], None] | None = None,
    http_timeout: float | None = DEFAULT_HTTP_TIMEOUT_IN_SEC,
    token_manager_config: TokenManagerConfig | None = None,
    credentials_mapper: CredentialsMapper = SUB_CREDENTIALS_MAPPER,
) -> OktaCredentialsProvider:
    """
    Create a credential provider from a previously issued refresh token, for
    example one obtained through a one-time sign-in. No browser is involved: the
    first access token and every renewal are obtained with the refresh token.

    If the Okta application rotates refresh tokens, each refresh token can be used
    only once. Use ``on_refresh_token_change`` to persist the new one; otherwise
    the stored token stops working after the first renewal.

    Args:
        issuer: The issuer URL of the Okta authorization server, for example
            ``https://example.okta.com/oauth2/default``.
        client_id: The client ID of the Okta application the refresh token was
            issued to.
        refresh_token: The refresh token.
        scopes: Scopes to request. They must be a subset of the scopes granted to
            the refresh token, which is also the default.
        on_refresh_token_change: Called with the new refresh token when Okta
            replaces the current one (refresh token rotation).
        http_timeout: Timeout in seconds for each HTTPS request to Okta.
            ``None`` disables the timeout.
        token_manager_config: Controls when tokens are renewed and how failed
            requests are retried.
        credentials_mapper: Maps a token to the credentials used to authenticate
            with Redis. By default, the ``sub`` claim is the username.

    Returns:
        An ``OktaCredentialsProvider`` instance.
    """
    idp = OktaIdentityProvider(
        _create_configuration(issuer, client_id, http_timeout),
        refresh_token=refresh_token,
        scopes=scopes,
        on_refresh_token_change=on_refresh_token_change,
    )
    return OktaCredentialsProvider(idp, token_manager_config, credentials_mapper)


class AuthorizationCodeWithPKCE:
    """
    Creates a credential provider using the Authorization Code flow with PKCE: a
    user signs in to Okta in a browser, and the access token is then renewed with
    the refresh token.

    1. Call ``get_pkce_codes()`` and store the result for this user, for example in
       their session.
    2. Call ``get_auth_code_url()`` with the codes and redirect the user's browser
       to the returned URL.
    3. Okta redirects the browser back to ``redirect_uri`` with ``code`` in the
       query string.
    4. Pass that ``code`` and the ``verifier`` from step 1 to
       ``create_credential_provider()``.

    This object keeps no state between the steps: the application holds the PKCE
    codes. The steps can therefore run in different processes.
    """

    def __init__(
        self,
        issuer: str,
        client_id: str,
        redirect_uri: str,
        scopes: Sequence[str] | None = None,
        http_timeout: float | None = DEFAULT_HTTP_TIMEOUT_IN_SEC,
        token_manager_config: TokenManagerConfig | None = None,
        credentials_mapper: CredentialsMapper = SUB_CREDENTIALS_MAPPER,
    ):
        """
        Initialize a new AuthorizationCodeWithPKCE flow.

        Args:
            issuer: The issuer URL of the Okta authorization server, for example
                ``https://example.okta.com/oauth2/default``.
            client_id: The client ID of the Okta application.
            redirect_uri: The URL Okta redirects the browser to after sign-in. It
                must be one of the Okta application's sign-in redirect URIs.
            scopes: Scopes to request in addition to ``openid`` and
                ``offline_access``, which are always requested.
            http_timeout: Timeout in seconds for each HTTPS request to Okta.
                ``None`` disables the timeout.
            token_manager_config: Controls when tokens are renewed and how failed
                requests are retried.
            credentials_mapper: Maps a token to the credentials used to
                authenticate with Redis. By default, the ``sub`` claim is the
                username.
        """
        self._configuration = _create_configuration(
            issuer,
            client_id,
            http_timeout,
            redirect_uri,
            list(dict.fromkeys([*(scopes or ()), *REQUIRED_SCOPES])),
        )
        self._token_manager_config = token_manager_config
        self._credentials_mapper = credentials_mapper

    def get_pkce_codes(self) -> PKCECodes:
        """
        Generate the PKCE codes for a sign-in. The application must keep them until
        Okta redirects the browser back.
        """
        return _get_pkce_codes()

    def get_auth_code_url(self, pkce_codes: PKCECodes) -> str:
        """
        Return the URL of Okta's sign-in page for a sign-in with the given PKCE codes.
        Only the challenge is included in the URL.
        """
        return _run(_get_auth_code_url(self._configuration, pkce_codes))

    def create_credential_provider(
        self, code: str, verifier: str
    ) -> OktaCredentialsProvider:
        """
        Create the credential provider for a user who has signed in.

        Args:
            code: The authorization code: the ``code`` query parameter of the URL
                Okta redirected the browser to. It can be used only once.
            verifier: The PKCE verifier for this sign-in, from ``get_pkce_codes()``.
        """
        idp = OktaIdentityProvider(
            self._configuration,
            sign_in=partial(_exchange_code, code=code, verifier=verifier),
        )
        return OktaCredentialsProvider(
            idp, self._token_manager_config, self._credentials_mapper
        )
