"""
A Redis connection that authenticates with an Okta access token, which is obtained
and renewed with a previously issued refresh token.

Environment:
  OKTA_ISSUER          issuer of the Okta authorization server,
                       e.g. https://example.okta.com/oauth2/default
  OKTA_CLIENT_ID       client ID of the Okta application
  OKTA_REFRESH_TOKEN   a refresh token that was issued to that application
  REDIS_HOST, REDIS_PORT   the database, default localhost:6379
  REDIS_CA_CERT        optional, path of the CA certificate of the database

Run `python examples/refresh_token.py`
"""

import os

import redis

from redis_okta import create_from_refresh_token


def store(refresh_token: str) -> None:
    # If the Okta application rotates refresh tokens, persist the new one so that it
    # can be used the next time the application starts
    print("Okta replaced the refresh token")


credential_provider = create_from_refresh_token(
    os.environ["OKTA_ISSUER"],
    os.environ["OKTA_CLIENT_ID"],
    os.environ["OKTA_REFRESH_TOKEN"],
    on_refresh_token_change=store,
)

kwargs = {}
if os.environ.get("REDIS_CA_CERT"):
    # A local test cluster's certificate is not issued for "localhost"
    kwargs = dict(ssl_ca_certs=os.environ["REDIS_CA_CERT"], ssl_check_hostname=False)

client = redis.Redis(
    host=os.environ.get("REDIS_HOST", "localhost"),
    port=int(os.environ.get("REDIS_PORT", 6379)),
    ssl=True,
    decode_responses=True,
    credential_provider=credential_provider,
    **kwargs,
)

try:
    print("Connected to Redis as", client.acl_whoami())
    print("PING ->", client.ping())
finally:
    client.close()
    # Stop token renewal
    credential_provider.stop()
