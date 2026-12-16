"""
Browser sign-in with Okta (Authorization Code flow with PKCE), then a Redis
connection that authenticates with the user's access token.

Environment:
  OKTA_ISSUER      issuer of the Okta authorization server,
                   e.g. https://example.okta.com/oauth2/default
  OKTA_CLIENT_ID   client ID of the Okta application
  REDIRECT_URI     optional, default http://localhost:3000/redirect. It must be one
                   of the Okta application's "Sign-in redirect URIs".
  REDIS_HOST, REDIS_PORT   the database, default localhost:6379
  REDIS_CA_CERT    optional, path of the CA certificate of the database

Run `python examples/auth_code_pkce.py` and open http://localhost:3000/login
"""

import os
import uuid
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import redis

from redis_okta import AuthorizationCodeWithPKCE

REDIRECT_URI = os.environ.get("REDIRECT_URI", "http://localhost:3000/redirect")
PORT = urlsplit(REDIRECT_URI).port or 80

flow = AuthorizationCodeWithPKCE(
    os.environ["OKTA_ISSUER"], os.environ["OKTA_CLIENT_ID"], REDIRECT_URI
)

# The PKCE verifier for each sign-in, keyed by session. A real application would
# keep it in its session store, so that another instance can handle the redirect.
sessions: dict[str, str] = {}


def connect(credential_provider) -> redis.Redis:
    kwargs = {}
    if os.environ.get("REDIS_CA_CERT"):
        # A local test cluster's certificate is not issued for "localhost"
        kwargs = dict(
            ssl_ca_certs=os.environ["REDIS_CA_CERT"], ssl_check_hostname=False
        )
    return redis.Redis(
        host=os.environ.get("REDIS_HOST", "localhost"),
        port=int(os.environ.get("REDIS_PORT", 6379)),
        ssl=True,
        decode_responses=True,
        credential_provider=credential_provider,
        **kwargs,
    )


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/login":
            self.login()
        elif url.path == urlsplit(REDIRECT_URI).path:
            self.redirect(parse_qs(url.query))
        else:
            self.send_text(404, "Open /login")

    def login(self):
        pkce_codes = flow.get_pkce_codes()
        session_id = str(uuid.uuid4())
        sessions[session_id] = pkce_codes.verifier

        self.send_response(302)
        self.send_header("Set-Cookie", f"sid={session_id}; HttpOnly; SameSite=Lax")
        self.send_header("Location", flow.get_auth_code_url(pkce_codes))
        self.end_headers()

    def redirect(self, query):
        # The authorization code is in the `code` query parameter
        if "code" not in query:
            # Log text from the request, but never echo it into the page
            print("Sign-in failed:", query.get("error_description", query.get("error")))
            self.send_text(400, "Sign-in failed. See the server log for the reason.")
            return

        session = SimpleCookie(self.headers.get("Cookie")).get("sid")
        verifier = sessions.pop(session.value, None) if session else None
        if verifier is None:
            self.send_text(400, "PKCE codes not found. Start again at /login")
            return

        credential_provider = flow.create_credential_provider(
            query["code"][0], verifier
        )
        client = connect(credential_provider)
        try:
            self.send_text(
                200,
                f"Connected to Redis as {client.acl_whoami()}\n"
                f"PING -> {client.ping()}\n",
            )
        finally:
            client.close()
            # Stop token renewal
            credential_provider.stop()

    def send_text(self, status, text):
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(text.encode())


if __name__ == "__main__":
    print(f"Open http://localhost:{PORT}/login to sign in with Okta")
    HTTPServer(("localhost", PORT), Handler).serve_forever()
