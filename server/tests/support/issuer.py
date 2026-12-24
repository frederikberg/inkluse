"""
A token issuer for tests.

The vault validates every request's JWT against an issuer's published keys and
has no "auth off" mode, so anything that runs it needs an issuer. TestIssuer is
one: an RSA key generated per process, its public half served as a JWKS
document on a loopback port, and `mint()` to sign a token for any subject.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa

AUDIENCE = "inkluse-vault-test"
NATIVE_CLIENT_ID = "inkluse-test-native"
OPERATOR_SUBJECT = "operator-subject"
OPERATOR_READER_SUBJECT = "operator-reader-subject"
VAULT_URL = "https://vault.test.invalid"


class TestIssuer:
    """Signs tokens and serves the key set that verifies them."""

    __test__ = False  # not a test class, despite the name

    def __init__(self) -> None:
        self._key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = uuid.uuid4().hex
        public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self._key.public_key()))
        jwks = json.dumps({"keys": [{**public, "kid": self.kid, "use": "sig", "alg": "RS256"}]})

        class _Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                body = jwks.encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, log_format: str, *args: Any) -> None:
                """Silence the default per-request stderr log."""

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self.issuer = f"http://127.0.0.1:{self._server.server_address[1]}"
        self.jwks_url = f"{self.issuer}/jwks"

    def mint(
        self,
        subject: str,
        *,
        audience: str = AUDIENCE,
        issuer: str | None = None,
        expires_in: float = 3600,
        issued_ago: float = 0,
        signing_key: rsa.RSAPrivateKey | None = None,
        extra: dict[str, Any] | None = None,
    ) -> str:
        """A signed token for `subject`; the other arguments make tokens the vault refuses."""
        now = int(time.time() - issued_ago)
        claims: dict[str, Any] = {
            "iss": issuer or self.issuer,
            "sub": subject,
            "aud": audience,
            "iat": now,
            "exp": now + int(expires_in),
        }
        claims.update(extra or {})
        return jwt.encode(
            claims, signing_key or self._key, algorithm="RS256", headers={"kid": self.kid}
        )

    def environment(self) -> dict[str, str]:
        """The environment variables pointing the vault at this issuer."""
        return {
            "INKLUSE_VAULT_AUTH_ISSUER": self.issuer,
            "INKLUSE_VAULT_AUTH_JWKS_URL": self.jwks_url,
            "INKLUSE_VAULT_AUTH_AUDIENCES": AUDIENCE,
            "INKLUSE_VAULT_AUTH_OPERATOR_SUBJECTS": OPERATOR_SUBJECT,
            "INKLUSE_VAULT_AUTH_OPERATOR_READER_SUBJECTS": OPERATOR_READER_SUBJECT,
            "INKLUSE_VAULT_AUTH_NATIVE_CLIENT_ID": NATIVE_CLIENT_ID,
            "INKLUSE_VAULT_VAULT_BASE_URL": VAULT_URL,
        }

    def close(self) -> None:
        """Stop serving the key set."""
        self._server.shutdown()
        self._server.server_close()


def bearer(token: str) -> dict[str, str]:
    """The request headers carrying `token`."""
    return {"Authorization": f"Bearer {token}"}
