from __future__ import annotations

import base64
import json
import time
from dataclasses import dataclass, field
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from alef_id import AlefIDClient, ClientConfig, HttpResponse

ISSUER = "https://identity.test"
CLIENT_ID = "client-123"
REDIRECT_URI = "https://client.test/callback?tenant=acme"
DISCOVERY_URL = f"{ISSUER}/.well-known/openid-configuration"
JWKS_URL = f"{ISSUER}/v1/oauth/jwks"
TOKEN_URL = f"{ISSUER}/v1/oauth/token"


def encode_base64url(value: int, length: int) -> str:
    return base64.urlsafe_b64encode(value.to_bytes(length, "big")).rstrip(b"=").decode("ascii")


@dataclass
class RecordedRequest:
    method: str
    url: str
    headers: dict[str, str]
    data: dict[str, str] | None


@dataclass
class FakeTransport:
    responses: dict[tuple[str, str], list[HttpResponse]] = field(default_factory=dict)
    calls: list[RecordedRequest] = field(default_factory=list)
    error: Exception | None = None

    def add_json(
        self,
        method: str,
        url: str,
        payload: Any,
        *,
        status: int = 200,
    ) -> None:
        response = HttpResponse(
            status_code=status,
            headers={"content-type": "application/json"},
            content=json.dumps(payload).encode("utf-8"),
        )
        self.responses.setdefault((method, url), []).append(response)

    def add_response(self, method: str, url: str, response: HttpResponse) -> None:
        self.responses.setdefault((method, url), []).append(response)

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        data: dict[str, str] | None = None,
    ) -> HttpResponse:
        self.calls.append(
            RecordedRequest(method, url, dict(headers or {}), dict(data) if data else None)
        )
        if self.error is not None:
            raise self.error
        try:
            return self.responses[(method, url)].pop(0)
        except (KeyError, IndexError) as exc:
            raise AssertionError(f"Unexpected request: {method} {url}") from exc


@pytest.fixture
def transport() -> FakeTransport:
    return FakeTransport()


@pytest.fixture
def metadata() -> dict[str, Any]:
    return {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/v1/oauth/authorize",
        "token_endpoint": TOKEN_URL,
        "userinfo_endpoint": f"{ISSUER}/v1/oauth/userinfo",
        "jwks_uri": JWKS_URL,
        "revocation_endpoint": f"{ISSUER}/v1/oauth/revoke",
        "end_session_endpoint": f"{ISSUER}/v1/oauth/logout",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": [
            "none",
            "client_secret_basic",
            "client_secret_post",
        ],
        "revocation_endpoint_auth_methods_supported": [
            "none",
            "client_secret_basic",
            "client_secret_post",
        ],
        "scopes_supported": ["openid", "profile", "email", "offline_access"],
        "claims_supported": ["sub", "iss", "aud", "exp", "iat", "nonce"],
    }


@pytest.fixture
def discovered_transport(transport: FakeTransport, metadata: dict[str, Any]) -> FakeTransport:
    transport.add_json("GET", DISCOVERY_URL, metadata)
    return transport


@pytest.fixture
def config() -> ClientConfig:
    return ClientConfig(
        issuer=ISSUER,
        client_id=CLIENT_ID,
        redirect_uri=REDIRECT_URI,
    )


@pytest.fixture
def client(discovered_transport: FakeTransport, config: ClientConfig) -> AlefIDClient:
    return AlefIDClient(config, transport=discovered_transport)


@pytest.fixture(scope="session")
def signing_key() -> Any:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="session")
def private_pem(signing_key: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return signing_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


@pytest.fixture
def jwks(signing_key: Any) -> dict[str, Any]:
    numbers = signing_key.public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": "key-1",
                "n": encode_base64url(numbers.n, 256),
                "e": encode_base64url(numbers.e, 3),
            }
        ]
    }


@pytest.fixture
def validating_transport(
    discovered_transport: FakeTransport, jwks: dict[str, Any]
) -> FakeTransport:
    discovered_transport.add_json("GET", JWKS_URL, jwks)
    return discovered_transport


def make_id_token(
    private_pem: bytes,
    *,
    nonce: str = "test-nonce",
    issuer: str = ISSUER,
    audience: str | list[str] = CLIENT_ID,
    subject: str = "user-123",
    issued_at: int | None = None,
    expires_at: int | None = None,
    key_id: str | None = "key-1",
    algorithm: str = "RS256",
    extra_claims: dict[str, Any] | None = None,
    omit_claims: tuple[str, ...] = (),
) -> str:
    now = int(time.time())
    claims: dict[str, Any] = {
        "iss": issuer,
        "aud": audience,
        "sub": subject,
        "iat": now if issued_at is None else issued_at,
        "exp": now + 300 if expires_at is None else expires_at,
        "nonce": nonce,
    }
    claims.update(extra_claims or {})
    for claim in omit_claims:
        claims.pop(claim, None)
    return jwt.encode(
        claims,
        private_pem,
        algorithm=algorithm,
        headers={"kid": key_id} if key_id is not None else {},
    )


def token_payload(id_token: str) -> dict[str, Any]:
    return {
        "access_token": "test-access-token",
        "refresh_token": "test-refresh-token",
        "token_type": "Bearer",
        "expires_in": 300,
        "scope": "openid profile email offline_access",
        "id_token": id_token,
    }
