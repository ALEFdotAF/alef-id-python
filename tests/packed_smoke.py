from __future__ import annotations

import base64
import time
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import alef_id
from alef_id import AlefIDClient, ClientConfig, HttpxTransport

ISSUER = "https://identity.test"
REDIRECT = "https://client.test/callback"
CLIENT_ID = "packed-client"


def base64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode("ascii")


def main() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    numbers = key.public_key().public_numbers()
    jwks = {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": "packed-key",
                "n": base64url(numbers.n.to_bytes(256, "big")),
                "e": base64url(numbers.e.to_bytes(3, "big")),
            }
        ]
    }
    metadata = {
        "issuer": ISSUER,
        "authorization_endpoint": f"{ISSUER}/v1/oauth/authorize",
        "token_endpoint": f"{ISSUER}/v1/oauth/token",
        "userinfo_endpoint": f"{ISSUER}/v1/oauth/userinfo",
        "jwks_uri": f"{ISSUER}/v1/oauth/jwks",
        "revocation_endpoint": f"{ISSUER}/v1/oauth/revoke",
        "end_session_endpoint": f"{ISSUER}/v1/oauth/logout",
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "token_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
        "revocation_endpoint_auth_methods_supported": ["none", "client_secret_basic"],
        "scopes_supported": ["openid", "profile", "offline_access"],
    }
    context: dict[str, Any] = {"nonce": "", "challenge": "", "token_requests": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            return httpx.Response(200, json=metadata)
        if path == "/v1/oauth/jwks":
            return httpx.Response(200, json=jwks)
        if path == "/v1/oauth/userinfo":
            assert request.headers["Authorization"] == "Bearer packed-access"
            return httpx.Response(200, json={"sub": "packed-user", "name": "Packed User"})
        if path == "/v1/oauth/revoke":
            form = parse_qs(request.content.decode("ascii"))
            assert form["client_id"] == [CLIENT_ID]
            assert "client_secret" not in form
            assert form["token"][0] in {"packed-access", "packed-refresh"}
            return httpx.Response(200, json={})
        if path == "/v1/oauth/token":
            context["token_requests"] += 1
            form = parse_qs(request.content.decode("ascii"))
            assert form["client_id"] == [CLIENT_ID]
            assert "client_secret" not in form
            if form["grant_type"] == ["authorization_code"]:
                assert form["redirect_uri"] == [REDIRECT]
                from alef_id import code_challenge_s256

                assert code_challenge_s256(form["code_verifier"][0]) == context["challenge"]
            else:
                assert form["grant_type"] == ["refresh_token"]
                assert form["refresh_token"] == ["packed-refresh"]
            now = int(time.time())
            claims = {
                "iss": ISSUER,
                "aud": CLIENT_ID,
                "sub": "packed-user",
                "iat": now,
                "exp": now + 300,
            }
            if form["grant_type"] == ["authorization_code"]:
                claims["nonce"] = context["nonce"]
            id_token = jwt.encode(
                claims,
                private_pem,
                algorithm="RS256",
                headers={"kid": "packed-key"},
            )
            return httpx.Response(
                200,
                json={
                    "access_token": "packed-access",
                    "refresh_token": "packed-refresh",
                    "token_type": "Bearer",
                    "expires_in": 300,
                    "scope": "openid profile offline_access",
                    "id_token": id_token,
                },
            )
        return httpx.Response(404, json={"error": "not_found"})

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    client = AlefIDClient(
        ClientConfig(
            issuer=ISSUER,
            client_id=CLIENT_ID,
            redirect_uri=REDIRECT,
            scopes=("openid", "profile", "offline_access"),
        ),
        transport=HttpxTransport(client=http_client),
    )
    authorization = client.create_authorization_url()
    context["nonce"] = authorization.nonce
    context["challenge"] = parse_qs(urlsplit(authorization.url).query)["code_challenge"][0]
    callback = f"{REDIRECT}?{urlencode({'code': 'packed-code', 'state': authorization.state})}"
    tokens = client.exchange_code(callback)
    assert tokens.id_token_claims is not None
    assert tokens.id_token_claims.subject == "packed-user"
    userinfo = client.userinfo(tokens.access_token, expected_subject="packed-user")
    assert userinfo.subject == "packed-user"
    refreshed = client.refresh(tokens.refresh_token or "")
    assert refreshed.id_token_claims is not None
    client.logout(refresh_token=refreshed.refresh_token, access_token=refreshed.access_token)
    assert context["token_requests"] == 2
    assert alef_id.__version__ == "0.1.0"
    assert "site-packages" in Path(alef_id.__file__).parts
    print(f"Packed artifact smoke passed from {alef_id.__file__}")


if __name__ == "__main__":
    main()
