from __future__ import annotations

import base64
import json
import time
from typing import Any

import jwt
import pytest

from alef_id import AlefIDClient, ClientConfig, TokenValidationError
from conftest import (
    CLIENT_ID,
    ISSUER,
    JWKS_URL,
    REDIRECT_URI,
    FakeTransport,
    make_id_token,
)


def validating_client(transport: FakeTransport) -> AlefIDClient:
    return AlefIDClient(
        ClientConfig(issuer=ISSUER, client_id=CLIENT_ID, redirect_uri=REDIRECT_URI),
        transport=transport,
    )


@pytest.mark.security
@pytest.mark.parametrize(
    "overrides",
    [
        {"issuer": "https://evil.test"},
        {"audience": "another-client"},
        {"audience": []},
        {"subject": ""},
        {"expires_at": int(time.time()) - 120},
        {"issued_at": int(time.time()) + 3600},
        {"nonce": "attacker-nonce"},
        {"key_id": "unknown-key"},
        {"key_id": None},
    ],
)
def test_id_token_rejects_invalid_security_claims_and_kid(
    validating_transport: FakeTransport,
    private_pem: bytes,
    overrides: dict[str, Any],
) -> None:
    token = make_id_token(private_pem, **overrides)

    with pytest.raises(TokenValidationError) as caught:
        validating_client(validating_transport).validate_id_token(
            token, expected_nonce="test-nonce"
        )

    assert token not in str(caught.value)


@pytest.mark.security
@pytest.mark.parametrize("claim", ["iss", "aud", "sub", "exp", "iat"])
def test_id_token_requires_registered_claims(
    validating_transport: FakeTransport, private_pem: bytes, claim: str
) -> None:
    token = make_id_token(private_pem, omit_claims=(claim,))

    with pytest.raises(TokenValidationError):
        validating_client(validating_transport).validate_id_token(
            token, expected_nonce="test-nonce"
        )


@pytest.mark.security
def test_id_token_rejects_future_not_before(
    validating_transport: FakeTransport, private_pem: bytes
) -> None:
    token = make_id_token(private_pem, extra_claims={"nbf": int(time.time()) + 3600})

    with pytest.raises(TokenValidationError):
        validating_client(validating_transport).validate_id_token(
            token, expected_nonce="test-nonce"
        )


def test_id_token_accepts_valid_claims_and_returns_immutable_typed_view(
    validating_transport: FakeTransport, private_pem: bytes
) -> None:
    token = make_id_token(private_pem, extra_claims={"auth_time": int(time.time()) - 5})

    claims = validating_client(validating_transport).validate_id_token(
        token, expected_nonce="test-nonce"
    )

    assert claims.issuer == ISSUER
    assert claims.audience == (CLIENT_ID,)
    assert claims.subject == "user-123"
    assert claims.nonce == "test-nonce"
    assert token not in repr(claims)


@pytest.mark.security
def test_id_token_rejects_tampered_signature(
    validating_transport: FakeTransport, private_pem: bytes
) -> None:
    token = make_id_token(private_pem)
    header, payload, signature = token.split(".")
    replacement = "A" if signature[-1] != "A" else "B"
    tampered = f"{header}.{payload}.{signature[:-1]}{replacement}"

    with pytest.raises(TokenValidationError):
        validating_client(validating_transport).validate_id_token(
            tampered, expected_nonce="test-nonce"
        )


@pytest.mark.security
def test_id_token_rejects_symmetric_algorithm_confusion(
    validating_transport: FakeTransport, private_pem: bytes
) -> None:
    now = int(time.time())
    token = jwt.encode(
        {
            "iss": ISSUER,
            "aud": CLIENT_ID,
            "sub": "user-123",
            "iat": now,
            "exp": now + 300,
            "nonce": "test-nonce",
        },
        "attacker-controlled-test-key-with-32-bytes",
        algorithm="HS256",
        headers={"kid": "key-1"},
    )

    with pytest.raises(TokenValidationError):
        validating_client(validating_transport).validate_id_token(
            token, expected_nonce="test-nonce"
        )


@pytest.mark.security
def test_id_token_rejects_alg_none(validating_transport: FakeTransport) -> None:
    now = int(time.time())
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "kid": "key-1"}).encode()).rstrip(
        b"="
    )
    payload = base64.urlsafe_b64encode(
        json.dumps(
            {
                "iss": ISSUER,
                "aud": CLIENT_ID,
                "sub": "user-123",
                "iat": now,
                "exp": now + 300,
                "nonce": "test-nonce",
            }
        ).encode()
    ).rstrip(b"=")
    token = f"{header.decode()}.{payload.decode()}."

    with pytest.raises(TokenValidationError):
        validating_client(validating_transport).validate_id_token(
            token, expected_nonce="test-nonce"
        )


@pytest.mark.security
def test_multiple_audiences_require_authorized_party(
    validating_transport: FakeTransport, private_pem: bytes
) -> None:
    client = validating_client(validating_transport)
    missing_azp = make_id_token(private_pem, audience=[CLIENT_ID, "other-client"])

    with pytest.raises(TokenValidationError):
        client.validate_id_token(missing_azp, expected_nonce="test-nonce")

    wrong_azp = make_id_token(
        private_pem, audience=[CLIENT_ID, "other-client"], extra_claims={"azp": "other-client"}
    )
    with pytest.raises(TokenValidationError):
        client.validate_id_token(wrong_azp, expected_nonce="test-nonce")


def test_multiple_audiences_accept_matching_authorized_party(
    validating_transport: FakeTransport, private_pem: bytes
) -> None:
    token = make_id_token(
        private_pem, audience=[CLIENT_ID, "other-client"], extra_claims={"azp": CLIENT_ID}
    )

    claims = validating_client(validating_transport).validate_id_token(
        token, expected_nonce="test-nonce"
    )

    assert claims.audience == (CLIENT_ID, "other-client")


@pytest.mark.security
def test_duplicate_jwks_kids_fail_closed(
    discovered_transport: FakeTransport, jwks: dict[str, Any], private_pem: bytes
) -> None:
    jwks["keys"].append(dict(jwks["keys"][0]))
    discovered_transport.add_json("GET", JWKS_URL, jwks)

    with pytest.raises(TokenValidationError):
        validating_client(discovered_transport).validate_id_token(
            make_id_token(private_pem), expected_nonce="test-nonce"
        )


def test_unknown_kid_refreshes_jwks_once_for_key_rotation(
    discovered_transport: FakeTransport,
    jwks: dict[str, Any],
    private_pem: bytes,
) -> None:
    discovered_transport.add_json("GET", JWKS_URL, jwks)
    token = make_id_token(private_pem, key_id="key-2")
    rotated = {
        "keys": [dict(jwks["keys"][0], kid="key-2")],
    }
    discovered_transport.add_json("GET", JWKS_URL, rotated)
    client = validating_client(discovered_transport)

    claims = client.validate_id_token(token, expected_nonce="test-nonce")

    assert claims.subject == "user-123"
    jwks_calls = [call for call in discovered_transport.calls if call.url == JWKS_URL]
    assert len(jwks_calls) == 2
