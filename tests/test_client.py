from __future__ import annotations

import base64
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest

from alef_id import (
    AlefIDClient,
    ClientConfig,
    ConfigurationError,
    HttpResponse,
    InvalidCallbackError,
    OAuthError,
    TokenValidationError,
    TransportError,
)
from conftest import (
    CLIENT_ID,
    DISCOVERY_URL,
    ISSUER,
    REDIRECT_URI,
    TOKEN_URL,
    FakeTransport,
    make_id_token,
    token_payload,
)


def callback_url(state: str, *, code: str = "authorization-code") -> str:
    separator = "&" if "?" in REDIRECT_URI else "?"
    return f"{REDIRECT_URI}{separator}{urlencode({'code': code, 'state': state, 'iss': ISSUER})}"


def prepare_exchange(
    client: AlefIDClient,
    transport: FakeTransport,
    private_pem: bytes,
    nonce: str | None = None,
) -> tuple[str, str]:
    authorization = client.create_authorization_url()
    expected_nonce = nonce or authorization.nonce
    id_token = make_id_token(private_pem, nonce=expected_nonce)
    transport.add_json("POST", TOKEN_URL, token_payload(id_token))
    return authorization.state, id_token


def test_discovery_requires_exact_issuer_and_algf_capabilities(
    transport: FakeTransport, metadata: dict[str, Any], config: ClientConfig
) -> None:
    metadata["issuer"] = f"{ISSUER}/other"
    transport.add_json("GET", DISCOVERY_URL, metadata)

    with pytest.raises(ConfigurationError, match="discovery"):
        AlefIDClient(config, transport=transport).discover()


def test_discovery_accepts_live_alef_metadata_without_revocation_auth_methods(
    transport: FakeTransport, metadata: dict[str, Any], config: ClientConfig
) -> None:
    metadata.pop("revocation_endpoint_auth_methods_supported")
    transport.add_json("GET", DISCOVERY_URL, metadata)

    discovered = AlefIDClient(config, transport=transport).discover()

    assert discovered.issuer == ISSUER
    assert "none" in discovered.revocation_endpoint_auth_methods
    assert "client_secret_basic" in discovered.revocation_endpoint_auth_methods


def test_discovery_rejects_advertised_revocation_methods_that_omit_client_auth(
    transport: FakeTransport, metadata: dict[str, Any], config: ClientConfig
) -> None:
    metadata["revocation_endpoint_auth_methods_supported"] = ["client_secret_post"]
    transport.add_json("GET", DISCOVERY_URL, metadata)

    with pytest.raises(ConfigurationError, match="revocation"):
        AlefIDClient(config, transport=transport).discover()


@pytest.mark.parametrize(
    "field,value",
    [
        ("code_challenge_methods_supported", ["plain"]),
        ("id_token_signing_alg_values_supported", ["HS256"]),
        ("response_types_supported", ["id_token"]),
        ("token_endpoint", "http://identity.test/v1/oauth/token"),
    ],
)
def test_discovery_rejects_unsafe_metadata(
    transport: FakeTransport,
    metadata: dict[str, Any],
    config: ClientConfig,
    field: str,
    value: Any,
) -> None:
    metadata[field] = value
    transport.add_json("GET", DISCOVERY_URL, metadata)

    with pytest.raises(ConfigurationError):
        AlefIDClient(config, transport=transport).discover()


def test_authorization_url_uses_code_s256_state_nonce_and_exact_redirect(
    client: AlefIDClient, discovered_transport: FakeTransport
) -> None:
    first = client.create_authorization_url()
    second = client.create_authorization_url()
    query = parse_qs(urlsplit(first.url).query, strict_parsing=True)

    assert query["response_type"] == ["code"]
    assert query["client_id"] == [CLIENT_ID]
    assert query["redirect_uri"] == [REDIRECT_URI]
    assert query["code_challenge_method"] == ["S256"]
    assert query["state"] == [first.state]
    assert query["nonce"] == [first.nonce]
    assert len(query["code_challenge"][0]) == 43
    assert first.state != second.state
    assert first.nonce != second.nonce
    assert first.url != second.url
    assert len(discovered_transport.calls) == 1


@pytest.mark.security
def test_authorization_url_does_not_contain_tokens_or_client_secret(client: AlefIDClient) -> None:
    authorization = client.create_authorization_url()

    assert "access_token" not in authorization.url
    assert "refresh_token" not in authorization.url
    assert "id_token" not in authorization.url
    assert "client_secret" not in authorization.url


def test_authorization_rejects_parameter_overrides(client: AlefIDClient) -> None:
    with pytest.raises(ConfigurationError):
        client.create_authorization_url(extra_parameters={"redirect_uri": "https://evil.test"})


def test_exchange_code_consumes_state_and_returns_typed_validated_tokens(
    validating_transport: FakeTransport,
    config: ClientConfig,
    private_pem: bytes,
) -> None:
    client = AlefIDClient(config, transport=validating_transport)
    state, id_token = prepare_exchange(client, validating_transport, private_pem)

    tokens = client.exchange_code(callback_url(state))

    assert tokens.access_token == "test-access-token"
    assert tokens.refresh_token == "test-refresh-token"
    assert tokens.id_token == id_token
    assert tokens.id_token_claims is not None
    assert tokens.id_token_claims.subject == "user-123"
    assert tokens.scopes == ("openid", "profile", "email", "offline_access")
    assert tokens.access_token not in repr(tokens)
    assert tokens.refresh_token not in repr(tokens)
    assert tokens.id_token not in repr(tokens)
    request = next(call for call in validating_transport.calls if call.method == "POST")
    assert request.data is not None
    assert request.data["grant_type"] == "authorization_code"
    assert request.data["redirect_uri"] == REDIRECT_URI
    assert request.data["client_id"] == CLIENT_ID
    assert len(request.data["code_verifier"]) >= 43
    assert "client_secret" not in request.data
    assert "Authorization" not in request.headers


@pytest.mark.security
def test_state_is_single_use_and_replay_does_not_redeem_code(
    validating_transport: FakeTransport,
    config: ClientConfig,
    private_pem: bytes,
) -> None:
    client = AlefIDClient(config, transport=validating_transport)
    state, _ = prepare_exchange(client, validating_transport, private_pem)
    client.exchange_code(callback_url(state))
    calls = len(validating_transport.calls)

    with pytest.raises(InvalidCallbackError):
        client.exchange_code(callback_url(state))

    assert len(validating_transport.calls) == calls


@pytest.mark.security
@pytest.mark.parametrize(
    "mutate",
    [
        lambda url: url.replace("client.test", "evil.test"),
        lambda url: url.replace("/callback", "/other"),
        lambda url: url.replace("tenant=acme", "tenant=other"),
        lambda url: url.replace("tenant=acme&", ""),
        lambda url: url + "&state=duplicate",
        lambda url: url + "#code=fragment-code",
        lambda url: url.replace("iss=https%3A%2F%2Fidentity.test", "iss=https%3A%2F%2Fevil.test"),
    ],
)
def test_callback_requires_exact_registered_redirect_and_issuer(
    client: AlefIDClient, mutate: Any
) -> None:
    authorization = client.create_authorization_url()
    callback = mutate(callback_url(authorization.state))

    with pytest.raises(InvalidCallbackError):
        client.exchange_code(callback)


@pytest.mark.security
def test_mismatched_callback_does_not_consume_authorization_state(
    validating_transport: FakeTransport,
    config: ClientConfig,
    private_pem: bytes,
) -> None:
    client = AlefIDClient(config, transport=validating_transport)
    state, _ = prepare_exchange(client, validating_transport, private_pem)
    mismatched = callback_url(state).replace("client.test", "evil.test")

    with pytest.raises(InvalidCallbackError, match="redirect"):
        client.exchange_code(mismatched)

    tokens = client.exchange_code(callback_url(state))
    assert tokens.id_token_claims is not None
    assert tokens.id_token_claims.subject == "user-123"


@pytest.mark.security
def test_issuer_mismatch_does_not_consume_authorization_state(
    validating_transport: FakeTransport,
    config: ClientConfig,
    private_pem: bytes,
) -> None:
    client = AlefIDClient(config, transport=validating_transport)
    state, _ = prepare_exchange(client, validating_transport, private_pem)
    mismatched = callback_url(state).replace(
        "iss=https%3A%2F%2Fidentity.test", "iss=https%3A%2F%2Fevil.test"
    )

    with pytest.raises(InvalidCallbackError, match="issuer"):
        client.exchange_code(mismatched)

    tokens = client.exchange_code(callback_url(state))
    assert tokens.access_token == "test-access-token"


def test_provider_error_consumes_state_without_token_request(
    client: AlefIDClient, discovered_transport: FakeTransport
) -> None:
    authorization = client.create_authorization_url()
    callback = f"{REDIRECT_URI}&error=access_denied&state={authorization.state}"

    with pytest.raises(OAuthError) as caught:
        client.exchange_code(callback)

    assert caught.value.error == "access_denied"
    assert not any(call.method == "POST" for call in discovered_transport.calls)
    with pytest.raises(InvalidCallbackError):
        client.exchange_code(callback)


def test_missing_nonce_is_rejected(
    validating_transport: FakeTransport,
    config: ClientConfig,
    private_pem: bytes,
) -> None:
    client = AlefIDClient(config, transport=validating_transport)
    authorization = client.create_authorization_url()
    id_token = make_id_token(private_pem, extra_claims={"nonce": None})
    validating_transport.add_json("POST", TOKEN_URL, token_payload(id_token))

    with pytest.raises(TokenValidationError):
        client.exchange_code(callback_url(authorization.state))


def test_refresh_uses_refresh_grant_without_expanding_scope(
    validating_transport: FakeTransport,
    config: ClientConfig,
    private_pem: bytes,
) -> None:
    id_token = make_id_token(private_pem, extra_claims={"nonce": None})
    validating_transport.add_json("POST", TOKEN_URL, token_payload(id_token))
    client = AlefIDClient(config, transport=validating_transport)
    client.discover()

    tokens = client.refresh("current-refresh-token")

    assert tokens.access_token == "test-access-token"
    request = next(call for call in validating_transport.calls if call.method == "POST")
    assert request.data == {
        "grant_type": "refresh_token",
        "refresh_token": "current-refresh-token",
        "client_id": CLIENT_ID,
    }


def test_userinfo_uses_bearer_header_and_checks_subject(
    discovered_transport: FakeTransport, config: ClientConfig
) -> None:
    endpoint = f"{ISSUER}/v1/oauth/userinfo"
    discovered_transport.add_json("GET", endpoint, {"sub": "user-123", "name": "Alef User"})
    client = AlefIDClient(config, transport=discovered_transport)

    userinfo = client.userinfo("access-secret", expected_subject="user-123")

    assert userinfo.subject == "user-123"
    assert userinfo.claims["name"] == "Alef User"
    request = discovered_transport.calls[-1]
    assert request.headers["Authorization"] == "Bearer access-secret"
    assert request.data is None
    discovered_transport.add_json("GET", endpoint, {"sub": "different-user"})
    with pytest.raises(TokenValidationError):
        client.userinfo("access-secret", expected_subject="user-123")


def test_revoke_and_logout_send_tokens_only_in_form_bodies(
    discovered_transport: FakeTransport, config: ClientConfig
) -> None:
    endpoint = f"{ISSUER}/v1/oauth/revoke"
    for _ in range(3):
        discovered_transport.add_response(
            "POST", endpoint, HttpResponse(status_code=200, headers={}, content=b"{}")
        )
    client = AlefIDClient(config, transport=discovered_transport)

    client.revoke("access-secret", token_type_hint="access_token")
    client.logout(refresh_token="refresh-secret", access_token="access-secret")

    requests = [call for call in discovered_transport.calls if call.method == "POST"]
    assert requests[0].data == {
        "token": "access-secret",
        "token_type_hint": "access_token",
        "client_id": CLIENT_ID,
    }
    assert requests[1].data is not None
    assert requests[1].data["token"] == "refresh-secret"
    assert requests[2].data is not None
    assert requests[2].data["token"] == "access-secret"
    assert all("token" not in call.url for call in requests)


def test_confidential_client_uses_basic_auth_and_never_logs_secret(
    transport: FakeTransport, metadata: dict[str, Any]
) -> None:
    config = ClientConfig(
        issuer=ISSUER,
        client_id=CLIENT_ID,
        redirect_uri=REDIRECT_URI,
        client_secret="test-only-client-secret",
    )
    transport.add_json("GET", DISCOVERY_URL, metadata)
    transport.add_json(
        "POST",
        TOKEN_URL,
        {
            "access_token": "access-secret",
            "token_type": "Bearer",
            "expires_in": 300,
            "scope": "openid",
        },
    )
    client = AlefIDClient(config, transport=transport)
    client.discover()

    client.refresh("refresh-secret")

    request = transport.calls[-1]
    expected = base64.b64encode(f"{CLIENT_ID}:test-only-client-secret".encode()).decode("ascii")
    assert request.headers["Authorization"] == f"Basic {expected}"
    assert request.data is not None
    assert "client_secret" not in request.data
    assert "test-only-client-secret" not in repr(config)
    assert "refresh-secret" not in repr(client)


def test_oauth_errors_do_not_echo_response_bodies_or_tokens(
    discovered_transport: FakeTransport, config: ClientConfig
) -> None:
    discovered_transport.add_json(
        "POST",
        TOKEN_URL,
        {"error": "invalid_grant", "error_description": "do-not-echo-refresh-secret"},
        status=400,
    )
    client = AlefIDClient(config, transport=discovered_transport)
    client.discover()

    with pytest.raises(OAuthError) as caught:
        client.refresh("refresh-secret")

    assert caught.value.error == "invalid_grant"
    assert "refresh-secret" not in str(caught.value)
    assert "do-not-echo" not in str(caught.value)


def test_transport_errors_are_redacted(
    discovered_transport: FakeTransport, config: ClientConfig
) -> None:
    client = AlefIDClient(config, transport=discovered_transport)
    client.discover()
    discovered_transport.error = RuntimeError("request contained refresh-secret")

    with pytest.raises(TransportError) as caught:
        client.refresh("refresh-secret")

    assert "refresh-secret" not in str(caught.value)
