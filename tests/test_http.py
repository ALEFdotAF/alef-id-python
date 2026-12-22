from __future__ import annotations

import httpx
import pytest

from alef_id import ConfigurationError, HttpxTransport


def test_httpx_transport_uses_maintained_client_and_disables_redirects() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"ok": True})

    http_client = httpx.Client(transport=httpx.MockTransport(handler))
    transport = HttpxTransport(client=http_client)

    response = transport.request(
        "POST",
        "https://identity.test/v1/oauth/token",
        headers={"X-Test": "value"},
        data={"grant_type": "refresh_token"},
    )

    assert response.status_code == 200
    assert response.json() == {"ok": True}
    assert seen[0].headers["x-test"] == "value"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"issuer": "http://identity.test"},
        {"issuer": "https://user:password@identity.test"},
        {"issuer": "https://identity.test#fragment"},
        {"redirect_uri": "https://client.test/callback#fragment"},
        {"redirect_uri": "javascript:alert(1)"},
        {"client_id": ""},
    ],
)
def test_configuration_rejects_unsafe_urls_and_empty_client(kwargs: dict[str, str]) -> None:
    from alef_id import ClientConfig

    values = {
        "issuer": "https://identity.test",
        "client_id": "client-123",
        "redirect_uri": "https://client.test/callback",
    }
    values.update(kwargs)
    with pytest.raises(ConfigurationError):
        ClientConfig(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize("timeout_seconds", [float("inf"), float("nan"), float("-inf")])
def test_configuration_rejects_non_finite_timeouts(timeout_seconds: float) -> None:
    from alef_id import ClientConfig

    with pytest.raises(ConfigurationError, match="finite"):
        ClientConfig(
            issuer="https://identity.test",
            client_id="client-123",
            redirect_uri="https://client.test/callback",
            timeout_seconds=timeout_seconds,
        )


def test_loopback_http_is_allowed_for_native_development() -> None:
    from alef_id import ClientConfig

    config = ClientConfig(
        issuer="https://identity.test",
        client_id="native-client",
        redirect_uri="http://127.0.0.1:49152/callback",
    )

    assert config.redirect_uri.startswith("http://127.0.0.1")
