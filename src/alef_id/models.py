from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

from .errors import ConfigurationError


def _validate_url(value: str, *, name: str, allow_query: bool) -> None:
    if not value or any(ord(character) < 33 for character in value):
        raise ConfigurationError(f"{name} must be a non-empty URL without whitespace")
    try:
        parsed = urlsplit(value)
        _ = parsed.port
    except ValueError as exc:
        raise ConfigurationError(f"{name} is invalid") from exc
    if parsed.fragment or parsed.username or parsed.password:
        raise ConfigurationError(f"{name} must not contain credentials or a fragment")
    if not allow_query and parsed.query:
        raise ConfigurationError(f"{name} must not contain a query")
    if parsed.scheme in {"http", "https"}:
        if not parsed.hostname:
            raise ConfigurationError(f"{name} must contain a host")
        is_loopback = parsed.hostname in {"localhost", "127.0.0.1", "::1"}
        if parsed.scheme != "https" and not is_loopback:
            raise ConfigurationError(f"{name} must use HTTPS")
        return
    if name == "issuer" or parsed.scheme in {"data", "file", "javascript"}:
        raise ConfigurationError(f"{name} has an unsupported scheme")
    if not parsed.path:
        raise ConfigurationError(f"{name} must contain a path")


def _string_list(value: Any, *, name: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ConfigurationError(f"Provider metadata {name} must be a string list")
    return tuple(value)


def _revocation_auth_methods(value: Mapping[str, Any]) -> tuple[str, ...]:
    # RFC 8414 marks this field optional. Live ALEF ID discovery currently omits it.
    # When absent, reuse the token-endpoint methods so public clients can still revoke.
    if "revocation_endpoint_auth_methods_supported" not in value:
        return _string_list(
            value.get("token_endpoint_auth_methods_supported"),
            name="token_endpoint_auth_methods_supported",
        )
    return _string_list(
        value.get("revocation_endpoint_auth_methods_supported"),
        name="revocation_endpoint_auth_methods_supported",
    )


@dataclass(frozen=True)
class ClientConfig:
    issuer: str
    client_id: str
    redirect_uri: str
    client_secret: str | None = field(default=None, repr=False)
    scopes: tuple[str, ...] = ("openid", "profile", "email")
    timeout_seconds: float = 10.0
    authorization_ttl_seconds: int = 600

    def __post_init__(self) -> None:
        _validate_url(self.issuer, name="issuer", allow_query=False)
        _validate_url(self.redirect_uri, name="redirect_uri", allow_query=True)
        if not self.client_id or any(ord(character) < 33 for character in self.client_id):
            raise ConfigurationError("client_id must be non-empty and contain no whitespace")
        if self.client_secret is not None and not self.client_secret:
            raise ConfigurationError("client_secret must not be empty")
        if not self.scopes or "openid" not in self.scopes:
            raise ConfigurationError("The openid scope is required")
        if len(set(self.scopes)) != len(self.scopes) or not all(self.scopes):
            raise ConfigurationError("Scopes must be unique and non-empty")
        if (
            not math.isfinite(self.timeout_seconds)
            or self.timeout_seconds <= 0
            or not math.isfinite(self.authorization_ttl_seconds)
            or self.authorization_ttl_seconds <= 0
        ):
            raise ConfigurationError("Timeouts and authorization TTL must be positive and finite")

    @property
    def is_confidential(self) -> bool:
        return self.client_secret is not None

    @property
    def discovery_url(self) -> str:
        return f"{self.issuer.rstrip('/')}/.well-known/openid-configuration"


@dataclass(frozen=True)
class ProviderMetadata:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    userinfo_endpoint: str
    jwks_uri: str
    revocation_endpoint: str
    end_session_endpoint: str | None
    response_types: tuple[str, ...]
    grant_types: tuple[str, ...]
    code_challenge_methods: tuple[str, ...]
    id_token_signing_algorithms: tuple[str, ...]
    token_endpoint_auth_methods: tuple[str, ...]
    revocation_endpoint_auth_methods: tuple[str, ...]
    scopes_supported: tuple[str, ...]

    @classmethod
    def from_dict(cls, value: Mapping[str, Any], *, expected_issuer: str) -> ProviderMetadata:
        endpoints = (
            "authorization_endpoint",
            "token_endpoint",
            "userinfo_endpoint",
            "jwks_uri",
            "revocation_endpoint",
        )
        for name in endpoints:
            endpoint = value.get(name)
            if not isinstance(endpoint, str):
                raise ConfigurationError(f"Provider metadata {name} is required")
            _validate_url(endpoint, name=name, allow_query=True)
        issuer = value.get("issuer")
        if issuer != expected_issuer:
            raise ConfigurationError(
                "Provider discovery issuer does not exactly match configuration"
            )
        end_session = value.get("end_session_endpoint")
        if end_session is not None:
            if not isinstance(end_session, str):
                raise ConfigurationError("Provider end_session_endpoint is invalid")
            _validate_url(end_session, name="end_session_endpoint", allow_query=True)
        metadata = cls(
            issuer=expected_issuer,
            authorization_endpoint=str(value["authorization_endpoint"]),
            token_endpoint=str(value["token_endpoint"]),
            userinfo_endpoint=str(value["userinfo_endpoint"]),
            jwks_uri=str(value["jwks_uri"]),
            revocation_endpoint=str(value["revocation_endpoint"]),
            end_session_endpoint=end_session,
            response_types=_string_list(
                value.get("response_types_supported"), name="response_types_supported"
            ),
            grant_types=_string_list(
                value.get("grant_types_supported"), name="grant_types_supported"
            ),
            code_challenge_methods=_string_list(
                value.get("code_challenge_methods_supported"),
                name="code_challenge_methods_supported",
            ),
            id_token_signing_algorithms=_string_list(
                value.get("id_token_signing_alg_values_supported"),
                name="id_token_signing_alg_values_supported",
            ),
            token_endpoint_auth_methods=_string_list(
                value.get("token_endpoint_auth_methods_supported"),
                name="token_endpoint_auth_methods_supported",
            ),
            revocation_endpoint_auth_methods=_revocation_auth_methods(value),
            scopes_supported=_string_list(
                value.get("scopes_supported", []), name="scopes_supported"
            ),
        )
        if "code" not in metadata.response_types:
            raise ConfigurationError("Provider does not support authorization code flow")
        if not {"authorization_code", "refresh_token"}.issubset(metadata.grant_types):
            raise ConfigurationError("Provider does not support required grant types")
        if metadata.code_challenge_methods != ("S256",):
            raise ConfigurationError("Provider must require S256 PKCE without plain downgrade")
        if metadata.id_token_signing_algorithms != ("RS256",):
            raise ConfigurationError("Provider must publish only RS256 ID-token signatures")
        return metadata


@dataclass(frozen=True)
class AuthorizationTransaction:
    state: str = field(repr=False)
    nonce: str
    code_verifier: str = field(repr=False)
    redirect_uri: str
    scopes: tuple[str, ...]
    expires_at: float


@dataclass(frozen=True)
class AuthorizationRequest:
    url: str = field(repr=False)
    state: str = field(repr=False)
    nonce: str
    expires_at: float


@dataclass(frozen=True)
class IDTokenClaims:
    claims: Mapping[str, Any] = field(repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "claims", MappingProxyType(dict(self.claims)))

    @property
    def subject(self) -> str:
        return str(self.claims["sub"])

    @property
    def issuer(self) -> str:
        return str(self.claims["iss"])

    @property
    def audience(self) -> tuple[str, ...]:
        value = self.claims["aud"]
        return (value,) if isinstance(value, str) else tuple(value)

    @property
    def nonce(self) -> str | None:
        value = self.claims.get("nonce")
        return value if isinstance(value, str) else None

    @property
    def expires_at(self) -> int:
        return int(self.claims["exp"])

    @property
    def issued_at(self) -> int:
        return int(self.claims["iat"])


@dataclass(frozen=True)
class TokenSet:
    access_token: str = field(repr=False)
    token_type: str
    expires_in: int | None
    scopes: tuple[str, ...]
    refresh_token: str | None = field(default=None, repr=False)
    id_token: str | None = field(default=None, repr=False)
    id_token_claims: IDTokenClaims | None = None


@dataclass(frozen=True)
class UserInfo:
    claims: Mapping[str, Any] = field(repr=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "claims", MappingProxyType(dict(self.claims)))

    @property
    def subject(self) -> str:
        return str(self.claims["sub"])
