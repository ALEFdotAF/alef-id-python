from __future__ import annotations

import base64
import re
import secrets
import threading
import time
from collections.abc import Mapping
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit, urlunsplit

from .errors import (
    ConfigurationError,
    InvalidCallbackError,
    OAuthError,
    TokenValidationError,
    TransportError,
)
from .http import HttpResponse, HttpTransport, HttpxTransport
from .models import (
    AuthorizationRequest,
    AuthorizationTransaction,
    ClientConfig,
    IDTokenClaims,
    ProviderMetadata,
    TokenSet,
    UserInfo,
)
from .pkce import generate_pkce
from .store import AuthorizationStore, InMemoryAuthorizationStore
from .validation import TokenValidator

_MAX_RESPONSE_BYTES = 1_048_576
_ERROR_CODE = re.compile(r"^[A-Za-z0-9_-]+$")
_RESERVED_AUTHORIZATION_PARAMETERS = {
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
}
_CALLBACK_PARAMETERS = {"code", "state", "error", "error_description", "error_uri", "iss"}


class AlefIDClient:
    def __init__(
        self,
        config: ClientConfig,
        *,
        transport: HttpTransport | None = None,
        store: AuthorizationStore | None = None,
    ) -> None:
        self._config = config
        self._transport = transport or HttpxTransport(timeout=config.timeout_seconds)
        self._store = store or InMemoryAuthorizationStore()
        self._metadata: ProviderMetadata | None = None
        self._validator: TokenValidator | None = None
        self._metadata_lock = threading.Lock()

    def __enter__(self) -> AlefIDClient:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def close(self) -> None:
        close = getattr(self._transport, "close", None)
        if callable(close):
            close()

    def discover(self, *, force_refresh: bool = False) -> ProviderMetadata:
        with self._metadata_lock:
            if self._metadata is not None and not force_refresh:
                return self._metadata
            document = self._request_json("GET", self._config.discovery_url)
            metadata = ProviderMetadata.from_dict(document, expected_issuer=self._config.issuer)
            required_method = "client_secret_basic" if self._config.is_confidential else "none"
            if required_method not in metadata.token_endpoint_auth_methods:
                raise ConfigurationError(
                    "Provider does not support the configured client authentication"
                )
            if required_method not in metadata.revocation_endpoint_auth_methods:
                raise ConfigurationError(
                    "Provider does not support the configured revocation authentication"
                )
            self._metadata = metadata
            self._validator = TokenValidator(
                metadata,
                self._config.client_id,
                self._transport,
            )
            return metadata

    def create_authorization_url(
        self,
        *,
        scopes: tuple[str, ...] | None = None,
        extra_parameters: Mapping[str, str] | None = None,
    ) -> AuthorizationRequest:
        metadata = self.discover()
        requested_scopes = scopes or self._config.scopes
        if "openid" not in requested_scopes or len(set(requested_scopes)) != len(requested_scopes):
            raise ConfigurationError("Authorization scopes must be unique and include openid")
        if metadata.scopes_supported and not set(requested_scopes).issubset(
            metadata.scopes_supported
        ):
            raise ConfigurationError("Authorization scopes are not supported by the provider")
        parameters = dict(extra_parameters or {})
        for name, value in parameters.items():
            lowered = name.lower()
            if (
                lowered in _RESERVED_AUTHORIZATION_PARAMETERS
                or "token" in lowered
                or "secret" in lowered
                or lowered == "code_verifier"
                or not value
            ):
                raise ConfigurationError("Authorization parameter override is not allowed")
        state = secrets.token_urlsafe(32)
        nonce = secrets.token_urlsafe(32)
        pkce = generate_pkce()
        expires_at = time.time() + self._config.authorization_ttl_seconds
        transaction = AuthorizationTransaction(
            state=state,
            nonce=nonce,
            code_verifier=pkce.verifier,
            redirect_uri=self._config.redirect_uri,
            scopes=requested_scopes,
            expires_at=expires_at,
        )
        self._store.save(transaction)
        query = {
            "response_type": "code",
            "client_id": self._config.client_id,
            "redirect_uri": transaction.redirect_uri,
            "scope": " ".join(requested_scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": pkce.challenge,
            "code_challenge_method": "S256",
            **parameters,
        }
        return AuthorizationRequest(
            url=self._with_query(metadata.authorization_endpoint, query),
            state=state,
            nonce=nonce,
            expires_at=expires_at,
        )

    def exchange_code(self, callback_url: str) -> TokenSet:
        parameters = self._callback_parameters(callback_url)
        state = parameters.get("state")
        if not state:
            raise InvalidCallbackError("Authorization callback state is missing")
        # Validate the callback before consuming state so a mismatched redirect or
        # issuer cannot burn a still-valid login transaction.
        self._validate_callback_redirect(callback_url, self._config.redirect_uri, parameters)
        if "iss" in parameters and parameters["iss"] != self._config.issuer:
            raise InvalidCallbackError("Authorization response issuer does not match")
        transaction = self._store.consume(state)
        if transaction is None:
            raise InvalidCallbackError(
                "Authorization callback is invalid, expired, or already used"
            )
        if transaction.redirect_uri != self._config.redirect_uri:
            raise InvalidCallbackError("Authorization callback redirect does not exactly match")
        if "error" in parameters:
            error = parameters["error"]
            raise OAuthError(error if _ERROR_CODE.fullmatch(error) else "invalid_response")
        code = parameters.get("code")
        if not code or len(code) > 2048:
            raise InvalidCallbackError("Authorization code is missing or invalid")
        metadata = self.discover()
        document = self._request_json(
            "POST",
            metadata.token_endpoint,
            data=self._client_form(
                {
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": transaction.redirect_uri,
                    "code_verifier": transaction.code_verifier,
                }
            ),
            headers=self._client_auth_headers(),
        )
        tokens = self._parse_token_set(document)
        if tokens.id_token is None:
            raise TokenValidationError("OpenID authorization response did not contain an ID token")
        claims = self._get_validator().validate(tokens.id_token, expected_nonce=transaction.nonce)
        return TokenSet(
            access_token=tokens.access_token,
            token_type=tokens.token_type,
            expires_in=tokens.expires_in,
            scopes=tokens.scopes,
            refresh_token=tokens.refresh_token,
            id_token=tokens.id_token,
            id_token_claims=claims,
        )

    def refresh(self, refresh_token: str, *, expected_nonce: str | None = None) -> TokenSet:
        if not refresh_token:
            raise ValueError("A refresh token is required")
        metadata = self.discover()
        document = self._request_json(
            "POST",
            metadata.token_endpoint,
            data=self._client_form({"grant_type": "refresh_token", "refresh_token": refresh_token}),
            headers=self._client_auth_headers(),
        )
        tokens = self._parse_token_set(document)
        claims = None
        if tokens.id_token is not None:
            claims = self._get_validator().validate(tokens.id_token, expected_nonce=expected_nonce)
        return TokenSet(
            access_token=tokens.access_token,
            token_type=tokens.token_type,
            expires_in=tokens.expires_in,
            scopes=tokens.scopes,
            refresh_token=tokens.refresh_token or refresh_token,
            id_token=tokens.id_token,
            id_token_claims=claims,
        )

    def validate_id_token(self, token: str, *, expected_nonce: str) -> IDTokenClaims:
        if not token or not expected_nonce:
            raise TokenValidationError("ID token and expected nonce are required")
        self.discover()
        return self._get_validator().validate(token, expected_nonce=expected_nonce)

    def userinfo(self, access_token: str, *, expected_subject: str) -> UserInfo:
        if not access_token or not expected_subject:
            raise ValueError("Access token and expected subject are required")
        metadata = self.discover()
        document = self._request_json(
            "GET",
            metadata.userinfo_endpoint,
            headers={"Authorization": f"Bearer {access_token}"},
        )
        subject = document.get("sub")
        if not isinstance(subject, str) or not subject:
            raise TokenValidationError("UserInfo response has no valid subject")
        if subject != expected_subject:
            raise TokenValidationError("UserInfo subject does not match the ID token")
        return UserInfo(document)

    def revoke(self, token: str, *, token_type_hint: str | None = None) -> None:
        if not token:
            raise ValueError("A token is required")
        if token_type_hint not in {None, "access_token", "refresh_token"}:
            raise ValueError("Invalid token type hint")
        metadata = self.discover()
        data = {"token": token}
        if token_type_hint is not None:
            data["token_type_hint"] = token_type_hint
        response = self._request(
            "POST",
            metadata.revocation_endpoint,
            data=self._client_form(data),
            headers=self._client_auth_headers(),
        )
        if response.status_code != 200:
            self._raise_oauth_error(response)

    def logout(
        self,
        *,
        refresh_token: str | None = None,
        access_token: str | None = None,
    ) -> None:
        if not refresh_token and not access_token:
            raise ValueError("At least one token is required for logout")
        if refresh_token:
            self.revoke(refresh_token, token_type_hint="refresh_token")
        if access_token:
            self.revoke(access_token, token_type_hint="access_token")

    def _get_validator(self) -> TokenValidator:
        self.discover()
        if self._validator is None:
            raise ConfigurationError("Token validator is not initialized")
        return self._validator

    def _client_form(self, data: dict[str, str]) -> dict[str, str]:
        if self._config.is_confidential:
            return data
        return {**data, "client_id": self._config.client_id}

    def _client_auth_headers(self) -> dict[str, str]:
        if self._config.client_secret is None:
            return {}
        credentials = (
            f"{quote(self._config.client_id, safe='')}:{quote(self._config.client_secret, safe='')}"
        )
        encoded = base64.b64encode(credentials.encode("utf-8")).decode("ascii")
        return {"Authorization": f"Basic {encoded}"}

    def _request_json(
        self,
        method: str,
        url: str,
        *,
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        response = self._request(method, url, data=data, headers=headers)
        if not 200 <= response.status_code < 300:
            self._raise_oauth_error(response)
        try:
            document = response.json()
        except (ValueError, UnicodeError) as exc:
            raise TransportError("ALEF ID returned an invalid JSON response") from exc
        if not isinstance(document, dict):
            raise TransportError("ALEF ID returned an invalid JSON object")
        return document

    def _request(
        self,
        method: str,
        url: str,
        *,
        data: dict[str, str] | None = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        request_headers = {"Accept": "application/json", **(headers or {})}
        if data is not None:
            request_headers["Content-Type"] = "application/x-www-form-urlencoded"
        try:
            response = self._transport.request(method, url, headers=request_headers, data=data)
        except Exception as exc:
            raise TransportError("ALEF ID HTTP request failed") from exc
        if len(response.content) > _MAX_RESPONSE_BYTES:
            raise TransportError("ALEF ID response exceeded the size limit")
        return response

    @staticmethod
    def _raise_oauth_error(response: HttpResponse) -> None:
        error = "server_error" if response.status_code >= 500 else "invalid_request"
        try:
            document = response.json()
            candidate = document.get("error") if isinstance(document, dict) else None
            if isinstance(candidate, str) and _ERROR_CODE.fullmatch(candidate):
                error = candidate
        except (ValueError, UnicodeError):
            pass
        raise OAuthError(error, status_code=response.status_code)

    @staticmethod
    def _parse_token_set(document: Mapping[str, Any]) -> TokenSet:
        access_token = document.get("access_token")
        token_type = document.get("token_type")
        expires_in = document.get("expires_in")
        scope = document.get("scope", "")
        refresh_token = document.get("refresh_token")
        id_token = document.get("id_token")
        if not isinstance(access_token, str) or not access_token:
            raise TokenValidationError("Token response has no access token")
        if not isinstance(token_type, str) or token_type.lower() != "bearer":
            raise TokenValidationError("Token response has an unsupported token type")
        if expires_in is not None and (type(expires_in) is not int or expires_in <= 0):
            raise TokenValidationError("Token response has an invalid expiry")
        if not isinstance(scope, str):
            raise TokenValidationError("Token response has an invalid scope")
        for token in (refresh_token, id_token):
            if token is not None and (not isinstance(token, str) or not token):
                raise TokenValidationError("Token response contains an invalid token")
        return TokenSet(
            access_token=access_token,
            token_type="Bearer",
            expires_in=expires_in,
            scopes=tuple(scope.split()),
            refresh_token=refresh_token,
            id_token=id_token,
        )

    @staticmethod
    def _callback_parameters(callback_url: str) -> dict[str, str]:
        try:
            parsed = urlsplit(callback_url)
            pairs = parse_qsl(
                parsed.query,
                keep_blank_values=True,
                strict_parsing=True,
                max_num_fields=50,
            )
        except ValueError as exc:
            raise InvalidCallbackError("Authorization callback is invalid") from exc
        if parsed.fragment or len({name for name, _ in pairs}) != len(pairs):
            raise InvalidCallbackError(
                "Authorization callback has duplicate parameters or a fragment"
            )
        return dict(pairs)

    @staticmethod
    def _validate_callback_redirect(
        callback_url: str, redirect_uri: str, parameters: dict[str, str]
    ) -> None:
        actual = urlsplit(callback_url)
        expected = urlsplit(redirect_uri)
        actual_base = urlunsplit((actual.scheme, actual.netloc, actual.path, "", ""))
        expected_base = urlunsplit((expected.scheme, expected.netloc, expected.path, "", ""))
        if actual_base != expected_base:
            raise InvalidCallbackError("Authorization callback redirect does not exactly match")
        try:
            expected_pairs = parse_qsl(
                expected.query,
                keep_blank_values=True,
                strict_parsing=True,
                max_num_fields=50,
            )
        except ValueError as exc:
            raise InvalidCallbackError("Registered callback query is invalid") from exc
        if len({name for name, _ in expected_pairs}) != len(expected_pairs):
            raise InvalidCallbackError("Registered callback query is invalid")
        expected_parameters = dict(expected_pairs)
        allowed = _CALLBACK_PARAMETERS | set(expected_parameters)
        if any(name not in allowed for name in parameters) or any(
            parameters.get(name) != value for name, value in expected_parameters.items()
        ):
            raise InvalidCallbackError("Authorization callback query does not exactly match")

    @staticmethod
    def _with_query(endpoint: str, parameters: dict[str, str]) -> str:
        parsed = urlsplit(endpoint)
        existing = parse_qsl(parsed.query, keep_blank_values=True)
        query = urlencode([*existing, *parameters.items()])
        return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, query, ""))
