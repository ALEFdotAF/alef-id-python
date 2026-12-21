from __future__ import annotations

import hmac
import json
import threading
import time
from typing import Any

import jwt

from .errors import TokenValidationError, TransportError
from .http import HttpTransport
from .models import IDTokenClaims, ProviderMetadata

_MAX_JWKS_BYTES = 1_048_576


class TokenValidator:
    def __init__(
        self,
        metadata: ProviderMetadata,
        client_id: str,
        transport: HttpTransport,
        *,
        leeway_seconds: int = 60,
        jwks_ttl_seconds: int = 300,
    ) -> None:
        self._metadata = metadata
        self._client_id = client_id
        self._transport = transport
        self._leeway_seconds = leeway_seconds
        self._jwks_ttl_seconds = jwks_ttl_seconds
        self._jwks: jwt.PyJWKSet | None = None
        self._jwks_fetched_at = 0.0
        self._lock = threading.Lock()

    def validate(self, token: str, *, expected_nonce: str | None) -> IDTokenClaims:
        try:
            header = jwt.get_unverified_header(token)
        except jwt.PyJWTError as exc:
            raise TokenValidationError("ID token validation failed") from exc
        if header.get("alg") != "RS256":
            raise TokenValidationError("ID token validation failed")
        key_id = header.get("kid")
        if not isinstance(key_id, str) or not key_id:
            raise TokenValidationError("ID token validation failed")
        key = self._select_key(key_id)
        if key is None:
            try:
                key = self._select_key(key_id, force_refresh=True)
            except TransportError as exc:
                raise TokenValidationError("ID token validation failed") from exc
        if key is None:
            raise TokenValidationError("ID token validation failed")
        try:
            claims = jwt.decode(
                token,
                key=key.key,
                algorithms=["RS256"],
                audience=self._client_id,
                issuer=self._metadata.issuer,
                leeway=self._leeway_seconds,
                options={
                    "require": ["exp", "iat", "iss", "aud", "sub"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iat": True,
                    "verify_nbf": True,
                    "verify_aud": True,
                    "verify_iss": True,
                    "strict_aud": False,
                },
            )
        except jwt.PyJWTError as exc:
            raise TokenValidationError("ID token validation failed") from exc
        self._validate_claims(claims, expected_nonce=expected_nonce)
        return IDTokenClaims(claims)

    def _validate_claims(self, claims: dict[str, Any], *, expected_nonce: str | None) -> None:
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject:
            raise TokenValidationError("ID token validation failed")
        if type(claims.get("exp")) is not int or type(claims.get("iat")) is not int:
            raise TokenValidationError("ID token validation failed")
        audience = claims.get("aud")
        if isinstance(audience, str):
            audiences = (audience,)
        elif isinstance(audience, list) and all(isinstance(item, str) for item in audience):
            audiences = tuple(audience)
        else:
            raise TokenValidationError("ID token validation failed")
        if not audiences or self._client_id not in audiences:
            raise TokenValidationError("ID token validation failed")
        authorized_party = claims.get("azp")
        if len(audiences) > 1 and authorized_party != self._client_id:
            raise TokenValidationError("ID token validation failed")
        if authorized_party is not None and authorized_party != self._client_id:
            raise TokenValidationError("ID token validation failed")
        if expected_nonce is not None:
            nonce = claims.get("nonce")
            if not isinstance(nonce, str) or not hmac.compare_digest(nonce, expected_nonce):
                raise TokenValidationError("ID token validation failed")

    def _select_key(self, key_id: str, *, force_refresh: bool = False) -> Any | None:
        with self._lock:
            expired = time.monotonic() - self._jwks_fetched_at >= self._jwks_ttl_seconds
            if self._jwks is None or force_refresh or expired:
                self._jwks = self._fetch_jwks()
                self._jwks_fetched_at = time.monotonic()
            matches = [key for key in self._jwks.keys if key.key_id == key_id]
        if len(matches) != 1:
            return None
        return matches[0]

    def _fetch_jwks(self) -> jwt.PyJWKSet:
        try:
            response = self._transport.request(
                "GET", self._metadata.jwks_uri, headers={"Accept": "application/json"}
            )
        except Exception as exc:
            raise TransportError("ALEF ID JWKS request failed") from exc
        if response.status_code != 200 or len(response.content) > _MAX_JWKS_BYTES:
            raise TransportError("ALEF ID JWKS request failed")
        try:
            document = json.loads(response.content.decode("utf-8"))
            keys = document["keys"]
            if not isinstance(keys, list) or not keys:
                raise ValueError("Missing JWKS keys")
            key_ids: set[str] = set()
            for key in keys:
                if not isinstance(key, dict):
                    raise ValueError("Invalid JWK")
                key_id = key.get("kid")
                if (
                    not isinstance(key_id, str)
                    or not key_id
                    or key_id in key_ids
                    or key.get("kty") != "RSA"
                    or key.get("alg", "RS256") != "RS256"
                    or key.get("use", "sig") != "sig"
                ):
                    raise ValueError("Invalid JWK")
                key_ids.add(key_id)
            return jwt.PyJWKSet.from_dict(document)
        except (ValueError, KeyError, TypeError, UnicodeError, jwt.PyJWTError) as exc:
            raise TokenValidationError("ID token validation failed") from exc
