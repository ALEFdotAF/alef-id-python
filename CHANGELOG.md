# Changelog

All notable changes to the ALEF ID Python SDK are documented here. The project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- Discovery now treats `revocation_endpoint_auth_methods_supported` as optional, matching RFC 8414 and the live ALEF ID metadata document. When the field is omitted, token-endpoint client authentication methods are used.
- Authorization callback redirect and issuer checks now run before the single-use state is consumed, so a mismatched callback cannot burn a valid login transaction.
- Client timeouts must be finite; infinite or NaN values are rejected.

## [0.1.0] - 2026-11-29

### Added

- Framework-neutral synchronous HTTP transport with an `httpx` implementation.
- OIDC discovery validation and cached remote JWKS with one refresh on key rotation.
- Authorization Code flow with mandatory state, nonce, exact redirect matching, and S256 PKCE.
- Single-use, expiring authorization transaction store contract and thread-safe in-memory implementation.
- Authorization-code exchange, refresh, UserInfo, token revocation, and relying-party logout helpers.
- RS256 ID-token validation through PyJWT and cryptography, including issuer, audience, authorized party, subject, signature, `kid`, expiry, issued-at, not-before, and nonce checks.
- Typed configuration, metadata, token, identity, and error models with sensitive fields redacted from representations.
- Public and confidential client examples, unit/security tests, and wheel/sdist packaging.

### Verification status

- Unit and security tests are local and do not require a provider.
- Live integration was **not run**; see README for the manual procedure. No live interoperability or OIDC certification is claimed.
