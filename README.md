# ALEF ID Python SDK — `alef-id` (0.1.0)

**Package:** `alef-id` · **Version:** `0.1.0` · **Runtime:** Python 3.10+ · **License:** MIT

> **Status:** Local source and unit-test deliverable. Live ALEF ID interoperability, OIDC certification, and public package-registry publication are not claimed; see the verification and live-integration sections below.

## Package details

| Field | Value |
| --- | --- |
| Package | `alef-id` |
| Version | `0.1.0` |
| Runtime | Python 3.10+ |
| Product | ALEF ID OAuth 2.0 / OpenID Connect |
| Repository | `https://github.com/ALEFdotAF/alef-id-python` |
| Brand and login elements | [`BRAND.md`](BRAND.md) |
| License | MIT |

## Contents

- [Requirements and installation](#requirements-and-installation)
- [Public client (PKCE, no secret)](#public-client-pkce-no-secret)
- [Confidential server-side client](#confidential-server-side-client)
- [Refresh, validation, and revocation](#refresh-validation-and-revocation)
- [Security behavior](#security-behavior)
- [Custom synchronous transport](#custom-synchronous-transport)
- [Development verification](#development-verification)
  - [Live integration — NOT RUN](#live-integration-not-run)
- [License](#license)

## Requirements and installation

- Python 3.10+
- An ALEF ID application with an exact registered redirect URI

```bash
python -m pip install alef-id
```

For source development:

```bash
python -m venv .venv
.venv/Scripts/python -m pip install -e '.[dev]'  # Windows
# .venv/bin/python -m pip install -e '.[dev]'    # Linux/macOS
```

## Public client (PKCE, no secret)

```python
from alef_id import AlefIDClient, ClientConfig

config = ClientConfig(
    issuer="https://id.api.alef.af",
    client_id="your-public-client-id",
    redirect_uri="https://alef.af/auth/callback",
    scopes=("openid", "profile", "email", "offline_access"),
)

with AlefIDClient(config) as alef:
    # Persist only the SDK's authorization transaction in a server-side,
    # framework-provided AuthorizationStore for multi-process deployments.
    authorization = alef.create_authorization_url()
    redirect_browser_to(authorization.url)

    # In the callback handler, pass the complete callback URL exactly as received.
    tokens = alef.exchange_code(current_callback_url)
    claims = tokens.id_token_claims
    assert claims is not None
    userinfo = alef.userinfo(tokens.access_token, expected_subject=claims.subject)
```

`create_authorization_url()` stores the PKCE verifier, nonce, redirect URI, scopes, and expiry. `exchange_code()` atomically consumes the single-use state, validates the callback and optional `iss`, sends the verifier and exact registered redirect in the token request, and validates the returned ID token.

The built-in `InMemoryAuthorizationStore` is thread-safe but process-local. Production web farms must supply an `AuthorizationStore` backed by their existing server-side session/cache with atomic get-and-delete semantics and a bounded TTL. Do not put transactions or tokens in `localStorage`, `sessionStorage`, cookies readable by JavaScript, URLs other than the required authorization state/nonce, or logs.

## Confidential server-side client

Read the secret from a deployment secret manager or environment variable. Never ship it in a SPA, native application, source repository, or browser bundle.

```python
import os
from alef_id import AlefIDClient, ClientConfig

secret = os.environ["ALEF_CLIENT_SECRET"]
config = ClientConfig(
    issuer=os.environ["ALEF_ISSUER"],
    client_id=os.environ["ALEF_CLIENT_ID"],
    redirect_uri=os.environ["ALEF_REDIRECT_URI"],
    client_secret=secret,
)
client = AlefIDClient(config)
```

Confidential requests use HTTP Basic client authentication. Public requests use `client_id` and PKCE only. Client secrets are never included in authorization URLs.

## Refresh, validation, and revocation

```python
# Refresh never requests expanded scopes. A refreshed ID token need not contain
# a nonce; when present it is checked if expected_nonce is supplied.
refreshed = client.refresh(tokens.refresh_token or "", expected_nonce=claims.nonce)

# Validate another ID token with mandatory expected nonce and cached JWKS.
validated = client.validate_id_token(refreshed.id_token or "", expected_nonce=claims.nonce)

# Revocation uses a form body. Unknown already-invalid tokens are harmless.
client.revoke(refreshed.access_token or "", token_type_hint="access_token")

# Relying-party logout revokes the supplied provider credentials. Also destroy
# the application's own server-side session in the host framework.
client.logout(
    refresh_token=refreshed.refresh_token,
    access_token=refreshed.access_token,
)
```

`logout()` does not clear ALEF's interactive central SSO cookie and is not RP-initiated central logout. ALEF's current end-session endpoint requires an `id_token_hint` query parameter. This SDK deliberately does not generate that URL because its security contract prohibits tokens in URLs. Applications needing central browser logout must use a separately reviewed provider-supported flow that does not violate their token policy; revocation alone cannot invalidate an already-issued self-contained token before expiry.

## Security behavior

- Discovery issuer must exactly match configuration. Metadata must advertise code flow, S256, and RS256; insecure non-loopback HTTP endpoints are rejected. Optional revocation client-authentication metadata falls back to the token-endpoint methods when omitted.
- Only RS256 signatures and a single matching JWKS `kid` are accepted. Unknown keys trigger one JWKS refresh; duplicate keys fail closed.
- `iss`, `aud`, `sub`, `exp`, and `iat` are required. Signature, expiry, issued-at, and optional `nbf` are verified. Multi-audience tokens require `azp` to equal the client ID.
- Nonce comparison is mandatory for authorization-code ID tokens. UserInfo can and should be bound to the validated subject.
- Callback scheme, authority, path, registered query parameters, and issuer are checked exactly. Duplicate parameters, fragments, replayed state, and provider errors fail safely.
- HTTP redirects are disabled, request timeouts are finite, response sizes are bounded, and OAuth response bodies are not echoed into exceptions.
- Token, verifier, and secret model representations are redacted. Applications remain responsible for secure session storage and avoiding request/response logging.

## Custom synchronous transport

Implement `HttpTransport.request()` to integrate an existing HTTP stack. Return `HttpResponse`; do not follow redirects or log credentials. The SDK remains synchronous by design.

```python
class MyTransport:
    def request(self, method, url, *, headers=None, data=None):
        ...  # Return alef_id.HttpResponse after a real HTTP request.
```

## Development verification

```bash
.venv/Scripts/python -m pytest
.venv/Scripts/python -m mypy
.venv/Scripts/python -m ruff check .
.venv/Scripts/python -m build
```

The test suite uses locally generated RSA keys and fake transports. These tests prove SDK behavior, not live provider interoperability.

### Live integration — NOT RUN

Live integration requires a reachable ALEF ID environment and a provisioned client. It was **not run** for this wave. No mock result should be interpreted as a live success.

When a live ALEF ID environment is available, use a throwaway client and test account:

1. Export `ALEF_ISSUER`, `ALEF_CLIENT_ID`, and `ALEF_REDIRECT_URI`; for a confidential test client also export `ALEF_CLIENT_SECRET` through the shell/session secret facility.
2. Install the packed wheel in a clean environment and run `examples/public_client.py` or `examples/confidential_server.py` according to the client type.
3. Complete discovery and authorization in a real browser, then verify code exchange, ID-token claims, UserInfo subject binding, refresh rotation, revocation, and replay rejection.
4. Confirm public requests contain no secret, callback replay fails, logs contain no credentials/tokens, and browser persistent storage contains no provider tokens.
5. Record provider version, client type, commands, and evidence separately. Do not mark this wave live-verified until those steps actually pass.

## License

MIT; see `LICENSE`.
