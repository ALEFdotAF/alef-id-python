# Security Policy

## Reporting a vulnerability

Report security vulnerabilities privately through the repository's **Security → Report a vulnerability** (GitHub Security Advisory) flow. Do not open a public issue for a vulnerability, and do not include real tokens, authorization codes, client secrets, private keys, or personal data in a report.

Include the affected package and version, a description of the issue, reproduction steps, and the impact. You will receive an acknowledgement and updates as the report is triaged.

## Scope

This repository contains the ALEF ID client SDKs for browsers, mobile, servers, and WordPress. The identity provider and platform API are operated separately on the `alef.af` domain family.

## Secrets in the SDKs

- **No live secrets are stored in this repository.** Test fixtures use clearly named placeholder values only.
- Browser and mobile SDKs are **public clients**: they use Authorization Code + S256 PKCE and never accept a client secret.
- Server-side SDKs (`@alef/id-node`, `alef/alef-id-php`, `alef/alef-id-laravel`, `alef-id` Python) support confidential clients whose `client_secret` must be provided at runtime from an environment variable or a secret manager. Never hardcode a secret, commit a `.env` file, or expose a server secret to browser code.
- The WordPress plugin encrypts the client secret at rest with a key supplied by `wp-config.php` or the server environment.

If you believe a secret has been committed, rotate it immediately and report the exposure through the private channel above.

## Best practices for integrators

- Register exact redirect URIs and post-logout redirect URIs; wildcards are not supported.
- Request only the scopes your application needs (`openid`, `profile`, `email`, `phone`, `picture`, `offline_access`).
- Keep tokens in memory or platform secure storage (Keychain / Keystore); do not log tokens, authorization codes, or callback URLs.
- Treat access tokens as scoped to the permissions the developer and user granted; do not use a token for data outside its granted scopes.
- Keep dependencies and native toolchains up to date.

## Supported versions

Security fixes are provided for the current `0.1.x` line of each SDK.

## Planned module user-data access

Future module API access will require developer-granted permissions and user consent. Details are in [`ROADMAP.md`](ROADMAP.md).
