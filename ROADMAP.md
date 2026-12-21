# Roadmap — Module User Data Access

This document describes the planned direction for letting apps (modules) read ALEF user data through module APIs using **developer-granted permissions** and **user consent**. It is a design roadmap; no module user-data endpoints or new permission schema are implemented in the current release.

## Goals

1. A developer registers an app/module and declares the user-data permissions it needs in the Developer Portal.
2. An administrator or developer grants those permissions to the app environment; requested scopes must also be granted to the OAuth application before authorization succeeds.
3. The user sees the requested permissions and consents. Access is limited to what the granted permissions and consent cover.
4. The app reads user data through a module API with the user's access token, or through the validated UserInfo/profile response for OIDC claims.
5. SDKs expose only granted profile claims and provide additive helpers for module-scoped data endpoints.

## Permission and scope model (planned)

| Layer | Purpose |
| --- | --- |
| OAuth scopes | Standard ALEF ID scopes already defined: `openid`, `profile`, `email`, `phone`, `picture`, `offline_access`. |
| Developer-granted permissions | Permissions declared by the app developer and approved for the app environment, e.g. `user.profile.read`, `user.email.read`, future module-specific permissions. |
| User consent | Per-client consent record covering the normalized scopes/permissions requested; expanded requests require fresh consent. |
| Access token | User access token carrying the granted scopes/permissions; module APIs must validate the token and authorize every request. |
| UserInfo / profile | Validated OIDC claims for `profile`, `email`, `phone`, `picture`; apps receive only claims covered by granted scopes. |

## Module API access (planned)

- Module endpoints will be called with `Authorization: Bearer <access_token>`, matching the current UserInfo endpoint pattern.
- The API will verify the token, its audience/client, granted scopes/permissions, and user consent for each read.
- Only the minimum data covered by the granted permissions is returned; denied or unconsented fields are omitted or rejected.
- SDKs will surface granted scopes alongside the session so applications can request the right access and handle missing permissions.

## SDK extension points (planned)

| SDK | Current foundation | Planned additions |
| --- | --- | --- |
| `@alef/id-js` | Tokens with granted `scope`; `getUserInfo()`; explicit refresh/revoke/logout | Module-scoped user-data client using the same access token and error model |
| `@alef/react-id` / `@alef/vue-id` | Validated `profile` state in provider/plugin | Expose granted scopes and optional scoped-data hooks |
| `@alef/react-native-id` / Flutter / Android / iOS | Validated session, granted scopes, `getProfile()` | Scoped user-data helpers using the same secure session |
| PHP / Laravel / Python / Node.js | Server-side validated profile + token set | Server helpers that forward only permitted data to the host app's session |

## Non-goals for this release

- No new module data endpoints, permission tables, or OAuth scope values are added here.
- No account, profile, or API source code is included in this public SDK repository.
- No client secrets are introduced into browser or mobile SDKs.

## Contributing to the roadmap

Open an issue in this repository to discuss a proposed permission name, data field, or endpoint contract. Security-sensitive designs should follow [`SECURITY.md`](SECURITY.md).
