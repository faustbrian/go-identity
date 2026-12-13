# Changelog

## Unreleased

- Add `NewAuth0` for an explicitly pinned hosted-tenant existing-account OIDC
  browser profile with exact trailing-slash issuer, fixed same-tenant metadata
  endpoints, Basic client authentication, code/query/S256/nonce/RS256 and required
  advertised RFC 9207 callback issuer. Seal catalog admission to the configured
  built-in owner and advertise only authorization-code mode. Custom domains,
  signup, email auto-link/verification, native-token, UserInfo enrichment,
  refresh, remote logout and HTTP/Reference are not selected; synthetic contract
  fixtures do not establish live Auth0 interoperability.

- Add `NewDiscord` for identify-only existing-account OAuth2 browser linking
  and signin with closed metadata endpoints, code/query/S256, POST client
  credentials, issuer-bound callbacks and exact string Snowflake user ID.
  Add safe configured enumeration of this native owner as authorization-code
  only. No email/claim projection, signup, native-token, refresh/revocation,
  enterprise, HTTP/Reference or live-interoperability claim is added.

- Add direct `Catalog.ProviderList` safe enumeration of configured Google,
  GitHub, GitLab and Keycloak browser owners with immutable ID/name/mode-only
  pages and deterministic deployment-key/snapshot/limit-bound opaque cursors.
  Advertise only selected `authorization_code` support; add no HTTP/Reference
  wiring, native-token capability or complete provider-catalog qualification.

- Add `NewGitHub` for ordinary GitHub.com OAuth-app existing-account browser
  linking/signin, closed code/query/S256/POST/scopes and bearer stable REST ID.
  Support absent token expiry honestly; native consumers apply the forward
  optional-expiry migration before enabling this profile. No email mapping,
  signup, native-token, refresh, enterprise or remote logout is added.

- Add `NewGitLab` for the catalog OAuth2/read_user existing-account browser
  profile, POST client authentication and bearer HTTPS stable integer user ID.
  Require a distinct registered callback route; no OIDC approximation, signup,
  native-token, refresh or remote-logout operation is added.

- Add `NewKeycloak` for explicitly pinned realm discovery and existing-account
  code/query/S256/nonce/RS256 linking/signin composition. Require exact issuer,
  realm-bound endpoints, RFC 9207 responses, Basic client authentication and
  closed identity scopes. This adds no enterprise routing, signup, implicit
  linking, native-token, refresh or remote-logout operation.

- Add explicit `NewGoogle` configuration for the reviewed Google
  code/query/S256 profile, RS256, POST client authentication and closed
  `openid`/`email`/`profile` scopes. Reuse the existing Google-only OAuth owner,
  immutable profile and native linking/signin composition without endpoint
  overrides or a new identity engine. This is not live-provider, direct-token,
  complete catalog or whole-unit qualification.

- Add the direct Apple client-secret signing operation with preprovisioned
  encrypted P-256 key handles, bounded integral lifetimes, exact ES256 JWT
  encoding, redacted errors and synchronous callback-only secret custody.
  This does not enable Apple login or provider-catalog discovery.
