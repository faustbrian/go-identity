# Local public OAuth registration

This opt-in profile is for one loopback HTTPS instance and its disposable local
PostgreSQL database. It selects public RFC 7591 registration, not confidential
registration, RFC 7592 management, production operation or signing-key rotation.
The ordinary baseline remains unchanged when `--oauth-registration-file` is absent.

## Original inputs

Use the ordinary baseline `init` operation to create baseline credentials in a
private directory. Supply the PostgreSQL DSN through its existing private file.
Supply a separate, operator-owned `0600` JSON file, at most 32 KiB, containing:

| Field | Required value |
| --- | --- |
| `owner`, `environment` | The exact original platform-owner identifier and issuer environment |
| `resource` | The exact OAuth resource origin |
| `redirects` | The exact allowed redirect URI list |
| `scopes`, `allowedScopes` | Canonical OAuth resource scopes and the registration subset; no OIDC scope names |
| `policyVersion` | The positive original registration policy version |
| `configuredClientID`, `configuredClientSecret` | The existing configured Basic client identifier and original native token-shaped secret |
| `initialAccessToken` | The original native registration token, distinct from the Basic secret |
| `signingKeyID`, `signingKeyPEM` | Original key identifier and SEC1 `EC PRIVATE KEY` PEM for the native P-256 owner |
| `accessFormat` | Optional: `jwt` (the default) issues RFC 9068 ES256 JWT access tokens and advertises `jwks_uri`; `opaque` keeps opaque access tokens |
| `keys` | Four independent nonzero 32-byte JSON byte arrays named `token`, `intent`, `request`, `subject`; none may reuse baseline entropy |
| `expiresAt` | The original token expiry in RFC 3339 format, with microsecond precision, for explicit provisioning |

Keep the same original values across migration, provisioning and serving. The
command does not generate, persist, replace or print any of them. Do not put
bearers or private keys in command arguments, environment variables or logs.

The issuer is exactly `--origin`; registration audience is that origin plus
`/oauth2/register`. The tenant is the existing local baseline tenant. The native
schema is `oauth_store`; token key version is 1. Resource scopes remain distinct
from the selected public issuer's `openid` catalog. Both allowlists and lifetime
policy are validated by the owning OAuth packages.

## Build and run

From the `reference` module, build the normal executable:

```sh
go build -o /private/local-identity/identity-baseline ./cmd/identity-baseline
```

The following paths name operator-owned private files; prepare their real values
before running. `init` creates the directory, so choose a new one:

```sh
/private/local-identity/identity-baseline init --local-capture --directory /private/local-identity/run
/private/local-identity/identity-baseline migrate --local-capture --directory /private/local-identity/run --dsn-file /private/local-identity/postgres.dsn --oauth-registration-file /private/local-identity/oauth.json
/private/local-identity/identity-baseline provision-oauth-registration --local-capture --directory /private/local-identity/run --dsn-file /private/local-identity/postgres.dsn --oauth-registration-file /private/local-identity/oauth.json
/private/local-identity/identity-baseline serve --local-capture --directory /private/local-identity/run --dsn-file /private/local-identity/postgres.dsn --oauth-registration-file /private/local-identity/oauth.json
```

`migrate` installs selected native histories through the existing saved-plan
mechanism. The separate provisioning operation delegates the configured original
token and original expiry to the selected native owner. Repeating identical
provisioning does not renew expiry or replenish a consumed token. With JWT
access, the default, provisioning also installs, publishes and activates the
original signing key through the native signing lifecycle, and repeating it
replays that state. With `accessFormat` set to `opaque`, provisioning installs
no signing key. `serve` only checks matching unexpired native custody, and under
JWT access also the active original signing key; missing or changed custody
denies startup. It never bootstraps a token or installs native signing-key
state.

Upgrading: an existing registration file without `accessFormat` now selects
JWT access. Run `provision-oauth-registration` again before `serve` so the
original signing key becomes active, or set `accessFormat` to `opaque` to keep
opaque access tokens.

A client using the baseline's local certificate as its explicit HTTPS trust can
POST RFC 7591 metadata to `https://127.0.0.1:8443/oauth2/register`, with the original
token supplied as an Authorization bearer from private client custody. Select
`public: true`, a nonempty synthetic `client_name`,
`token_endpoint_auth_method: "none"`, an allowed exact `redirect_uris` entry,
`grant_types: ["authorization_code", "refresh_token"]`,
`response_types: ["code"]` and an allowed space-separated `scope`. A successful
registration returns a public `client_id` without a client secret or registration
management credential. The initial token is consumed atomically with creation.

The borrowed private signing key is restored only in process memory. Under JWT
access, provisioning makes its public key the installed, published and active
key, which JWT access tokens and ID tokens both use, and `/.well-known/jwks.json`
serves it. Under opaque access, ID-token issuance needs that key installed,
published and activated through the native signing lifecycle separately. This
walkthrough does not claim an OIDC token journey.
Do not operate concurrent signing instances or use this finite local profile as
a signing rotation or lifecycle-recovery procedure.
