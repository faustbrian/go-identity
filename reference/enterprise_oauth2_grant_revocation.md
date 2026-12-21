# Opt-in enterprise OAuth2 grant revocation

This Go-only consumer composes the existing `go-sso/postgres` revocation owner.
It does not add a protocol, token store, named driver, session operation,
HTTP endpoint, refresh/revocation worker or alternate authorization engine.

## Selection and use

On the existing `EnterpriseOAuth2` configuration, set `GrantRevocation` to
`&reference.EnterpriseOAuth2GrantRevocationConfiguration{EndpointURL: endpoint}`.
The endpoint must be the exact same-origin HTTPS revocation URL registered in
that provider's installed configuration. The native owner checks exact
authenticated installed metadata again before borrowing its current credential.
There is no endpoint discovery, fallback or caller-controlled per-call URL.
Nil selection is default-off; an explicitly empty configuration is invalid.

Use the normal Reference composition, migration and initialization sequence,
then obtain `features.EnterpriseOAuth2GrantRevocation()`. Construction and handle
acquisition perform no provider I/O. The handle retains the original graph's
readiness and Close guards and never exposes a raw native owner.

Build the request with `sso.NewRevokeEnterpriseToken` using the exact original
restorable native grant and idempotency key. Pass the request and current
`ssopg.ProviderGrantRevocationBrowser` to `Revoke`. Existing native cookie,
origin, CSRF, membership, provider-generation and grant-version checks remain
authoritative. Reuse only the same original request key after an ambiguous
reply; a new key cannot turn a fenced attempt into another provider call.

The result remains `ssopg.ProviderGrantRevocationResult`. Local completion,
provider disposition and `LocalErased` are distinct. An acknowledged provider
result permits local erasure only when the native transaction commits; an
unknown disposition is not provider success. No provider token is returned.

## Shared history and disabling

Revocation-only reuses the already-published fence at version 1 in
`identity_enterprise_oauth2_grant_refresh`. It does not select refresh or its
schema suffix. The native revocation receipt source is appended separately in
`identity_enterprise_oauth2_grant_revocation` at version 1, after the fence.
Selecting refresh later appends its original versions 2 through 4 without
changing the fence. Adding revocation to installed refresh preserves that
complete original history and does not create another fence.

After installing revocation history, keep `RetainGrantRevocationHistory` true
when removing `GrantRevocation`, while retaining the OAuth2 login configuration.
If refresh history was previously installed, also keep its existing
`RetainGrantRefreshHistory` flag when disabling refresh. Retention exposes no
operation. Native fences, receipts and populated grant generations are never
rolled back or silently adopted from a different migration identity. No new
preparation-erasure source is required by native revocation.

## Verification boundary

Focused offline checks cover selection, guarded handles, redaction and exact
native migration prefix/receipt composition. The existing composition-only
fixture uses a task-owned local PostgreSQL database and synthetic loopback
issuer to construct actual ordinary, revocation-only, refresh-only, co-selected
and retained-only graphs. It does not initialize them, execute workers or any
user/provider operation, exchange tokens, refresh or revoke a grant. Runtime
revocation, local erasure and provider interoperability are not newly proven.
