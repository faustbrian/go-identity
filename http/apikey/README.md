# Opt-in API-key HTTP

## Explicit administrator metadata selection

`NewAdministrativeMetadataFeature` independently selects canonical GET
`/v1/apikey/get` and `/v1/apikey/list` using their existing metadata parameters
plus exactly one required `userID`. Mount it instead of the self/organization
read feature for those routes. `AdministrativeMetadataFeatureConfig` borrows the
real native administrator metadata port, Sessions and shared SafeRate; it selects
no mutation or organization route. The real strict bearer remains the actor.
Native exact target/configuration policy and active owner checks are mandatory.
Responses keep the existing safe, bounded no-store projection; no key, digest,
verification, quota debit or durable session is returned or performed.

Development profile for Go1.27. This optional module composes the public
`identity/apikey` native ports with the existing HTTP decoder, network resolver,
session owner and shared rate limiters. It owns no API-key store,
policy engine, replay journal, transaction or migration.

## Explicit verification

`NewVerificationFeature` selects only `POST /v1/apikey/verify` when its Verify
flag is enabled. It requires a configured native modern unlimited verifier,
one API-key `Authorization: Bearer` header, and the closed JSON body
`{"requiredPermissions":["invoice.read"]}`. It accepts neither browser cookies
nor an `Idempotency-Key`. The selected verifier checks current native key and
owner authority after the shared authentication IP budget admits the request.

Success returns the native principal and an explicit null quota for this
unlimited profile. Invalid keys and denied grants return the same response.
Recognized uncertain outcomes can return the original server-owned attempt ID;
this endpoint neither retries nor exposes credential or recovery authority.
It does not issue a session or change the request-authentication extractor.

## Selected management surface

`Config.OrganizationCreateMetadata` additionally requires `Create` and
`OrganizationOwned`, with a field budget of at least 85. Only a create body with
an explicit `organizationID` may then supply bounded string-object `metadata`.
It is bound atomically to the original native issuance and projected under
current response authority. Omission preserves old wire behavior; USER bodies
reject the field unless separately selected below. See the
[Reference walkthrough](../../reference/apikey_organization_create_metadata.md).

`Config.UserCreateMetadata` separately requires `Create` and a field budget of
at least 84. It admits the same bounded metadata on self-owned USER creation,
preserving omission versus an explicit empty object, original keyed intent and
reveal-once custody. It does not admit organization metadata; the two flags may
be explicitly selected together. The default route still rejects metadata.
See [USER creation metadata](user_create_metadata.md).

| Selection | Method/path | Input |
| --- | --- | --- |
| `Create` | `POST /v1/apikey/create` | `name`, `permissions`, `expiresAt` |
| `Rotate` | `POST /v1/apikey/rotate` | `keyID`, `expectedVersion` |
| `Revoke` | `POST /v1/apikey/delete` | `keyID`, `expectedVersion` |
| `Update` | `POST /v1/apikey/update` | `keyID`, `expectedVersion`, `name`, `permissions`, optional `metadata` |
| `Get` | `GET /v1/apikey/get` | query `keyID` |
| `List` | `GET /v1/apikey/list` | query `limit`, optional `cursor`, `configurationIDs` |

Every route requires exactly one `Authorization: Bearer <native password session>`.
The selected mutations additionally require one original `Idempotency-Key` and use
keyed native custody; reads forbid the header. This is
the explicit strict-bearer profile of the canonical operation IDs, not the
draft rotate/repeat transport labels. Cookie profiles are not selected, and
ambient cookies cannot supply authority. No recovery route is invented.

Use `NewFeature(FeatureConfig{Config: Config{...}, Create: true, ...})` with actual
owned `apikey/postgres.Service` ports, the same native session validation owner
and deployment-wide `KeyedSecretRateLimiter`. Only selected native ports are
required. Obtain operations with `identityhttp.NewOperationDescriptors`, then
compose `identityhttp.NewRouter` using the same network configuration. Empty
selection should omit this feature entirely; disabled routes and schemas are
absent. Construction performs no database, policy, credential or provider IO.

## Direct-only API-key request authentication

Separately compose `NewRequestAuthenticator` with the native atomic verifier
and one configured header. The host chooses each allowed target and supplies
the trusted tenant, candidate, required permissions, and original attempt ID
in `RequestAuthenticationSelection`. Call `Authenticate` once from the
bounded request context, before session lookup. A disabled or absent configured
header declines; a selected but malformed, competing, denied, or ambiguous
credential must not fall through to a session or start a replacement attempt.

Keep the returned opaque `RequestPrincipal` with that request and call its
`Authorize` for each downstream operation. It retains the original tenant,
narrowed permissions, and deadline without another quota debit. This direct
adapter installs no route and emits no cookie, session or generic user token.

## Input and output custody

- Exact HTTPS tenant hosts and trusted full IP come from `NetworkConfig`, not
  body fields or untrusted forwarding headers. Actor, tenant and native
  configuration are not request-selected for mutations, which forbid queries.
  The explicit organization profile below accepts only its typed owner target.
- JSON fields are exact, closed and duplicate-free. Names are at most128 UTF-8
  bytes. Permissions are an explicit array of at most64 bytewise-sorted unique
  strings, each at most128 UTF-8 bytes; `[]` is a zero-permission ceiling.
  Missing/null permissions deny. Absolute expiry must have microsecond precision.
- Configure body limits at least64KiB, decoded limits at least16KiB and at least
  72 fields so supported native grants do not become unusable through HTTP.
  Creation and update require nesting depth at least2 for their permissions
  arrays; independently selected scalar-only rotation/revocation allows depth1.
  The native owner independently enforces current permissions, original primary
  authentication freshness, allowed lifetime and non-expanding rotation.
- Responses are bounded no-store JSON and never issue cookies or redirect.
  `committed` and `commitOutcome` retain native historical disposition; they are
  not current authentication or delivery confirmation. Keep original safe
  `commandID`/`recovery` scope for direct, current-authorized native recovery.
- Only original committed invocation-local custody can return `secret` once.
  It is absent on replay, status recovery and unknown commitment. Lost or partial
  delivery is not permission to reconstruct plaintext or issue a replacement.
  No automatic retry occurs. Reuse exactly the original input/key for retry.
- Shared HTTP IP/subject budgets are separate from native protected-risk
  counters. Neither admission grants domain authority. Mutation outages fail closed.

## Name, permission and bounded metadata updates

Select `FeatureConfig.Update` with the native `Config.Updater` port. Supply the
exact advanceable `expectedVersion`, a nonempty name and explicit permissions.
Rename-only sends the unchanged grant; narrowing replaces it with a strict
subset, and `[]` removes every permission. Native current policy can deny a
retained permission; HTTP cannot authorize expansion or restore removed grants.
Organization updates require `OrganizationOwned` and an explicit
`organizationID`; omission selects self ownership. The actual native manager,
fresh proof, protected admission and final transaction remain authoritative.

Update cannot change owner, credential, configuration, lineage or expiry, and
accepts only the bounded flat metadata profile below and no quota fields. Its
committed `key` uses the same safe metadata projection as Get, including
`expiresAt: null` for selected legacy
keys without expiry. It contains no secret or digest. Original replay returns
the historical post-update snapshot; unknown outcomes retain safe recovery
bindings without snapshots and do not retry or regenerate a credential.

## Safe metadata reads

Select `FeatureConfig.Get` and/or `List` and supply only the selected narrow
`Config.Getter` / `Lister`, the actual native session reader and one shared
`SafeRateLimiter`. Read-only composition requires no mutation ports, secret-rate
owner or fresh sensitive-change proof. The reference graph must borrow any
existing safe limiter rather than create independent emergency budgets.
Canonical safe-rate admission retains its documented, audited bounded emergency
policy; no unavailable identity/key authority has a fallback.

Reads have no body and reject `Idempotency-Key`, duplicate/aliased/unknown query
members, alternate bearer channels and caller-selected actor/user/tenant.
`Get` requires `keyID`. `List` requires canonical decimal `limit=1..200`; `cursor`
is an optional unchanged opaque position of at most512 bytes. Encode
`configurationIDs` as one URL-encoded JSON array of at most16 bytewise-sorted,
distinct exact IDs, for example `["automation","legacy"]`. Absent/empty selects
the native configured profiles. The existing URI and decoded-byte limits apply
before JSON allocation; punctuation inside an ID is not treated as a separator.
The native service still checks actual profile selection and cursor scope.

Absent `organizationID` means the genuine current human's own user keys. Only
explicit `OrganizationOwned` selection accepts that query field, with current
native membership and policy for the exact target. No arbitrary user target or
administrative impersonation profile is selected. Every request/page repeats
native authorization; cursors survive reconstruction but grant no access or
held snapshot. Apply the selected native paging migration before using `List`;
exact-key `Get` does not need it. This HTTP module owns no migration or index.

Success returns `key` or `keys` plus optional `nextCursor`. The explicit bounded
projection contains stored owner/version/configuration, name, status, grant,
timestamps and lineage, never raw keys, digests, a mutation receipt or principal.
`expiresAt: null` preserves a selected legacy key's absent expiry. Expired and
revoked records remain readable metadata; stored `status: active` alone does
not mean an expired key is usable. Permissions are the historical ceiling, not
current effective authority. Missing and unauthorized targets both deny.
Wrong-owner/configuration, malformed/partial pages, native errors, cancellation
or expired original session evidence yield no partial metadata response. Reads
do not verify/debit API keys or mutate key/configuration/attempt state.

## Supported profile and remaining work

This slice selects modern self-owned and explicitly selected organization-owned
human password-bearer management with unlimited quota, no cache and native Narrow
permission reduction. Legacy import, finite quota, projections and API-key-as-session authentication
are separate profiles, not fallback behavior. Full Reference composition,
release qualification and complete M21 acceptance remain in progress.

The tests distinguish wire-port doubles from the genuine PostgreSQL/HTTPS
consumer in the owning native module. Local workspace integration is not proof
that an unpublished module is available to a clean public consumer.

## Explicit organization profile

Set `FeatureConfig.OrganizationOwned` and supply `Config.OrganizationCreator`
when selecting `Create`. The existing create route then accepts optional
`organizationID`; its absence still selects the ordinary self-key port. Unknown,
null, empty, duplicate, aliased and oversized owner fields deny before session,
rate or native work. The optional property appears only in the selected OpenAPI
request schema. Actor and tenant still come exclusively from the genuine bearer
and trusted host; an organization target is not a supplied principal.

Supply the actual native `NewOrganizationService` for selected organization
management. Its current-member policy, protected authority fences and independent
credential epoch own permission to act; HTTP neither reads membership tables nor
creates an organization store. Rotation/revocation select the key's immutable
actual owner. The response's recovery actor remains the human manager rather
than a fabricated credential-owning user. Retain the target organization with
the original key/input for direct `RecoverOrganization` status queries.

For user-only HTTP, supply native `NewService` mutation ports. The wire flag is
not a replacement for that domain restriction, and HTTP cannot undo effects
from a wrongly supplied port. Reference composition must select the matching
native profile even when its separate direct API enables organization support.
Unselected organization input and organization result projections fail closed;
neither failed nor unknown output reveals a key, and wrong-owner committed
output is reported as unavailable without disclosure.

## Update metadata

The selected `POST /v1/apikey/update` accepts an optional flat `metadata` object
alongside its existing required `keyID`, `expectedVersion`, `name` and
`permissions`. Omit metadata to preserve it, provide `{}` to clear it, or supply
a complete string object to replace it. The native `apikey.Metadata` bounds and
schema apply; null, duplicate fields, nesting and non-string values deny before
authority lookup. The existing update selection also controls this profile.

For example, after creating a key, retain its latest safe record and submit:

```json
{"keyID":"retained-key-id","expectedVersion":1,"name":"automation","permissions":["invoice.read"],"metadata":{"label":"nightly automation"}}
```

Send the original idempotency key and real password-session bearer over HTTPS.
Keep the exact request for retry; changing metadata under the same key conflicts.
A committed update and authorized get/list project nonempty metadata; empty
metadata may be omitted. Removed organization managers and other owners cannot
read or replace it. A metadata-only update never generates/reveals a credential
or changes expiry, owner, grant or security epochs. No quota editing is selected
by this profile. See the [Reference walkthrough](../../reference/apikey_metadata_update.md).
