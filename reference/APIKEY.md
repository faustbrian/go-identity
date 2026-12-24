# Optional user and organization-owned API keys

This selected backend composes public native owners. It is not an API-key
authentication session issuer, an administrative UI or complete M21 support.
Finite quotas and cache projections
remain separate profiles.

## Configuration and ownership

Start from the supported registration/password/session deployment described in
[the reference README](README.md). Independently set `StoreConfiguration.APIKey`
with an immutable active `apikey.Configuration` selecting modern issuance,
unlimited quota, disabled cache and `PermissionReductionNarrow`. Supply its
deployment policy ID, bounded duration, pepper, retained envelope keys and
protected risk admission/counter custody. Counter schema and policy revision
must match the selected graph; lockout enforcement must be enabled.

The graph derives the actual native session reader/profile/lookup keys,
authorization, request keys, coordinator and counted evaluator. Applications
do not implement domain stores, command journals, migration SQL or handlers.
The pool, outbound sender and configuration callbacks remain caller-owned.
Keep retained keys available while their original commands can be recovered.

Select `PasswordSignin.Native.Transport = password.BearerSignin`, leave its
`CSRFKey` and `Issuance.Cookie` zero, and obtain genuine sessions through
`FeatureSet.PasswordPreAuth()` and `FeatureSet.PasswordSignin()`. The original
password verification issues the bearer; do not reinterpret a cookie session
or remove its stored CSRF. Other explicitly selected cookie issuers can continue
using their original cookie and synchronizer custody. Leave
`HTTPPasswordSignin` nil for this native bearer profile: that HTTP route owns
the distinct browser-cookie response contract.

Native `APIKey` alone enables no HTTP. To select management routes, additionally
configure `HTTPAPIKey` and the strong shared `HTTPRate` backend:

```go
stores.HTTPAPIKey = &reference.HTTPAPIKeyConfiguration{
    Create: true,
    Rotate: true,
    Revoke: true,
    SecretNamespace: secretNamespace,
    SecretKey: secretRateKey,
}
```

`stores` is the deployment's `reference.StoreConfiguration`; the namespace and
32-byte key are deployment secrets, not defaults. Use the same immutable
secret-rate namespace/key as other selected secret integrations when budgets
must be shared. Changing that identity resets budget and debit correlation.
Keep transport limits at least 64 KiB body, 16 KiB decoded data, 72 fields and
depth 2 when Create or Update is enabled; selected scalar-only mutations can use depth 1.

## Explicit migration and startup

Compose stores/providers/workers/features without issuing business effects.
Use the existing `ReferenceMigrationCheck`, `ReferenceMigrationPlan` and
`ReferenceMigrationApply` APIs with `identity/apikey/postgres` in the explicit
module selection, alongside its existing identity/risk/session/effect owners.
The graph contributes the native key history and missing protected-counter and
lockout prerequisites. It does not copy SQL or rewrite installed histories.

Call `FeatureSet.Initialize` after the operator applies the plan. First install
registers the exact selected tenant/configuration. Reconstruction checks an
existing active configuration for an exact match; absent, different or disabled
authority cannot silently be adopted or reset. Selected operations deny before
startup, during graph drain and after `StoreSet.Close`.

## Consumer journey

Use the original freshly authenticated password bearer in `Authorization`.
Every mutation requires exactly one original `Idempotency-Key`; retries retain
the same key and complete input. None of these routes falls back to cookies.

| Route | JSON body | Result |
| --- | --- | --- |
| `POST /v1/apikey/create` | `name`, explicit `permissions` array, absolute RFC3339 `expiresAt` | Committed key metadata and original invocation's secret |
| `POST /v1/apikey/rotate` | `keyID`, `expectedVersion` | Modern successor with unchanged permissions; modern expiry is preserved, legacy expiry is bounded by both original expiry and current modern lifetime; predecessor denies immediately |
| `POST /v1/apikey/delete` | `keyID`, `expectedVersion` | Terminal revocation; no secret |

Persist the returned credential only through the application's explicit secret
custody. An original known-committed invocation can reveal once; a retry or
reconstructed graph returns status without the plaintext. Lost response delivery
does not permit another reveal. Unknown commitment remains unknown. No recovery
HTTP route is invented: the guarded native `APIKeys().Recover` observes original
outcome under current authority without reconstructing or rerunning issuance.

Use `FeatureSet.APIKeys().VerifyAndConsume` for actual atomic current-authority
verification and permission narrowing. This is not session authentication.
Current user/configuration/policy and the original sensitive-proof freshness
remain native-owned; retries and recent reads cannot renew that freshness.
Responses are non-cacheable and contain no session cookie or CSRF credential.

### Verify a modern API key over HTTPS

Select `StoreConfiguration.HTTPAPIKeyVerify = true` with the native `APIKey`
and `HTTPRate` owners. The key configuration must be active, modern HMAC-SHA-256,
unlimited, and uncached, with permission narrowing. Legacy-only verification,
counted quotas and either Valkey projection are not supported through this
route. The existing native verification method remains available for separately
supported profiles.

Send `POST /v1/apikey/verify` with `Content-Type: application/json`, the
modern API key as `Authorization: Bearer <key>`, and an explicit request such
as `{"requiredPermissions":["invoice.read"]}`. A successful response contains
the verified `principal` and `quota: null`; an unknown or revoked key receives
the same unauthorized response. Verification does not set cookies or return
credentials. When disabled, the route and its OpenAPI operation are absent.

## Name and permission updates

Independently select `HTTPAPIKey.Update = true`. It uses the same immutable
secret-rate namespace/key and real protected native owner, but generates no
credential. The guarded direct method is `FeatureSet.APIKeys().Update`.
No additional migration or metadata-paging selection is required.

Send exactly one password bearer and original `Idempotency-Key` to
`POST /v1/apikey/update` with this closed JSON shape:

```json
{
  "keyID": "the-existing-canonical-key-id",
  "expectedVersion": 1,
  "name": "renamed integration",
  "permissions": ["invoice.read"]
}
```

Use the actual current record version. Permissions must be an explicit sorted
distinct array; omission/null denies. Rename-only retains the existing grant;
a strict subset narrows it and `[]` removes every permission. Current policy
may deny a retained permission; update cannot add or restore grants. The
existing credential verifies unchanged after rename and enforces a narrowed
grant immediately. Fresh native sensitive-change authority is still required.

Organization updates require both native and HTTP organization selection and
an explicit `organizationID` in the body. Creator removal denies that human's
update/recovery authority without revoking the independently owned key; another
current authorized owner can manage it. No owner, credential, configuration,
lineage or expiry edits, arbitrary metadata or quota fields are accepted.

Committed `key` is the original copied post-update metadata, not fresh authority.
It includes `expiresAt: null` for a selected legacy key with no expiry, and no
secret/digest field. Same-input/key replay after reconstruction retains the
original command and snapshot. Unknown commitment returns safe original recovery
scope without a snapshot; native `Recover`/`RecoverOrganization` observes status
under current authority without re-executing the update. HTTP adds no recovery
route, automatic retry, secret reveal or replacement credential.

## Digest-only legacy import

Opt in with `APIKey.LegacyConfiguration`, a distinct verify-only
`AlgorithmLegacySHA256V1` configuration sharing the modern issuer, environment
and audience. Supply `APIKey.ValidateCanonicalKeyID`, a bounded,
concurrency-safe policy that accepts the deployment's canonical historical IDs
unchanged, including ULIDs. It cannot supply owner or import-source authority.
This finite native profile requires absolute expiry, unlimited quota, no cache
and Narrow permission reduction; unsupported alternatives reject rather than
fall back. Leaving the legacy configuration zero retains modern-only behavior.

Re-plan and apply `identity/apikey/postgres` through the same operator APIs.
The selected native legacy migration is version 2 in the existing API-key
namespace; version 1 and populated modern key/account/session history remain
unchanged. Initialization installs or checks both exact selected configurations.
Reconstruction never enables a disabled configuration or replaces its policy.

Use `FeatureSet.APIKeys().Import` with the fresh genuine password bearer, an
original idempotency key, exact typed record, source ID/version and
`LegacyDigest`. Import accepts no plaintext and creates no issuance/reveal.
Native authorization separately checks the current owner, source and grants.
Original/source recovery, conflicts, terminal tombstones and required effects
remain native-owned; reconstructing the graph cannot rerun an original import.

Use `VerifyAndConsume` with `LegacySecret` and the exact server-selected legacy
configuration. Existing bare bytes are hashed unchanged; token text selects no
profile and cannot trigger a fallback. The guarded native API adds no HTTP
import route. The independently selected existing rotation route accepts the
imported canonical ID and creates a modern successor without extending expiry;
the revocation route retains terminal denial for that successor. Current session logout also
denies original management retries. No browser session is issued by key use.

## Organization-owned keys

Configure `Organization` with its real native settings and set
`APIKey.OrganizationOwned = true`. The public `FeatureSet.APIKeys()` handle then
also exposes `CreateOrganization` and `RecoverOrganization`. No organization
repository, workflow callback or SQL is supplied by the application. Current
human management is distinct from the credential's durable organization owner.

Include both `organization/postgres` and `identity/apikey/postgres` in the
operator migration selection, along with existing baseline owners. The plan
applies native organization credential authority and key-owner extensions in
that order after their base histories. Independent optional histories preserve
the installed organization and modern/legacy key prefixes, including populated
user keys. Startup checks the selected sources; it does not implicitly migrate.

Additionally set `HTTPAPIKey.OrganizationOwned = true` to select organization
management on the existing HTTPS routes. Creation then accepts optional
`organizationID` alongside `name`, `permissions` and `expiresAt`; absent owner
input retains ordinary self issuance. Rotate/delete take the original key ID
and expected version and use its immutable actual owner. Actor and tenant still
come exclusively from the genuine password bearer and trusted host. Native
current membership and policy authorize each mutation and its protected work.

Leaving the HTTP flag false retains user-only mutation authority even when
native organization support is selected. This is a native profile restriction,
not merely removal of an OpenAPI property or suppression of committed output.
The ordinary API-key routes remain available for user keys; organization input
is rejected, and an organization key cannot be rotated/revoked through them.

Key verification has no fabricated creator `UserID`. Creator membership removal
preserves the independently owned key while denying that human's management
and original recovery. Another current authorized owner may rotate or revoke.
The native owner's separate credential epoch prevents archive/restore from
reviving older authority. Original evidence deadlines, permission narrowing,
required effects, reveal-once custody and unknown-outcome handling are unchanged.
Retain the target organization with the original input/key for direct
`RecoverOrganization`; status inquiries do not reconstruct plaintext or replay
missing work. Organization keys never issue a user/browser session.

### Archive revocation

An archived organization's keys deny verification at once through the
credential epoch. Set `APIKey.OrganizationArchive` to also revoke them
durably: name the trusted service actor, its policy namespace, the retention
policy version and a batch size of 1 to 8. Provision that actor's authority
scope and allow it `identity.apikey.organization-archive-revoke` on resource
`organization`. The selection adds the
`identity_api_key_organization_archive` migration history, which startup
checks. Every archive committed through the organization service drives the
revocation after it returns; that drive is best-effort. Call
`FeatureSet.ReconcileAPIKeyOrganizationArchives` after startup and
periodically to finish drives lost to a crash or a withdrawn actor; pass the
returned cursor back until it is empty. The selection requires
`OrganizationOwned` and the organization feature, and composition fails if the
archive revoker is not bound to the organization service. It also requires a
single-tenant graph: the revoker serves exactly one tenant, the only one the
durable admission (or else velocity) configuration lists.

### Scheduled permission narrowing

Set `APIKey.PermissionNarrowing` with a maintenance service actor and its
policy namespace, provision the actor's authority scope, and let application
policy allow it `identity.apikey.update` on each key owner. Run
`WorkerSet.NarrowAPIKeyPermissions(ctx, cursor, limit)` on a bounded schedule,
passing each `Next` back until `Done`, then start again from the zero cursor.
Each page narrows the stored grant of every active key that exceeds its
owner's current policy, user keys and, with `OrganizationOwned`, organization
keys, each as its own command. The selection needs a single-tenant graph and
refuses `LegacyConfiguration` and `RetainedRevision`: legacy keys are not
swept, and a retained revision's older keys do not decode under the current
profile, so those deployments rely on verification-time narrowing alone.

The sweep applies the configuration's `PermissionReduction` disposition.
Keep the default `Narrow`: under `Revoke` a sweep irreversibly revokes every
key, dormant ones included, whose owner's current policy dropped a permission,
so a transient policy misconfiguration revokes keys at the next page.

## Executable acceptance

The integration test uses real PostgreSQL and the supported public module pins:
registration, captured verification delivery, cookie baseline preservation,
genuine native bearer signin, HTTPS creation, native verification, graph restart,
secret-free original retry, zero-overlap rotation and terminal revocation. It
runs both fresh and populated operator migrations; disabled routes/metadata,
cookie-authority denial and retained-handle shutdown are asserted.

With a task-owned PostgreSQL fixture configured through the existing
`IDENTITY_REFERENCE_POSTGRES_PORT` contract, run the Reference module's
`TestReferencePostgresAPIKeyHTTPS` integration test with race detection. Use
task-owned Go caches and remove the fixture/caches after the bounded run.

`TestReferencePostgresLegacyAPIKeyHTTPS` additionally proves populated modern
migration, source-version-preserving import, unchanged bare verification, graph
reconstruction/original recovery, actual HTTPS rotation/revocation, logout and
disabled-configuration startup denial through the same public owners.

To preserve historical keys with no expiry, explicitly set
`AllowLegacyNoExpiry` in the named verify-only `APIKey.LegacyConfiguration`.
Pass a zero `Record.ExpiresAt` to digest-only import; no artificial deadline is
stored. Use a new immutable configuration rather than editing an installed
finite profile. Default legacy and every modern configuration still require
expiry. This opt-in does not change current owner/policy checks, the original
20-second evidence ceiling, terminal revocation or secret custody. Existing HTTP
rotation creates a finite modern successor using current issuance policy;
there is no new HTTP import route or unbounded issuance option.

`TestReferencePostgresLegacyNoExpiryAPIKeyHTTPS` proves populated modern-state
adoption, native import and unchanged verification, graph reconstruction and
original recovery, followed by HTTPS modern rotation/revocation and logout.

`TestReferencePostgresOrganizationAPIKeyHTTPS` proves fresh selected and populated
user-key upgrades, genuine registration/verification/native bearer signin,
HTTPS organization-key issue/retry, creator removal, independent verification,
other-owner rotation/revocation, native recovery denial and required-audit
rollback. It also proves user-only HTTP cannot mutate an organization key even
while direct organization support is selected. The regression was observed
failing under an intentionally wrong native view and passes with that view
restored. These profiles are not whole M21 or final release qualification.

## Safe metadata reads

The native guarded handle exposes `Get(ctx, apikey.GetRequest{...})` and
`List(ctx, apikey.ListRequest{...})`. Supply the genuine current password bearer
and tenant; omit `OrganizationID` for the caller's own keys. An explicit
organization target requires current native membership and policy, never the
creator's retained identity. Reads return copied stored records, not current
effective grants or authentication evidence. Expired/revoked records remain
metadata, and selected legacy absent expiry remains absent.

Exact-key Get requires only the existing schema. For List, select
`APIKey.MetadataPaging=true`, plan/apply `identity/apikey/postgres`, then
initialize the graph. Its user and optional organization indexes have separate
additive histories; historical base, legacy and organization SQL stays unchanged.
The bounded transactional index build may block concurrent writers: retain the
native migration/lock deadlines and schedule populated upgrades accordingly.
PostgreSQL selects its physical plan; result limits do not guarantee an examined
row bound or a particular index. Native read deadlines still apply.

Select `HTTPAPIKey.Get` and/or `.List` independently. A read-only selection needs
no `SecretNamespace`/`SecretKey` or mutation routes. If another session/MFA/email/
passkey safe reader exists, leave `StandaloneRate=nil`; metadata borrows exactly
that owner and emergency budget. Otherwise explicitly supply its namespace,
emergency-key ceiling and bounded synchronous `Degraded` recorder. Neither rate
admission nor emergency fallback replaces current native key authority.

Use HTTPS with exactly one `Authorization: Bearer ...` header, no body,
`Idempotency-Key` or alternate credentials:

```text
GET /v1/apikey/get?keyID=<canonical-key-id>
GET /v1/apikey/list?limit=50
GET /v1/apikey/list?limit=50&cursor=<unchanged-returned-position>
```

Optionally encode `configurationIDs` as one URL-encoded sorted JSON array,
for example `["reference-automation","reference-legacy"]`. The native maximum
is16 configurations and200 records per page. `organizationID` is accepted only
with both native and HTTP organization selection. Cursors are scoped live-view
positions, not held snapshots or reusable authorization. Each page repeats the
current policy/session/member checks; revocation, logout or graph closure denies.
Responses expose no secret/digest, issue no session and do not verify, debit or
mutate a key. Disabled reads appear in neither routes nor OpenAPI.

`TestReferencePostgresAPIKeyMetadataHTTPS` exercises genuine registration,
verification and bearer issuance, populated paging migration, read-only HTTPS,
terminal records, cursor reconstruction, shared/standalone safe ownership and
logout/closure. The organization and legacy metadata consumers exercise creator
removal, independent owner access, explicit transport selection, canonical legacy
IDs, absent expiry and profile filtering. These are selected-profile consumers,
not whole M21 or final release qualification.
