# Selected concrete HIBP configuration change

The existing provisioned profile remains the only durable owner. A trusted host
constructs the exact current and next real immutable HIBP Clients, obtains their
issued `ConfigurationBinding` values and selects a strictly positive native
configuration generation. This selected profile requires a different version,
different actual settings and a changed `MaxCandidateBytes`; relabeling alone
cannot become a configuration transition. No provider credential or candidate
is retained in this configuration metadata.

Prepare authenticates the current backend service policy/epoch and exact
profile revision. Original command/event intent is allocated once. Execute uses
the same native Work, current actor authority, expected revision/settings CAS,
protected audit and canonical outbox as the reset profile. Failure rolls back
the profile and domain effect together. There is no independent configuration
registry, command journal or local authorization epoch.

## Installation and compatibility

Install the original reset schema and provision the original opaque profile
first. `HIBPConfigurationMigrationSource` reserves four consecutive permanent
versions: bounded additive metadata and NOT VALID constraints, followed by
separate profile, stable-owner FK and closed effect-kind validation. Existing
effect rows, physical table names, migration checksums and retained command
bytes are not rewritten. Existing resets retain their original concrete
configuration version; the FK refers to stable tenant/profile ownership.

Next apply `HIBPConfigurationEnrollmentSource` at a separate permanent version
with the actual current Client binding, generation 1 and exact expected native
revision. This is explicit single-profile installation, not a traffic backfill
or version-only label. Enrollment preserves aggregate revision and original
command/event metadata. Failed preconditions must be resolved from the actual
profile, not retried with fabricated versions. Bounded lock timeouts fail the
installation rather than wait indefinitely.

Only then select the new executor and managed Reference consumer. A traffic
configuration change advances aggregate revision and durable configuration
generation together. Reset advances aggregate revision but cannot advance
configuration generation. Old reset commands still recover their historical
metadata; their current clear admission fails after a configuration change.
Old reset-only binaries must not be used to serve the new configuration after
its transition. Rollback means stopping the selected consumer, not deleting
retained history or running a destructive down migration.

## Current custody

`CurrentConfiguration` performs bounded current service authorization and actor
epoch/primary profile reads. Its issued observation is not a lease or bearer
proof. A consumer must authenticate exact actual Client binding, opaque scope
and native generation before cache/provider access, and recheck aggregate and
authority versions after IO. Old, foreign, unenrolled, unknown or unavailable
state denies; retained historical recovery does not authorize current access.

No observation timestamp, provider expiry, cached response or cache freshness
is copied or renewed by a configuration transition.

## Tenant disablement

The executor requires the deployment's kernel `GlobalAuthorityID`.
`CurrentConfiguration` reads the profile tenant's directory authority in the
same bounded call; a missing or disabled tenant returns Forbidden before any
cache or provider access. The observation carries the global and tenant
directory versions, and screening compares the whole observation before and
after provider IO, so a disable or restore committed during IO denies that
result. Disable and restore are owned by the kernel directory and each advance
the tenant version; a restored tenant is admitted only under its new version.

Migration: set `GlobalAuthorityID` to the deployment's kernel directory
authority and seed a directory row for every HIBP profile tenant before
selecting this version. A wrong `GlobalAuthorityID` or an unseeded tenant reads
as Forbidden, exactly like a disabled tenant, so screening for that tenant
stops until the directory is correct.

Configuration change and cache reset bind the same directory authority.
`Prepare` refuses a missing or disabled tenant and records the global authority
ID and both versions in the immutable command; `ApplyFeature` requires exactly
that enabled authority again in the original Work through the kernel's
`RequireActiveDirectoryAuthority`. A disable, restore or epoch change after
Prepare is refused as Forbidden, recovers as not committed and leaves the
profile unchanged; prepare again once the tenant is enabled. Execute refuses a
command whose directory authority differs from the executor's configured
`GlobalAuthorityID`. After upgrading, re-prepare only commands that never
reserved; committed or unknown older commands are read through Recover, since
re-preparing a committed reset would publish a second reset event. The HIBP range API has no provider key, so there is no key
lifecycle to cascade.
