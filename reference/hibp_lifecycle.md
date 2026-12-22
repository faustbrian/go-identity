# Opt-in managed HIBP lifecycle

This Go-only composition puts one tenant's HIBP screening under the native
lifecycle owners. Password flows that screen through it are refused for a
missing or disabled kernel directory tenant, use the provider Client of the
current native configuration generation, and deny a result when the
configuration, risk policy or directory changes during provider IO. The HIBP
signal's normalization, its audit attribution and these fences follow the
native risk policy. The flow's own risk decision does not: it still assesses
the signal with the `Screening.Policy` it was started with. It does not change
the default Reference graph, expose HTTP routes or provision from traffic.

Supply the provisioned `Profile`, the `Current` provider configuration (its
`PolicyVersion` is the profile's configuration version) and the reviewed
`Next` configuration, which must change `MaxCandidateBytes`. `Policy` is the
native risk-policy owner for the same tenant, `PolicyID` and `PolicyVersion`.
`GlobalAuthorityID` names the deployment's kernel directory authority. `Caller`
is the trusted service subject; each native owner gets its own action and
resource, and the Coordinator policies must authorize all three operations.

`NewManagedHIBPLifecycle(ctx, config, deps, transport, wall)` builds both
provider Clients on the borrowed transport, the cache-reset executors for both
configurations, the configuration and risk-policy executors with production
audit and canonical outbox contributors, and the current-policy screening over
them. It performs no database IO. Close the controls after callers stop.

Install with the native migration runner, using
`controls.MigrationSource(config, versions)` in the
`ManagedHIBPLifecycleMigrationNamespace` history. It installs the cache-reset
schema, the profile at revision one, the configuration schema (four
consecutive versions), the actual current Client enrollment, and the
risk-policy schema and initial policy. The kernel directory authority with a
row for the tenant, the service epochs for both authority namespaces, protected
audit and the canonical outbox are separate prerequisites. A wrong
`GlobalAuthorityID` or an unseeded tenant reads as Forbidden, like a disabled
tenant, so password setting stops for that tenant.

Use `controls.Configuration` to move to `Next`; the screening then selects the
next Client and refuses the retired one. `controls.CacheReset` and
`controls.NextCacheReset` reset the cache under each configuration, and
`controls.Policy` changes the risk policy. Each mutation requires the same
enabled directory authority at Prepare and inside its Work.

## Canonical outbox inside a Reference graph

HIBP and risk-policy commands publish canonical lifecycle events. When the
host also runs a Reference graph, set
`StoreConfiguration.CanonicalLifecycleOutboxHistory` so the Reference
migration catalog selects the upstream canonical `identity_outbox` history.
Its steps are native-only: after the Reference migrations, run
`identityoutbox.CanonicalLifecycleMigrationSource{}` with the native runner on
the existing `identity_outbox` ledger, then this profile's history. Without the
option, the Reference migration check reports the extended ledger as foreign.

## Local baseline

`identity-baseline migrate|serve --hibp-lifecycle` selects this composition
for the baseline's password signup, reset and change screening. `migrate`
installs the managed history after the Reference migrations and bootstraps
both service epochs; rerunning it changes nothing. `serve` routes every
password candidate through `controls.Assess`, so a disabled tenant is refused
before any provider request and a native configuration change moves the
running graph to the next Client.

The selection is one-way once migrated: `migrate --hibp-lifecycle` extends the
`identity_outbox` ledger with the canonical history and records its own
migration request, and the Reference migration check then expects
`CanonicalLifecycleOutboxHistory`. Keep `--hibp-lifecycle` on every later
`migrate` and `serve`; without it, the baseline's Reference migration check
refuses the extended ledger.
