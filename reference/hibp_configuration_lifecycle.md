# Opt-in HIBP concrete configuration lifecycle

This profile does not change the default Reference graph. Install the selected
native schema, profile and actual current-Client enrollment described in
`risk/postgres/hibp_configuration.md` before serving it. The original backend
service policy and actor epoch authorize the native opaque profile; a provider
version label, retained command result or local cache generation cannot do so.

Construct the actual current and next `HIBPCacheScreening` owners with the same
opaque tenant/profile and their respective immutable configurations and reset
controls. Obtain both `ConfigurationBinding` values and construct the selected
native `HIBPConfigurationChangeAuthority` and executor from that exact pair.
Only a real selected setting change is accepted; this profile changes
`MaxCandidateBytes`, for example from 128 to 64, alongside a distinct version.

```go
// currentCache, nextCache and changeControl are the actual configured owners.
screening, err := reference.NewHIBPConfigurationScreening(
    currentCache, nextCache, changeControl,
)
if err != nil {
    return err
}
signal, err := screening.Assess(ctx, request)
```

Route the selected pair exclusively through this managed owner, not directly
through either borrowed cache owner or through independent per-Client wrappers.
The caller supplies the version of the native-selected actual configuration;
it cannot select the active Client. A relabeled or swapped concrete pair,
foreign tenant/profile, unavailable native custody or stale configuration
fails before cache/provider access. A successful provider result is fenced
again against current aggregate and service epoch after IO.

When native Work first selects the next Client, its first managed request uses
the original Client's idempotent cancel/drain contract before next-provider IO.
No lock is held across drain, policy, database, audit or provider callbacks.
Drain is bounded by the caller and ten seconds, and current native custody is
checked again afterward. It adds no worker, retry loop, configuration registry
or local authorization epoch. This preserves the selected per-process outbound
limit of eight while requests from the retired Client are still in flight.
Caller admission is bounded by the smaller concrete `MaxWaiters` limit.

Separate immutable Clients retain separate private caches. No old cached
response, observation timestamp or provider expiry is copied or renewed.
Neutral risk evidence is not password acceptance, signup or reset authority;
the existing password/risk workflow still owns that decision. Required provider
observation audit and native Work/audit/canonical outbox remain distinct owners.

The host owns the borrowed transport, observation dependencies, native control
and both cache owners. Stop and join callers before closing them. Closing the
old Client is irreversible; failure or rollback must not reactivate it locally.
A subsequent configuration transition requires another exact native generation
and reviewed actual pair, not a local version-label update.

Screening compares the whole native current observation before and after
provider IO, including the kernel directory versions. A disabled or missing
tenant is Forbidden before IO, and a disable and restore or a global epoch bump
during IO denies that result. The configuration executor needs the
deployment's `GlobalAuthorityID` and a seeded directory row for the tenant.
The HIBP range API has no provider key, so there is no key lifecycle here.
