# Selected authoritative risk-policy owner

This profile implements the catalog `lifecycle.dimension.risk_policy` owner for
one provisioned tenant and opaque risk-policy aggregate. `risk_policies` is the
actual primary selection: it selects a concrete immutable core definition for
assessment and fences native evidence/counter phases. It is not a second mirror
of startup version labels. No key bytes, credentials, provider facts or validity
intervals enter either new policy table.

The single supported transition is `Current.TightenAuthenticationLimit(limit)`:
an immediate core version successor with a strictly lower positive
Authentication limit. Every other actual setting, required-signal order,
counter dimension/window and existing digest-key reference/generation stays
unchanged. The native constructor rejects any different successor. Actual key
rotation/retirement and other policy mutations are not selected here.

## Explicit adoption and rollout

1. Install `RiskPolicyMigrationSource` after the existing risk schema and Kernel
   commands, using an unused permanent migration version. It creates two empty
   owner tables with a two-second DDL lock timeout. Install
   `RiskPolicyProvisioningSource` separately at native generation/revision one;
   conflicting state fails rather than being upserted or reset. No historical
   data or counter backfill is performed.
2. Before permitting policy changes, upgrade **every selected** native issuer,
   reservation/use and protected-counter participant to `Config.ManagedPolicy`
   from the same authority's `SelectPolicy(actualPolicy)`. Install the existing
   issuance/reservation/durable-counter prerequisites first. Nil retains the
   earlier unselected behavior and consults no policy row; it must not be used
   as a fallback for selected traffic. This profile does not select CAPTCHA,
   lockout mutation or Valkey policy lifecycle.
3. Compose the existing `Executor` and call `Executor.NewPolicyIssuer` with the
   ordinary core issuer configuration and a nil Executor field. This binds the
   actual evaluator definition, highest existing linkage-key version and full
   retained key custody to that native selection without startup callbacks.
   Consuming repositories must use that issuer and the same actual durable
   counter policy. The host retains pool, source, clock and shutdown ownership.
4. Construct `RiskPolicyChangeExecutor` with the existing verified service
   caller, current command authorization policy, provisioned service epoch,
   native audit adapter and canonical outbox. The exact action is
   `identity.risk.policy-change`; its resource is `identity.risk-policy` with
   the opaque aggregate ID. Authorization PolicyVersion is distinct from core
   risk-policy version and native generation/revision.

`Prepare(ctx, originalID, expectedRevision)` reads actual primary/current actor
authority and allocates one original event. Retain the returned command for
`Execute`; an unknown outcome requires `Recover` with that original ID, never
new preparation. The native CAS, immutable domain effect, required audit,
canonical outbox and command result share the existing Coordinator Work.

See the [root typed contract](../../risk-policy-lifecycle.md) and
[Kernel original-event admission](../../postgres/risk_policy_lifecycle.md).
The existing outbox must implement `CanonicalRiskPolicyLifecycleContributor`;
legacy JSON fallback cannot satisfy the selected policy-change operation.

## Current reads and evidence

`CurrentPolicy(ctx)` returns copied non-secret actual primary metadata after
current service authorization and epoch admission: concrete core Binding,
native revision/generation, tenant/aggregate, existing digest-key reference and
generation, and observed authority epoch. It is an observation, not a lease or
continuing permission. `AssessCurrent` selects that actual immutable policy and
passes original scope/signal instants unchanged to pure core assessment; its
result is not permission to perform a protected effect.

Selected issuance rejects stale/foreign primary selection before fresh provider
work. Original issuance, evidence reservation/rebind, check/finalize and
protected counter reservation lock/recheck the primary row through their
original Work. The policy CAS needs the conflicting exclusive row lock. Existing
windows, aliases, retained keys and original evidence expiry are not reset.

Already committed evidence recovery remains an exact historical receipt under
current recovery authorization: it does not rerun providers, change its deadline
or make a predecessor selection usable. Existing proven-noncommit release stays
historical cleanup rather than a new current-policy grant. No key bytes or
bearers appear in policy commands, lifecycle payloads or automatic diagnostics.

## Bounds and verification

The dedicated `TestRiskPolicyNativeSelectionPostgres` uses the real Coordinator,
primary risk selection, durable counters, native audit and canonical outbox.
Its phone domain effect is an explicit test seam; this is not qualification of
the phone/password/OTP workflow or the entire risk/HIBP platform. Synthetic
provider callbacks perform no external traffic. It records actual new SQL,
driver binding types, bounded plans and timings against synthetic primary
genesis density without inventing command/effect history.

Disable policy-change traffic before reverting a selected deployment. Preserve
the forward schema, actual current selection and original histories; do not
restore an older core version, remove guards or fall back to unselected owners
after a committed transition. No destructive down migration is provided.

Downstream HIBP lifecycle composition must explicitly consume the published
actual `CurrentPolicy` owner projection and exact transition event. That
cross-owner adoption, key rotation and whole-unit qualification remain separate.
