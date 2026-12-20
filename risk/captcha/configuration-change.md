# Selected native verifier configuration change

This opt-in profile implements `captcha.configuration_changed.v1` through the
same provisioned native site authority, original Coordinator Work, required
audit and canonical outbox as [site disablement](configuration.md). It adds no
HTTP operation, provider registry, transaction owner or alternate emitter.

## Explicit selection and schema order

Construct `CaptchaSiteConfigurationChange` from an existing
`CaptchaSiteAuthority` and two reviewed immutable `CaptchaEvidenceCustody`
values, current and next. Both must authenticate the same single retained
evidence key, policy version, replay keys and exact tenant/provider/site/API
profile/configuration scope. At least one real verifier field must change,
such as the expected hostname or action; identical custody is rejected. Raw
provider credentials, site configuration and native commitments never enter
the lifecycle payload or public response.

The risk core derives a restricted, domain-separated keyed verifier binding
from its existing immutable configuration field owner. Existing per-command
`ConfigurationDigest`, signatures and canonical bytes remain unchanged. The
replay configuration label stays stable: the native authority's actual revision
is the causal configuration version, and a token's retained replay namespace
does not reset merely because its verifier hostname changes.

Install the original site authority schema first, then allocate a new version
for `CaptchaSiteConfigurationMigrationSource` in the same risk namespace. This
forward expansion uses bounded metadata locks, nullable columns and `NOT VALID`
constraints without scanning or rewriting old rows. The original migration
history and disable-only code remain valid. No populated-performance claim is
made. Never select new runtime code before schema installation succeeds.

For a **new** managed site, install separately versioned
`CaptchaSiteVerifierProvisioningSource{Change: reviewedChange}` as its explicit
trusted genesis instead of the original unbound provisioning source. An old,
conflicting or disabled row fails; it is never silently enrolled, updated or
revived. Native commitments in migration SQL are restricted retention metadata;
do not publish or log that SQL. Existing unbound sites require an independently
authorized enrollment/migration profile, not a traffic-driven fallback.

Every managed issuance/use repository explicitly selects
`Config.CaptchaSiteConfiguration` with exactly one matching current **or** next
immutable custody. A third verifier with the same labels is rejected at
construction. It cannot coexist with the original disable-only repository
selection. Nil retains the existing unmanaged immutable profile unchanged.
Reference's default CAPTCHA composition remains unmanaged and unchanged.

## Command and effects

Use `NewCaptchaSiteConfigurationChangeExecutor` with the independently
authenticated service-account caller. Existing current admission and recovery
policies must authorize exactly `identity.risk.captcha-site-configuration-change`
against `identity.captcha-site` and that opaque site ID. The existing
authorization owner supplies the monotonic actor epoch; the CAPTCHA owner does
not create actors or treat an ID as authentication.

Call `Prepare` once and retain the returned immutable original command, then
`Execute` or `Recover` that same command ID. Preparation allocates one distinct
random canonical event ID; full command fingerprint/journal custody binds the
old/new opaque verifier identities and original actor epoch. Changed retries
conflict. Busy and terminal negative retries return the original receipt without
a new Work, provider call or persisted effect.

Only an enabled revision1 row matching the exact current keyed binding may CAS
to enabled revision2 with the reviewed next binding. Required audit and canonical
outbox publication share that original Work; either failure rolls everything
back. The outbox must advertise the exact configuration-change capability and
install the existing canonical retained-ID unique index; no legacy JSON fallback
is permitted, including direct Coordinator admission. Events contain only
original opaque scope, actor/policy, primary occurrence time and causal revision.

Pre-provider reads deny the next verifier before commit and the old verifier
after commit. Issuance reservation/apply and protected-use reservation/check/
finalization repeat the exact binding read under the existing primary share
lock, fencing a simultaneous configuration change. No lock spans provider IO.
Old prepared/issued proofs remain historical facts, never current authority.
The new immutable custody cannot restore an old proof's configuration commitment.

Exact retained command/event/binding linkage proves commitment. The intact
original active row proves native noncommit under the original Coordinator's
locked recovery. Missing, foreign or corrupt state remains unknown. Release and
cleanup retain their existing non-positive-authority semantics.

## Finite limits

This profile supports one active revision1→2 change. Disabled state remains
terminal, and original disable-only commands still work against revision1 on
the expanded schema. Disabling a revision2 changed configuration, another
configuration revision, existing-row enrollment and secret/key/policy rotation
are separate unimplemented profiles; none is silently approximated. No whole
CAPTCHA-unit W2, live-provider or W3 qualification follows from this path.
