# Selected neutral One Tap connection epochs

The opt-in `OneTap.Start.ProviderAuthority` selection borrows the existing
`oauth/postgres.ProviderAuthority` on the same PostgreSQL pool as native One Tap.
Install `ProviderAuthorityMigrationSource` and then
`ProviderAuthorityOneTapProfileMigrationSource` after the OAuth schema, and
explicitly register the exact tenant/provider with
`ProviderAuthorityOperator.Apply` before serving this selection. Without the
profile-claim column every selecting start and callback fails closed with
Unavailable. Reference's migration catalog does not install this external
provider-primary history. There is no registration backfill or named-provider
driver. Keep the borrowed pool alive through Reference shutdown.

Construct the selection with `NewOneTapProviderAuthority(authority, key, epoch)`.
The key must match the configured One Tap tenant/provider, and the positive epoch
must be the registered live connection version, not its protocol profile version.
Assign the result to `OneTap.Start.ProviderAuthority` with any start profile:
a direct assertion, a Google popup or a redirect. Nil leaves the existing
profile unchanged. The first popup start (direct assertion or Google popup)
claims the authority for its credential profile; the other popup profile is
then refused, because both store indistinguishable flows. To move a provider
client to the other popup profile, drain the old profile's originals, then set
`provider_authorities.onetap_popup_profile` back to NULL for that
tenant/provider as an operator step before the new profile serves. Selecting
an epoch changes the start profile, so select it before or with the One Tap
rollout.

Start and callback require the exact enabled connection epoch and matching
protocol profile version. Native Work holds a shared lock on that authoritative
row through commit; provider disable cannot race a later protected effect.
The epoch is also included in the original sealed command profile. Re-enabling
the same protocol profile at a newer connection epoch cannot revive an earlier
deployment or authenticate its original flow. Select the new epoch and use a
fresh flow and idempotency key after an intentional reconfiguration.

The dedicated Reference witness uses a generic local test issuer and the actual
selected Start/callback and shared session/get/logout owners over verified TLS.
It then checks disabled and stale original-epoch denials without new sessions or
credential delivery. It is not named-provider or browser interoperability proof.

This profile supplies admission fencing, not lifecycle cleanup. Provider disable
does not consume pending/reserved browser transactions, erase retained grants,
acknowledge `identity/oauth/onetap`, or complete a provider-disable cascade.
Those outcomes require a native One Tap retirement consumer composed with the
session/capability owners and the original provider-disable admission. The current
session owner exposes authentication reservation/finalization, not a provider-
disable retirement operation; the existing acknowledgement owner is proxy-pair
specific. Do not manufacture an acknowledgement from a disabled current row.
Global compromise, unlink, privacy cleanup, full W2 and W3 remain separate.
