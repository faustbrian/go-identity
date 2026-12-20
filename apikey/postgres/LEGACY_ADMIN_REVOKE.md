# Imported USER administrator revocation

`NewLegacyAdministrativeRevoker(primary)` explicitly selects the primary's
configured verify-only `AlgorithmLegacySHA256V1` profile. The borrowed primary
must already support that exact legacy configuration and canonical key-ID policy.
Construction does no IO, migration, bootstrap or credential generation. The
primary and its authorization/session owners must outlive concurrent calls.

The returned owner implements the existing `apikey.AdministrativeRevoker`.
Call `RevokeForUser` with the actual administrator's password bearer, explicit
same-tenant target user and imported key ID, exact current record version and
one original idempotency key. The request has no algorithm, configuration or
digest override. Ordinary `Service.RevokeForUser` remains modern-only.

The existing administrative Work independently requires the active human,
fresh original session and exact administrator-to-target and selected legacy
configuration permissions. It never authenticates as the target. A suspended
target remains revocable, but organization-owned keys and another user's keys
cannot be substituted. A modern key cannot be selected through this wrapper.

One Work atomically persists the existing deny-all tombstone and key/root/
configuration epochs, required audit, canonical lifecycle event and original
command effect. Record ID, actual owner, digest, historical dates (including an
explicitly supported absent expiry), name, metadata and replacement lineage stay
unchanged. No migration, quota debit, new key or new revocation store is added.

Retain the original request/idempotency key after uncertainty. An identical
retry discloses only its original receipt under current administrator authority;
it cannot repeat the transition or reveal material. Changed original intent
conflicts. Required-effect failure rolls back the tombstone and epochs. Restoring
a suspended owner does not reactivate its revoked key.

This profile does not select disabled/deprecated legacy configurations,
organization administration, new legacy issuance or another verification policy.
It changes neither bare SHA-256 compatibility nor modern generation/rotation.
