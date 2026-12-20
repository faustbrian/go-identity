# Imported USER permission maintenance

`NewLegacyPermissionReductionStore(primary, fixed)` implements the existing
`apikey.Store` methods for one server-selected imported USER profile. `fixed`
is the existing `PermissionReductionStoreConfig`: exact tenant, actual USER
owner, distinct provisioned service actor and independent policy namespace.
The genuine primary must already configure modern USER/Narrow/no-cache service
and an explicit verify-only legacy SHA-256/Narrow/no-cache profile. Missing or
incompatible composition is rejected without I/O. Both owners are borrowed;
the primary and its pool must outlive the Store. There is no worker or closer.

First authenticate the original imported key with the native atomic verifier.
Use the retained successful result to construct `NewSourceAuthorityBinding`,
then `ObserveSourceAuthority` to obtain actual current owner/configuration/key
facts. `ScopePolicy.DecidePermissionReduction` constructs the exact comparison
input. These observations authenticate no human or service actor. Call
`ApplyPermissionReduction` through the selected Store using the original
decision and command. The Store independently re-observes the real facts,
checks the configured service actor's actual policy/epoch, and uses the
existing preparation, native Work, final fences, required audit and outbox.
Caller-supplied grants and epochs are not mutation authority.

The committed result durably narrows the immutable grant and advances the
original key/root/API-key authority versions. It preserves ownership, digest,
configuration, imported name, lifetime and existing lineage. A permitted absent
historical expiry stays absent. New issuance remains modern; this constructor
cannot issue a legacy credential, return its material, debit quota, or impersonate
the USER owner.

Keep the exact original decision for metadata-only retry. For an unknown outcome
retain the original typed `PermissionReductionUnknownError.Recovery` handle;
`ReconcilePermissionReduction` reports only its exact retained effect under
current service authorization. It never re-verifies, re-decides or reruns the
transition. An absent pre-Apply effect does not establish noncommit. A wrong
fingerprint or withdrawn actor grants no historical disclosure. Historical
results never become fresh credential authority.

This profile does not select organization keys, Revoke disposition, positive
cache composition, HTTP management, generic cascades or credential issuance.
The ordinary modern Store and its bytes remain unchanged. The native integration
test is a consumer of the public constructor and Store API, beginning with a
genuine password session and digest-only import; it uses no seeded identity,
credential or permission-reduction checkpoint.
