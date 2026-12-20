# Ordinary profile-write conformance

`IdentitytestStoreProfileWriteConformance` tests one existing ordinary data
transaction profile: a synthetic display-name update through
`identity.ProfileService`, an exact replay, and a fresh stale-version command
that returns the native `NotCommitted` outcome without changing profile data.
It does not expose transaction handles, inject failures or prove arbitrary
rollback, authentication, credential, policy or full-store CRUD behavior.

Call it only from tests with the owning `testing.TB`, its context and a
`StoreConformanceProfileWriteFactory`. The factory receives a fresh synthetic
tenant/user, initial name and inert image URI, new name and two command IDs.
Provision exactly that initial active aggregate at the supplied version in a
new isolated disposable store through the fixture's supported setup path.
The image is stored data; neither the helper nor fixture should fetch it.

Return the existing configured `*identity.ProfileService`, its primary
`identity.ProfileRepository`, and a `UserSaveRequest` for the supplied first
command, tenant, version and updated name. Supply the original trusted context
and schema revision from the fixture's supported composition; the toolkit
does not manufacture authorization or authenticate a subject. The service
must disclose the synthetic name and image for this profile. Use the existing
native unit of work and coordinator; do not build a replacement transaction
owner to satisfy the helper.

Register each resource's cleanup immediately with the supplied owner, before
further fallible setup. Cleanup needs its own bounded lifetime, not the
possibly canceled profile context. The helper does not acquire a connection,
reset a store or establish that a caller's store is isolated. Never provide a
shared, production or real-account fixture.

The helper checks the initial primary snapshot, committed name and next
aggregate version, identical replay result and unchanged primary snapshot,
then the stale command's explicit `NotCommittedError`/outcome and unchanged
snapshot. The stale command retains the original expected version but uses
the second command ID and a distinct synthetic name. It never retries an
unknown outcome or infers rollback from a timeout, error or cancellation.
All operations share a one-minute bound or earlier caller/test-owner lifetime.
Fail the owning test on any returned error; diagnostics do not include private
factory failures or request contents.

The toolkit's synthetic tests establish the helper's observations and mismatch
detection only. A real PostgreSQL consumer must supply its own supported native
fixture and run this profile before claiming native transaction conformance.
No native PostgreSQL or Reference qualification follows from the helper's unit
tests or from the separate read-only profile-join conformance suite.
