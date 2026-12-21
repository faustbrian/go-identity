# Canonical username lookup conformance

Explicitly select `StoreConformanceCanonicalUsernameLookup` with
`IdentitytestStoreUsernameConformance`, your public `*username.Policy`, and a
`StoreConformanceUsernameFactory`. The compiling
`ExampleIdentitytestStoreUsernameConformance` shows the consumer boundary.

The helper canonicalizes `Synthetic.User` and `sYNTHETIC.uSER` using
`username.Policy.Canonicalize`. Their canonical bytes and complete normalization
profile binding must agree. Each spelling is then queried using the existing
typed `UserListFilters` with `IdentifierUsername` and the **canonical** value.
Both exact queries must return the supplied synthetic user, unchanged, in a
single terminal page. A different canonical username, `synthetic.other`, must
return an empty terminal page, so an adapter that ignores the filter fails.

This proves normalization followed by exact canonical lookup, not raw
case-insensitive SQL or a new repository behavior. No raw case spelling is
passed to the exact-query API. The profile does not test signup, reservation,
uniqueness, credentials, login, authorization or cross-profile migration.

## Fixture ownership

Each call supplies `StoreConformanceUsernameSeed`: an independently generated
tenant and active user at version one, plus the synthetic username persistence
record. Preserve canonical bytes, profile ID, profile version and display
together. The fixture uses its existing supported setup path to provision
exactly that user and username in a new disposable store. It returns the native
`identity.UserDirectoryRepository`; the toolkit does not implement a store or
issue a write. No account or credential is needed.

Register each resource's cleanup immediately with the supplied `testing.TB`,
before further fallible setup. This includes snapshots materialized by List.
Cleanup needs its own bounded lifetime and must work after caller cancellation
or partial setup failure. Each call needs an isolated store namespace, including
parallel calls: the synthetic username deliberately recurs even though tenant
and user IDs are independent. Shared and production stores are unsupported;
the helper cannot validate a caller's store isolation.

The helper stops on cancellation and bounds setup/reads to one minute or an
earlier caller deadline; the test owner's cancellation also stops the work.
Fail the owning test on any error. Mismatches and fixture failures use fixed
diagnostics rather than returning private adapter errors.

The toolkit's own exact-key test port proves helper behavior only. It does not
qualify a PostgreSQL adapter or establish the entire store-conformance catalog.
A native consumer must separately run this selected profile against its real
isolated fixture.
