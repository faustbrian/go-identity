# Published namespace fixture: ordinary native Valkey acceptance

`TestPublishedNamespaceFixtureDeletesOnlyTrackedValkeyKeys` imports the published
`identitytest.NewValkeyNamespaceFixture` through this native consumer module's
normal public dependency lock. It uses the existing Valkey client dependency,
not an alternate store, service launcher or adapter-private key reconstruction.

The test seeds two exact synthetic keys under one independently allocated
namespace and a sentinel under another. It observes the owned values before
the owning subtest ends, lets the published helper invoke its registered
bounded cleanup callback, and verifies both exact owned keys are absent while
the independent sentinel retains its original value. The other fixture's
callback deletes and verifies only its own sentinel at parent cleanup. The
client remains open until both callbacks complete.

Track each attempted synthetic key before the fallible write. Callbacks issue
only exact-key `DEL` operations through the existing native client with the
helper's fresh bounded context. No scan, broad namespace deletion, shared flush,
private hashed key format or production credential is used. Values are ordinary
synthetic strings, not native session/API-key records or authorization material.

## Task-owned service run

Build the repository's existing `tools/testenv` command, then run the focused
test from the repository root through its `valkey-tls` lease:

```sh
GOWORK=off /path/to/task-owned/testenv -services=valkey-tls -- \
  go -C apikey/valkey test -mod=readonly -tags=integration -p=1 \
  -run '^TestPublishedNamespaceFixtureDeletesOnlyTrackedValkeyKeys$' -count=1
```

Use the required task-owned Go caches and obtain the shared-machine service
lease before running. The existing harness creates its own loopback-only TLS
primary and replica, per-run CA and disposable authentication material. It
passes only those connection settings to the child command and removes its
exact tracked containers and network afterward. Do not point this selected
test at an existing service or real credentials. No PostgreSQL is required.

## Claim boundary

This qualifies the published helper's cleanup lifecycle against real Valkey
for explicitly tracked ordinary synthetic keys. It does not qualify cleanup
of API-key adapter-private cache keys, transport-close deletion, credential
or quota behavior, or a full native fixture catalog. Those require a separately
supported public ownership path and their own native consumer acceptance.
