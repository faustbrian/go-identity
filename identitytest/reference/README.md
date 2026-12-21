# Reference handler test fixture

`github.com/faustbrian/go-identity/identitytest/reference` is an optional,
test-only module. It hosts an **actual composed `reference.Server`** over
verified loopback HTTPS without replacing its routes or policies.

Reserve the origin before composing the graph:

```go
func TestSelectedReference(t *testing.T) {
    fixture, err := referencetest.NewHandlerFixture(t, t.Context())
    if err != nil {
        t.Fatal(err)
    }

    // Use fixture.Origin() in the selected graph's network/origin settings.
    // Compose stores/providers/workers/features and reference.NewServer with
    // your ordinary public configuration. Apply migrations and initialize
    // only through those existing owners when your selected journey needs them.
    server := composeSelectedServer(t, fixture.Origin())
    if err := fixture.Start(server); err != nil {
        t.Fatal(err)
    }

    response, err := fixture.Client().Get(fixture.Origin() + "/healthz")
    if err != nil {
        t.Fatal(err)
    }
    defer response.Body.Close()
    if response.StatusCode != http.StatusOK {
        t.Fatalf("health status: %d", response.StatusCode)
    }
}
```

Import the module as `referencetest`. `composeSelectedServer` above represents
your normal graph setup, not another fixture API. The executable external
consumer in `handler_fixture_test.go` and `selected_reference_test.go` contains
a complete public composition: a lazy PostgreSQL pool and a selected empty
provider catalog, with native liveness and unavailable readiness. These tests
do not open PostgreSQL connections or prove initialized authentication journeys.

## Initialized PostgreSQL consumer

`TestHandlerFixtureInitializedReferencePostgresHTTPS` is a separate external-
package integration test. It uses the same public selected graph over a real
caller-owned PostgreSQL pool and this module's actual HTTPS fixture. It does
not require an additional database fixture module.

Prerequisites are Go 1.27 and an isolated loopback PostgreSQL instance supplied
by the existing repository `tools/testenv` harness. `TEST_DATABASE_URL` must
name that disposable fixture and its role must create and drop databases. The
test creates one uniquely named child database, registers cleanup immediately,
and removes only that child database after its graph and pool close. The
harness remains responsible for the PostgreSQL container. No production or
shared application database is appropriate.

The caller supplies `MigrationApplyPolicy`, then uses only public owners:

1. Compose `StoreSet`, `ProviderSet`, `WorkerSet`, `FeatureSet` and `Server`.
2. Plan and apply `identity/postgres`, `identity/risk/postgres` and
   `rate-limit/postgres` through `StoreSet.ReferenceMigrationPlan/Apply`.
3. Call `FeatureSet.Initialize`; no fixture helper performs these steps.

The HTTPS assertions observe `/healthz` returning 200 and `/readyz` returning
503 before initialization, then `/readyz` returning 200 after native migrations
and startup. The ordinary `/v1/oauth/provider-list?limit=1` route returns a real
empty page; invalid pagination remains denied. No named provider or external
provider call is selected. Closing the transport fixture leaves the native
graph ready and its pool open; closing the graph leaves the caller's pool open.
This proves the selected public catalog journey, not authentication journeys.

After building the existing `testenv` binary as described in
[Contributing](../../CONTRIBUTING.md), run from the repository root:

```sh
./testenv -services=postgresql -- sh -c \
  'cd identitytest/reference && GOWORK=off go test -p=1 -tags=integration -run "^TestHandlerFixtureInitializedReferencePostgresHTTPS$" -count=1 .'
```

## Ownership and cleanup

Each fixture owns one `127.0.0.1` listener, a fresh ephemeral test certificate,
its trusted client and private cookie jar. `Origin()` remains stable across
reserve/start/close. `Client()` is nil until `Start`, and after `Close`.
The client has a five-second timeout and does not follow redirects. Close
response bodies; do not mutate a shared client's fields during concurrent use.

Owner cleanup and context cancellation close the fixture, including partial
setup and an unstarted reserved listener. `Close()` is also safe to call
explicitly and concurrently. It cancels request contexts and closes active
connections, waiting at most one second for the serving loop, not for borrowed
handler callbacks. Cooperative callback completion and graph shutdown remain
the native Reference owner's responsibility. No pool, migration, worker or
graph lifecycle is owned by this fixture.

Independent fixtures support parallel tests. A fixture cannot restart and
accepts only a valid `*reference.Server`, never a substitute `http.Handler`.
Construction is unavailable outside a Go test binary. There are no production
configuration flags, authentication shortcuts or additional HTTP routes.

## Focused checks

With Go 1.27 and the repository workspace including this optional module:

```sh
go test -p=1 ./...
go test -race -p=1 -run TestHandlerFixture ./...
go vet -p=1 ./...
```

The dependency is one-way: this optional module imports Reference; neither the
base `identitytest` module nor Reference needs to import it.
