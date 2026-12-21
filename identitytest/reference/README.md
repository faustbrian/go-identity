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
