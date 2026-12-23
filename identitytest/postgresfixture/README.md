# PostgreSQL fixture ownership

This optional module is part of the existing `identitytest` toolkit. It adds
test-owned isolated database acquisition without adding PostgreSQL or container
dependencies to the base toolkit. It uses
`github.com/faustbrian/go-postgres/v3/postgrestest` for startup, readiness, setup
failure handling and shutdown; it is not another server lifecycle.

## Consumer

Provide a migration callback using your repository's existing migration owner.
For example, the Identity PostgreSQL repository's callback should apply its
`MigrationSource` through the existing `go-migrations/v3` runner. The helper
does not choose migrations, synthesize schemas or assume the required identity
features. An intentionally empty setup must still be explicit.

```go
func testRepository(t *testing.T, migrate func(context.Context, string) error) {
    t.Helper()
    ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
    defer cancel()
    database, err := postgresfixture.Open(t, ctx, postgrestest.Config{
        Setup: migrate,
        CleanupTimeout: 10 * time.Second,
    })
    if err != nil {
        t.Fatal(err)
    }
    // Connect your repository using database.DSN(). Register pool cleanup after
    // Open returns so testing's last-in-first-out cleanup closes it first.
    // Never print or snapshot database.DSN(): it contains test credentials.
    _ = database
}
```

The imports are `github.com/faustbrian/go-identity/identitytest/postgresfixture`
and `github.com/faustbrian/go-postgres/v3/postgrestest`, plus standard-library
`context`, `testing`, and `time`.

Every Open creates a separate container. It accepts no existing-service DSN and
does not read production credentials or `TEST_DATABASE_URL`. It requires a
working local container runtime; never restart a working runtime for this test.
Migration callbacks must honor the supplied deadline and close their own
connections on success and failure. Setup errors and panics use the primitive's
existing cleanup behavior; returned acquisition/setup errors are deliberately
sanitized because native errors can contain connection details. Caller context
cancellation and deadline errors remain identifiable.

Cleanup receives its own timeout even after the caller cancels its context.
Failure marks the owning test failed without logging native error details.
Early `database.Shutdown` is allowed: the underlying primitive makes repeated
shutdown calls share the same result. Do not copy the returned database or
coordinate its container through unrelated global state.

## Reset a fixture namespace

`IdentitytestReset(t, ctx, database, IdentitytestResetRequest{Namespace: "identity"})`
removes every row from the tables of one schema and returns the count. It runs
only in a test binary and only on a database this package's `Open` created:
`Open` records the schemas the caller's Setup created and writes a random
marker into the database comment, and Reset checks both. `Open` therefore
overwrites any existing comment on the fixture database. `Open` always starts
its own container and accepts no external DSN, so Reset cannot reach another
database. It refuses
`pg_catalog`, `information_schema`, `public`, `pg_toast`, every other `pg_`
schema, schemas that existed before Setup or were created after it, and a
changed marker (`ErrNotFixture`, `ErrNamespace`). Tables are locked under
`SET LOCAL lock_timeout`; more than 100000 rows returns `ErrLimit` and an empty
namespace returns `ErrNotFound`, both without deleting anything. Every table in
the namespace, partitions included, is locked, counted and truncated with
`ONLY`, so inheritance children and partitions in other schemas keep their
rows. `TRUNCATE ... RESTRICT` makes a reference from another schema fail the
reset (`ErrReset`) instead of cascading outside the namespace, and a lock held
elsewhere fails it with `ErrReset` after the lock timeout.

## Focused unit checks

```sh
GOWORK=off go test -race -p=1 .
GOWORK=off go vet -p=1 .
```

The unit tests cover admission before acquisition, explicit setup forwarding,
sanitized acquisition failure, and bounded cancellation-independent cleanup.
They do not start a container and are not evidence of real PostgreSQL schema
or repository behavior. A real PostgreSQL consumer run requires a separate
task-owned fixture lease.

## Real PostgreSQL consumer

With a task-owned fixture lease and an already healthy local Docker daemon:

```sh
GOWORK=off go test -tags=integration -race -p=1 -count=1 -timeout=3m -run '^TestPostgresFixtureIntegration$' -v .
```

The dedicated integration consumer uses a digest-pinned PostgreSQL 18 Alpine
image through `postgrestest.Open`. An explicit setup callback creates one
synthetic table, then a separate consumer connection inserts and reads an
ordinary synthetic record. Owner completion shuts down its pool before the
fixture; a new connection to that owned endpoint must fail afterward. A second
case reaches a ready database before intentionally failing setup and verifies
that the native owner releases that endpoint too. No existing-service DSN or
production data is used. It proves fixture composition, not the Identity
repository's complete migration set.

Keep this service acceptance on a Docker-capable integration lane. The
service-free unit command above must not inherit the `integration` tag on a
runner without that prerequisite.
