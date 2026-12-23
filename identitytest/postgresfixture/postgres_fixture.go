// Package postgresfixture binds isolated PostgreSQL test containers to a test's
// lifetime. It is an optional identitytest module; importing the base toolkit
// does not add container-runtime dependencies.
package postgresfixture

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/faustbrian/go-postgres/v3/postgrestest"
)

var (
	// ErrOwner reports a missing test owner or use outside a test process.
	ErrOwner = errors.New("postgresfixture: test owner required")
	// ErrContext reports a missing or unbounded acquisition context.
	ErrContext = errors.New("postgresfixture: bounded acquisition context required")
	// ErrSetup reports a missing explicit caller-owned migration callback.
	ErrSetup = errors.New("postgresfixture: migration setup required")
	// ErrOpen reports acquisition or setup failure. Native error details are not
	// exposed because they may contain the private test connection string.
	ErrOpen = errors.New("postgresfixture: database acquisition or setup failed")
)

// Open acquires an isolated test database using postgrestest.Open and registers
// its Shutdown with owner.Cleanup. It returns the actual database, not another
// pool, server or migration engine. Each call owns a separate container.
//
// A live test owner, a context with a deadline, and config.Setup are required.
// Setup must honor its context and apply the caller's existing migrations;
// postgrestest owns setup failure and panic cleanup. No external DSN is accepted.
// Nonpositive CleanupTimeout selects postgrestest's documented 30-second default.
// Cleanup uses a fresh timeout independent of acquisition cancellation and
// reports failure through owner without disclosing native connection details.
//
// Callers own connections they open through Database.DSN and must close them
// before fixture cleanup. DSN contains test credentials and must not be logged.
// Returned startup errors are sanitized to ErrOpen, except context cancellation
// and deadline expiration; setup panics retain postgrestest's native behavior.
func Open(owner testing.TB, ctx context.Context, config postgrestest.Config) (*postgrestest.Database, error) {
	return open(owner, ctx, config, postgrestest.Open)
}

func open(owner testing.TB, ctx context.Context, config postgrestest.Config, acquire func(context.Context, postgrestest.Config) (*postgrestest.Database, error)) (*postgrestest.Database, error) {
	if !testing.Testing() || owner == nil || (reflect.ValueOf(owner).Kind() == reflect.Pointer && reflect.ValueOf(owner).IsNil()) {
		return nil, ErrOwner
	}
	owner.Helper()
	if ctx == nil {
		return nil, ErrContext
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, bounded := ctx.Deadline(); !bounded {
		return nil, ErrContext
	}
	if config.Setup == nil {
		return nil, ErrSetup
	}
	if config.CleanupTimeout <= 0 {
		config.CleanupTimeout = 30 * time.Second
	}
	var ownership fixtureOwnership
	config.Setup = ownSetup(config.Setup, &ownership)
	database, err := acquire(ctx, config)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrOpen
	}
	registerCleanup(owner, ctx, config.CleanupTimeout, database.Shutdown)
	if ownership.marker != "" {
		owned.Store(database, ownership)
		owner.Cleanup(func() { owned.Delete(database) })
	}
	return database, nil
}

func registerCleanup(owner testing.TB, parent context.Context, timeout time.Duration, shutdown func(context.Context) error) {
	owner.Helper()
	owner.Cleanup(func() {
		//glippy:ignore context/no-background -- t.Cleanup runs after the test context is canceled; database shutdown keeps its values under the finite cleanup timeout.
		ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), timeout)
		defer cancel()
		if err := shutdown(ctx); err != nil {
			owner.Errorf("postgresfixture: database cleanup failed")
		}
	})
}
