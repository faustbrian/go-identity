//go:build integration

package postgres

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	database "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5"
)

// TestRequireUserAnonymizeConsumerOwnersMissingHistory refuses readiness as
// Forbidden while the allowance history is absent: no identity schema, no
// application table, and a table without the validated allowance.
func TestRequireUserAnonymizeConsumerOwnersMissingHistory(t *testing.T) {
	dsn := os.Getenv("IDENTITY_POSTGRES_TEST_DSN")
	config, err := pgx.ParseConfig(dsn)
	if dsn == "" || err != nil || config.Host != "127.0.0.1" || config.Database != "identity_test" {
		t.Fatal("explicit disposable loopback database required")
	}
	ctx, stop := context.WithTimeout(t.Context(), 30*time.Second)
	defer stop()
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := admin.Close(cleanup); err != nil {
			t.Error(err)
		}
	}()
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "identity_owner_readiness_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error(err)
		}
	}()
	pool, err := database.Connect(ctx, database.Config{DSN: dsn, MaxConns: 2, Configure: func(c *database.PoolConfig) error { c.ConnConfig.Database = name; return nil }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := pool.Close(cleanup); err != nil {
			t.Error(err)
		}
	}()
	for _, row := range []struct {
		name  string
		setup string
	}{
		{"missing schema", ``},
		{"missing table", `CREATE SCHEMA identity`},
		{"missing allowance", `CREATE TABLE identity.user_anonymize_consumer_applications (consumer_id text NOT NULL)`},
	} {
		if row.setup != "" {
			if _, err := pool.Raw().Exec(ctx, row.setup); err != nil {
				t.Fatal(row.name, err)
			}
		}
		var forbidden identity.ForbiddenError
		if err := RequireUserAnonymizeConsumerOwners(ctx, pool); !errors.As(err, &forbidden) {
			t.Fatal(row.name, "readiness did not refuse an absent allowance history", err)
		}
	}
}
