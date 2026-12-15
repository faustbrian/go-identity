package postgres

import (
	"context"
	"errors"
	"math"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func TestConsumingOnlineMigrationPreservesLegacyCustody(t *testing.T) {
	legacy, err := (ConsumingMigrationSource{Schema: "otp_store", Version: 1400}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := ConsumingOnlineMigrationSource{Schema: "otp_store", Version: 1401, ValidationVersion: 1402}
	history, err := source.Load(t.Context())
	if err != nil || len(history) != 2 {
		t.Fatal("online custody requires separately versioned expansion and validation", err)
	}
	for index, version := range []migrations.Version{1401, 1402} {
		step := history[index]
		if step.Version() != version || step.TransactionMode() != migrations.TransactionModeDefault || step.DownSQL() != "" {
			t.Fatal("online custody steps must be transactional and forward-only")
		}
	}
	expand := history[0].UpSQL()
	if strings.Count(expand, " NOT VALID") != 1 || strings.Replace(expand, " NOT VALID", "", 1) != legacy[0].UpSQL() {
		t.Fatal("online expansion changed the legacy nullable columns, custody predicate or trigger")
	}
	const validation = "SET LOCAL lock_timeout='5s';\nALTER TABLE \"otp_store\".challenges VALIDATE CONSTRAINT otp_original_custody;\n"
	if history[1].UpSQL() != validation {
		t.Fatal("custody validation must have its own lock-bounded transaction")
	}
	original := history[0]
	history[0] = migrations.Migration{}
	reloaded, err := source.Load(t.Context())
	if err != nil || reloaded[0] != original {
		t.Fatal("caller changed retained online history", err)
	}
}

func TestConsumingOnlineMigrationRejectsUnsafeInput(t *testing.T) {
	for name, source := range map[string]ConsumingOnlineMigrationSource{
		"zero":                {},
		"missing-schema":      {Version: 1401, ValidationVersion: 1402},
		"missing-expand":      {Schema: "otp_store", ValidationVersion: 1402},
		"missing-validation":  {Schema: "otp_store", Version: 1401},
		"same-version":        {Schema: "otp_store", Version: 1401, ValidationVersion: 1401},
		"reversed-version":    {Schema: "otp_store", Version: 1402, ValidationVersion: 1401},
		"expand-overflow":     {Schema: "otp_store", Version: migrations.Version(math.MaxInt64) + 1, ValidationVersion: migrations.Version(math.MaxInt64) + 2},
		"validation-overflow": {Schema: "otp_store", Version: 1401, ValidationVersion: migrations.Version(math.MaxInt64) + 1},
	} {
		t.Run(name, func(t *testing.T) {
			history, err := source.Load(t.Context())
			var invalid identity.InvalidInputError
			if !errors.As(err, &invalid) || len(history) != 0 {
				t.Fatal("unsafe online custody emitted executable history", err)
			}
		})
	}
	for _, schema := range []string{"public", "identity", "information_schema", "pg_otp", "1otp", "OTP", "otp\";DROP SCHEMA identity", strings.Repeat("a", 64)} {
		if history, err := (ConsumingOnlineMigrationSource{Schema: schema, Version: 1401, ValidationVersion: 1402}).Load(t.Context()); err == nil || len(history) != 0 {
			t.Fatal("unsafe namespace admitted")
		}
	}
	for _, schema := range []string{"a", "otp_2", strings.Repeat("a", 63)} {
		if _, err := (ConsumingOnlineMigrationSource{Schema: schema, Version: migrations.Version(math.MaxInt64) - 1, ValidationVersion: migrations.Version(math.MaxInt64)}).Load(t.Context()); err != nil {
			t.Fatal("bounded namespace or version rejected", err)
		}
	}
	source := ConsumingOnlineMigrationSource{Schema: "otp_store", Version: 1401, ValidationVersion: 1402}
	if history, err := source.Load(nil); err == nil || len(history) != 0 {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if history, err := source.Load(ctx); !errors.Is(err, context.Canceled) || len(history) != 0 {
		t.Fatal("cancellation lost", err)
	}
}
