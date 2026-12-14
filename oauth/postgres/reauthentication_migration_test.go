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

func TestReauthenticationMigrationIsAdditiveAndBounded(t *testing.T) {
	items, err := (ReauthenticationMigrationSource{Schema: "oauth_rp", Version: 120, ValidationVersion: 121}).Load(context.Background())
	if err != nil || len(items) != 2 {
		t.Fatal("load separate RP expansion and validation", err)
	}
	for index, name := range []string{"identity_oauth_reauthentication", "identity_oauth_reauthentication_validate"} {
		item := items[index]
		if item.Version() != migrations.Version(120+index) || item.Name() != name || item.TransactionMode() != migrations.TransactionModeDefault || item.DownSQL() != "" {
			t.Fatal("RP extension changed its separate forward-only transaction contract")
		}
		if !strings.HasPrefix(item.UpSQL(), "SET LOCAL lock_timeout = '5s';\n") || strings.Contains(item.UpSQL(), "@schema@") {
			t.Fatal("RP migration lost its bounded acquisition or quoted namespace")
		}
	}
	sql := items[0].UpSQL()
	for _, required := range []string{
		"identity.account.link-start", "identity.oauth.signin-start", "identity.oauth.reauthentication-start",
		"identity.oauth.reauthenticate", "reauthentication_records", "REFERENCES identity.commands",
		"session_id IS NOT NULL AND session_version IS NOT NULL", "preauth_id IS NULL",
		"octet_length(record) BETWEEN 1 AND 32768",
		`ALTER TABLE "oauth_rp".transactions`,
		"DROP CONSTRAINT transactions_operation_check", "DROP CONSTRAINT transactions_check1",
	} {
		if !strings.Contains(sql, required) {
			t.Fatalf("extension omitted %q", required)
		}
	}
	if strings.Count(sql, "NOT VALID") != 2 || strings.Contains(sql, "VALIDATE CONSTRAINT") || strings.Count(sql, "ALTER TABLE ") != 1 {
		t.Fatal("expansion must replace both guards without scanning retained history")
	}
	const validation = `SET LOCAL lock_timeout = '5s';
ALTER TABLE "oauth_rp".transactions
 VALIDATE CONSTRAINT transactions_operation_check,
 VALIDATE CONSTRAINT transactions_check1;`
	if items[1].UpSQL() != validation {
		t.Fatal("validation must scan only after the expansion transaction commits")
	}
	for _, item := range items {
		for _, forbidden := range []string{"DROP TABLE", "UPDATE ", "INSERT ", "DELETE ", "BEGIN;", "COMMIT;"} {
			if strings.Contains(item.UpSQL(), forbidden) {
				t.Fatalf("RP migration rewrites history or owns the runner transaction: %s", forbidden)
			}
		}
	}
}

func TestReauthenticationMigrationRejectsInvalidConfiguration(t *testing.T) {
	valid := ReauthenticationMigrationSource{Schema: "oauth_rp", Version: 120, ValidationVersion: 121}
	for _, schema := range []string{"", "identity", "public", "information_schema", "pg_oauth", "bad-schema", "a;SELECT 1", strings.Repeat("a", 64)} {
		source := valid
		source.Schema = schema
		if got, err := source.Load(context.Background()); err == nil || got != nil {
			t.Fatalf("invalid namespace %q admitted", schema)
		}
	}
	for _, versions := range [][2]migrations.Version{
		{0, 121}, {120, 0}, {120, 120}, {120, 119},
		{migrations.Version(math.MaxInt64) + 1, migrations.Version(math.MaxInt64) + 2},
		{120, migrations.Version(math.MaxInt64) + 1},
	} {
		source := valid
		source.Version, source.ValidationVersion = versions[0], versions[1]
		got, err := source.Load(context.Background())
		var invalid identity.InvalidInputError
		if got != nil || !errors.As(err, &invalid) || invalid.Field != "oauth_reauthentication_migration" {
			t.Fatalf("invalid ordered versions %v admitted: %v", versions, err)
		}
	}
	if got, err := valid.Load(nil); err == nil || got != nil {
		t.Fatal("nil context admitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if got, err := valid.Load(ctx); got != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("cancellation was replaced", err)
	}
	valid.Version, valid.ValidationVersion = migrations.Version(math.MaxInt64)-1, migrations.Version(math.MaxInt64)
	if got, err := valid.Load(context.Background()); err != nil || len(got) != 2 || got[1].Version() != migrations.Version(math.MaxInt64) {
		t.Fatal("valid maximum ordered versions rejected", err)
	}
}
