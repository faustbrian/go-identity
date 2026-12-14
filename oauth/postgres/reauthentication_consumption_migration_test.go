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

func TestOAuthReauthenticationConsumptionMigrationKeepsExpansionSeparate(t *testing.T) {
	items, err := (ReauthenticationConsumptionMigrationSource{Schema: "oauth_rp", Version: 130, ValidationVersion: 131}).Load(context.Background())
	if err != nil || len(items) != 2 {
		t.Fatal("load separate consumption expansion and validation", err)
	}
	for index, name := range []string{"identity_oauth_reauthentication_consumption", "identity_oauth_reauthentication_consumption_validate"} {
		item := items[index]
		if item.Version() != migrations.Version(130+index) || item.Name() != name || item.TransactionMode() != migrations.TransactionModeDefault || item.DownSQL() != "" || !strings.HasPrefix(item.UpSQL(), "SET LOCAL lock_timeout = '5s';\n") || strings.Contains(item.UpSQL(), "@schema@") {
			t.Fatal("consumption migration lost forward-only separate transaction contract")
		}
	}
	if strings.Count(items[0].UpSQL(), "NOT VALID") != 1 || strings.Contains(items[0].UpSQL(), "VALIDATE CONSTRAINT") || strings.Count(items[0].UpSQL(), "ALTER TABLE ") != 1 {
		t.Fatal("expansion scans retained proof history under its metadata lock")
	}
	const validation = `SET LOCAL lock_timeout = '5s';
ALTER TABLE "oauth_rp".reauthentication_records
 VALIDATE CONSTRAINT reauthentication_consumption_complete;`
	if items[1].UpSQL() != validation {
		t.Fatal("consumption validation must follow the committed expansion")
	}
}

func TestOAuthReauthenticationConsumptionMigrationRejectsInvalidConfiguration(t *testing.T) {
	valid := ReauthenticationConsumptionMigrationSource{Schema: "oauth_rp", Version: 130, ValidationVersion: 131}
	for _, schema := range []string{"", "identity", "public", "information_schema", "pg_oauth", "bad-schema", "a;SELECT 1", strings.Repeat("a", 64)} {
		source := valid
		source.Schema = schema
		if items, err := source.Load(context.Background()); err == nil || items != nil {
			t.Fatal("invalid consumption namespace admitted")
		}
	}
	for _, versions := range [][2]migrations.Version{{0, 131}, {130, 0}, {130, 130}, {130, 129}, {130, migrations.Version(math.MaxInt64) + 1}} {
		source := valid
		source.Version, source.ValidationVersion = versions[0], versions[1]
		items, err := source.Load(context.Background())
		var invalid identity.InvalidInputError
		if items != nil || !errors.As(err, &invalid) || invalid.Field != "oauth_reauthentication_consumption_migration" {
			t.Fatal("invalid ordered consumption migration versions admitted", err)
		}
	}
	if items, err := valid.Load(nil); err == nil || items != nil {
		t.Fatal("nil consumption migration context admitted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if items, err := valid.Load(ctx); items != nil || !errors.Is(err, context.Canceled) {
		t.Fatal("consumption migration cancellation was replaced", err)
	}
}
