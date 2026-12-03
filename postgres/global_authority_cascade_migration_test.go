package postgres

import (
	"context"
	"strings"
	"testing"

	identity "github.com/faustbrian/go-identity"
)

func TestGlobalAuthorityCascadeHistoryOnlyAppends(t *testing.T) {
	ctx := context.Background()
	base := DirectoryAuthorityMigrationSource{Base: MigrationSource{}, Version: 31,
		GlobalAuthorityID: "deployment-a", TenantIDs: []identity.TenantID{"tenant-a"}}
	previous, err := base.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := GlobalAuthorityCascadeMigrationSource{Base: base, Version: 32}
	next, err := source.Load(ctx)
	if err != nil || len(next) != len(previous)+1 {
		t.Fatal("deployment admissions must append one forward migration", err)
	}
	for i, m := range previous {
		if next[i].Version() != m.Version() || next[i].UpSQL() != m.UpSQL() {
			t.Fatal("global admission migration rewrote retained identities or SQL")
		}
	}
	up := next[len(previous)].UpSQL()
	if !strings.Contains(up, "SET LOCAL lock_timeout") || !strings.Contains(up, "REFERENCES identity.commands") || strings.Contains(up, "REFERENCES identity.users") {
		t.Fatal("deployment admission must use the existing command history without requiring a user")
	}
	source.Version = 31
	if _, err := source.Load(ctx); err == nil {
		t.Fatal("a reused migration version was accepted")
	}
}
