package postgres

import "testing"

func TestOAuthReauthenticationErasureAppendsToInstalledPreparationHistory(t *testing.T) {
	base := unlinkPreparationMigrationBase()
	installed, err := base.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	source := OAuthReauthenticationPreparationErasureMigrationSource{Base: base, Version: 17}
	next, err := source.Load(t.Context())
	if err != nil || len(next) != len(installed)+1 {
		t.Fatal("reauthentication must append one forward migration", err)
	}
	for i, old := range installed {
		if old != next[i] {
			t.Fatal("reauthentication migration replaced installed preparation history")
		}
	}
	if next[len(installed)].DownSQL() != "" {
		t.Fatal("erased preparation cannot have a destructive rollback")
	}
	if ret, err := (OAuthReauthenticationPreparationErasureMigrationSource{Base: base, Version: 16}).Load(t.Context()); err == nil || ret != nil {
		t.Fatal("migration reused an installed preparation version")
	}
}
