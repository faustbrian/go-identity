package reference

import (
	"reflect"
	"slices"
	"testing"

	mfapg "github.com/faustbrian/go-identity/mfa/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
)

func adminMFAResetFactorPrefix(t *testing.T) migrationHistory {
	t.Helper()
	base := mfapg.MigrationSource{Version: 1}
	var source migrations.Source = mfapg.ContinuationMigrationSource{Base: base, Version: 2}
	source = mfapg.TOTPFactorMigrationSource{Base: source, Version: 3}
	source = mfapg.RecoveryMigrationSource{Base: source, Version: 4}
	source = mfapg.URIRevealMigrationSource{Base: source, Version: 5}
	source = mfapg.TOTPActivationMigrationSource{Base: source, Version: 6}
	source = mfapg.PasswordContinuationMigrationSource{Base: source, Version: 7}
	prefix, err := source.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	owners := map[migrations.Version]ModuleID{}
	for _, step := range prefix {
		owners[step.Version()] = "identity/mfa/postgres"
	}
	return migrationHistory{namespace: "identity_mfa", history: prefix, owners: owners}
}

func TestAdminMFAResetStoragePreservesExistingFactorPrefixes(t *testing.T) {
	material := adminMFAResetFactorPrefix(t)
	prefix := slices.Clone(material.history)
	prior := []migrationHistory{material}
	got, err := adminMFAResetFactorStorageCatalog(t.Context(), slices.Clone(prior))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(prior[0].history, prefix) || len(prior[0].owners) != len(prefix) {
		t.Fatal("reset storage changed caller-owned installed prefix")
	}
	for _, h := range got {
		if h.namespace == "identity_mfa" && !reflect.DeepEqual(h.history[:len(prefix)], prefix) {
			t.Fatal("reset rewrote existing factor history")
		}
	}
	again, err := adminMFAResetFactorStorageCatalog(t.Context(), slices.Clone(got))
	if err != nil || !reflect.DeepEqual(again, got) {
		t.Fatal("selecting reset alongside installed factor storage duplicated native migrations", err)
	}
	if _, err := adminMFAResetFactorStorageCatalog(t.Context(), nil); err == nil {
		t.Fatal("reset invented a missing factor owner")
	}
}
