package reference

import (
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func TestOAuthSessionAccessHistorySelectsOnlyTheNativePrivateProfile(t *testing.T) {
	const schema = "oauth_private_store"
	const module ModuleID = "oauth-server/postgres"
	base := oauthpg.MigrationSource{Schema: schema, Version: 1}
	consent := oauthpg.ConsentMigrationSource{Base: base, Schema: schema, Version: 2}
	signing := oauthpg.SigningMigrationSource{Base: consent, Schema: schema, Version: 3}
	native := oauthpg.SessionAccessMigrationSource{Base: signing, Schema: schema, Version: 4}
	want, err := native.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	got, err := oauthSessionAccessMigrationHistory(t.Context(), schema)
	if err != nil || got.namespace != "identity_oauth_session_access" || !slices.Equal(got.history, want) {
		t.Fatal("private session access did not select the exact device-free native history", err)
	}
	for _, step := range got.history {
		if got.owners[step.Version()] != module {
			t.Fatal("private issuance history changed its owning module")
		}
	}
	installed := oidcLogoutMigrationRecords(t, want[:len(want)-1])
	plan, err := migrations.PlanUp(got.history, installed)
	if err != nil || len(plan.Steps()) != 1 {
		t.Fatal("adding private issuance did not preserve the installed signing prefix", err)
	}
	if got.project(oidcLogoutMigrationRecords(t, want))[module].Compatibility != MigrationCompatible {
		t.Fatal("installed native history did not become ready")
	}
}
