package reference

import (
	"reflect"
	"slices"
	"testing"

	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func TestOAuthOIDCClientUpdateHistoryKeepsInstalledIssuerPrefix(t *testing.T) {
	const owner ModuleID = "oauth-server/postgres"
	for _, profile := range []struct {
		name   string
		public bool
		silent bool
	}{
		{name: "basic"},
		{name: "public", public: true},
		{name: "public_silent", public: true, silent: true},
	} {
		t.Run(profile.name, func(t *testing.T) {
			selected := &oauthConfidentialOIDCState{schema: "oauth_store", public: profile.public, silent: profile.silent}
			base, err := oauthConfidentialOIDCSelectedMigrationHistory(t.Context(), selected)
			if err != nil {
				t.Fatal(err)
			}
			selected.clientMutations = &oauthOIDCClientMutationsState{update: true}
			unchanged, err := oauthConfidentialOIDCSelectedMigrationHistory(t.Context(), selected)
			if err != nil || !reflect.DeepEqual(unchanged, base) {
				t.Fatal("selecting replacement changed the installed issuer history or its guards", err)
			}
			updates, err := oauthOIDCClientUpdateMigrationHistory(t.Context(), unchanged, selected.schema)
			if err != nil {
				t.Fatal(err)
			}
			native, err := (oauthpg.ClientUpdateMigrationSource{
				Base: fixedMigrationSource(base.history), Schema: selected.schema, Version: oauthOIDCClientUpdateMigrationVersion,
			}).Load(t.Context())
			if err != nil || updates.namespace != oauthOIDCClientUpdateHistory || updates.namespace == base.namespace ||
				len(updates.history) != 1 || !slices.Equal(updates.history, native[len(base.history):]) {
				t.Fatal("replacement did not retain the exact independent native suffix", err)
			}
			if len(updates.guards) != 1 || updates.guards[0].version != oauthOIDCClientUpdateMigrationVersion ||
				updates.guards[0].schema != selected.schema || !slices.Equal(updates.guards[0].constraints, []string{"managed_clients.managed_client_independent_authority"}) {
				t.Fatal("replacement readiness omitted its named independent-authority guard")
			}
			installed := oidcLogoutMigrationRecords(t, base.history)
			plan, err := migrations.PlanUp(base.history, installed)
			if err != nil || len(plan.Steps()) != 0 {
				t.Fatal("replacement required rewriting the installed issuer prefix", err)
			}
			suffix, err := migrations.PlanUp(updates.history, nil)
			missing := mergeMigrationStatus(base.project(installed)[owner], updates.project(nil)[owner])
			if err != nil || len(suffix.Steps()) != 1 || missing.Compatibility != MigrationRequired || missing.RequiredVersion != oauthOIDCClientUpdateMigrationVersion {
				t.Fatal("the installed issuer prefix incorrectly satisfied the separate update history", err)
			}
			installedSuffix := oidcLogoutMigrationRecords(t, updates.history)
			complete := mergeMigrationStatus(base.project(installed)[owner], updates.project(installedSuffix)[owner])
			if complete.Compatibility != MigrationCompatible || complete.CurrentVersion != oauthOIDCClientUpdateMigrationVersion || complete.RequiredVersion != oauthOIDCClientUpdateMigrationVersion {
				t.Fatal("installed replacement suffix did not make the aggregate issuer current at version nine")
			}
		})
	}
}
