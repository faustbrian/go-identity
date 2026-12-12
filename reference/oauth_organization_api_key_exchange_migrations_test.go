package reference

import (
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func TestOAuthOrganizationAPIKeyExchangeHistoryRetainsInstalledUserPrefix(t *testing.T) {
	const schema = "oauth_organization_key_test"
	prefix, err := oauthUserAPIKeyExchangeSource(schema).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	history, err := oauthOrganizationAPIKeyExchangeMigrationHistory(t.Context(), schema)
	if err != nil {
		t.Fatal(err)
	}
	want, err := (oauthpg.OrganizationAPIKeyExchangeMigrationSource{
		Base: oauthUserAPIKeyExchangeSource(schema), Schema: schema, Version: 9,
	}).Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(prefix) != 8 || len(history.history) != 12 || !slices.Equal(history.history, want) ||
		!slices.Equal(history.history[:len(prefix)], prefix) {
		t.Fatal("organization history did not retain the exact installed USER prefix and native suffix")
	}
	if history.namespace != OAuthUserAPIKeyExchangeMigrationNamespace || !history.nativeOnly {
		t.Fatal("organization suffix changed the ledger or native runner boundary")
	}
	if history.history[3].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("retained USER prefix lost its concurrent-index boundary")
	}
	for i, step := range history.history {
		if step.Version() != migrations.Version(i+1) || history.owners[step.Version()] != oauthUserAPIKeyMigrationOwner ||
			history.executesInReference(step) {
			t.Fatal("organization history changed version allocation, ownership or executor selection")
		}
	}
	status := history.project(nil)[oauthUserAPIKeyMigrationOwner]
	if status.CurrentVersion != 0 || status.RequiredVersion != oauthOrganizationAPIKeyMigrationVersion || status.Compatibility != MigrationRequired {
		t.Fatal("missing organization suffix was not required", status)
	}
	_, err = buildMigrationPlan([]migrationSnapshot{{history: history, statuses: history.project(nil)}}, []ModuleID{oauthUserAPIKeyMigrationOwner})
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) {
		t.Fatal("Reference offered to execute the native-only organization history", err)
	}
}

func TestOAuthOrganizationAPIKeyExchangeGuardsReplaceOnlyUserSourceConstraint(t *testing.T) {
	const schema = "oauth_organization_key_test"
	user, err := oauthUserAPIKeyExchangeMigrationHistory(t.Context(), schema)
	if err != nil {
		t.Fatal(err)
	}
	guards := oauthOrganizationAPIKeyExchangeMigrationGuards(schema, user.guards)
	if !slices.Contains(user.guards[2].constraints, "grants.grants_api_key_source") {
		t.Fatal("organization guards mutated the USER-only validation contract")
	}
	if len(guards) != len(user.guards)+2 {
		t.Fatal("organization guards discarded installed prefix guards")
	}
	for i, guard := range user.guards {
		want := slices.DeleteFunc(slices.Clone(guard.constraints), func(name string) bool {
			return name == "grants.grants_api_key_source"
		})
		got := guards[i]
		if got.version != guard.version || got.schema != guard.schema || !slices.Equal(got.tables, guard.tables) ||
			!slices.Equal(got.columns, guard.columns) || !slices.Equal(got.constraints, want) {
			t.Fatal("organization selection changed an unrelated USER guard")
		}
	}
	owner := guards[len(user.guards)]
	source := guards[len(user.guards)+1]
	if owner.version != 9 || owner.schema != schema || !slices.Equal(owner.constraints, []string{"grants.grants_api_key_organization_owner"}) ||
		source.version != 11 || source.schema != schema || !slices.Equal(source.constraints, []string{"grants.grants_api_key_organization_source"}) {
		t.Fatal("organization guards did not select the native replacement constraints")
	}
}
