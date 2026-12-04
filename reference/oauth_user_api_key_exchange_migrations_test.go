package reference

import (
	"errors"
	"slices"
	"testing"

	identity "github.com/faustbrian/go-identity"
	migrations "github.com/faustbrian/go-migrations/v3"
	oauthpg "github.com/faustbrian/go-oauth-server/postgres"
)

func TestOAuthUserAPIKeyExchangeHistoryRequiresNativeInstall(t *testing.T) {
	const schema = "oauth_user_key_test"
	const owner ModuleID = "oauth-server/postgres"
	h, err := oauthUserAPIKeyExchangeMigrationHistory(t.Context(), schema)
	if err != nil {
		t.Fatal(err)
	}
	source := oauthpg.APIKeyExchangeMigrationSource{Base: oauthpg.MigrationSource{Schema: schema, Version: 1}, Schema: schema, Version: 2}
	want, err := source.Load(t.Context())
	if err != nil || len(want) != 8 || !slices.Equal(h.history, want) || h.namespace != OAuthUserAPIKeyExchangeMigrationNamespace {
		t.Fatal("Reference did not retain the exact published, device-free native history", err)
	}
	if want[3].TransactionMode() != migrations.TransactionModeNone {
		t.Fatal("native history lost its nontransactional index boundary")
	}
	for _, step := range want {
		if h.executesInReference(step) {
			t.Fatal("transactional command runner selected a step in the external OAuth history")
		}
	}
	status := h.project(nil)[owner]
	if status.CurrentVersion != 0 || status.RequiredVersion != 8 || status.Compatibility != MigrationRequired {
		t.Fatal("missing native history did not remain visible as required", status)
	}
	_, err = buildMigrationPlan([]migrationSnapshot{{history: h, statuses: h.project(nil)}}, []ModuleID{owner})
	var conflict identity.ConflictError
	if !errors.As(err, &conflict) {
		t.Fatal("Reference reported the required native history as a runnable or complete plan", err)
	}
}
