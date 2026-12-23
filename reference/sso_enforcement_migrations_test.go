package reference

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"

	sessionpg "github.com/faustbrian/go-identity/session/postgres"
	migrations "github.com/faustbrian/go-migrations/v3"
	organizationpg "github.com/faustbrian/go-organization/postgres"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestRequiredSSOMigrationCatalogUsesNativeSourcesAndOrderedOwners(t *testing.T) {
	ctx := t.Context()
	catalog, err := requiredSSOMigrationCatalog(ctx, nil, "recovery_store")
	if err != nil {
		t.Fatal(err)
	}
	want := []struct {
		namespace string
		owner     ModuleID
		sources   []migrations.Source
	}{
		{"identity_organization", "organization/postgres", []migrations.Source{
			organizationpg.MigrationSource{Version: 1}, organizationpg.OperationLookupTransactionalMigrationSource{Version: 2},
		}},
		{"identity_organization_credential_authority", "organization/postgres", []migrations.Source{organizationpg.CredentialAuthorityMigrationSource{Version: 1}}},
		{"identity_organization_domains", "organization/postgres", []migrations.Source{
			organizationpg.DomainClaimMigrationSource{Version: 1}, organizationpg.DomainEvidenceMigrationSource{Version: 2},
		}},
		{"identity_enterprise_oidc", "sso/postgres", []migrations.Source{
			ssopg.ProviderMigrationSource{Version: 1}, ssopg.ProviderUpdateMigrationSource{Version: 2},
			ssopg.ProviderCredentialsMigrationSource{Version: 3}, ssopg.ProviderEnableMigrationSource{Version: 4},
		}},
		{"identity_sso_enforcement", "sso/postgres", []migrations.Source{
			ssopg.ProviderEnforcementMigrationSource{Version: 1}, ssopg.RequiredEnforcementMigrationSource{Version: 2},
			ssopg.EnforcementPolicyDomainsMigrationSource{Version: 3},
		}},
		{"identity_sso_recovery_session", "identity/session/postgres", []migrations.Source{
			sessionpg.SSORecoverySessionMigrationSource{Schema: "recovery_store", Version: 1},
			sessionpg.SSORecoverySessionUseMigrationSource{Schema: "recovery_store", Version: 2},
		}},
	}
	if len(catalog) != len(want) {
		t.Fatalf("got %d histories, want %d", len(catalog), len(want))
	}
	for i, expected := range want {
		history := catalog[i]
		if history.namespace != expected.namespace {
			t.Fatalf("history %d = %q, want %q", i, history.namespace, expected.namespace)
		}
		var native []migrations.Migration
		for _, source := range expected.sources {
			steps, err := source.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			native = append(native, steps...)
		}
		if !slices.Equal(history.history, native) {
			t.Fatalf("%q changed published native migration identity or source bytes", history.namespace)
		}
		if len(history.owners) != len(native) {
			t.Fatalf("%q has missing or extraneous owners", history.namespace)
		}
		for _, step := range native {
			if history.owners[step.Version()] != expected.owner {
				t.Fatalf("%q version %d has wrong native owner", history.namespace, step.Version())
			}
		}
	}
}

func TestRequiredSSOMigrationCatalogReusesSharedPrefixesAndAddsMissingPredecessors(t *testing.T) {
	ctx := t.Context()
	baseline, err := requiredSSOMigrationCatalog(ctx, nil, "session_store")
	if err != nil {
		t.Fatal(err)
	}
	providers, err := enterpriseProviderMigrationHistory(ctx, true, true)
	if err != nil {
		t.Fatal(err)
	}
	baseline[3] = providers
	for _, selected := range [][]int{{}, {0}, {1}, {2}, {3}, {0, 1, 2, 3}, {0, 1, 2, 3, 4, 5}} {
		t.Run(ssoMigrationSelectionName(selected), func(t *testing.T) {
			var before []migrationHistory
			for _, index := range selected {
				before = append(before, baseline[index])
			}
			after, err := requiredSSOMigrationCatalog(ctx, slices.Clone(before), "session_store")
			if err != nil {
				t.Fatal(err)
			}
			if len(after) != len(baseline) {
				t.Fatalf("missing or duplicate history: got %d, want %d", len(after), len(baseline))
			}
			for i, want := range baseline {
				if after[i].namespace != want.namespace {
					t.Fatalf("predecessor %q appears after a dependent history", want.namespace)
				}
			}
			for _, prior := range before {
				index := slices.IndexFunc(after, func(h migrationHistory) bool { return h.namespace == prior.namespace })
				if index < 0 || !reflect.DeepEqual(after[index], prior) {
					t.Fatalf("rewrote installed history %q", prior.namespace)
				}
			}
			if !reflect.DeepEqual(before, selectSSOMigrationHistories(baseline, selected)) {
				t.Fatal("mutated caller's installed histories")
			}
		})
	}
}

func TestRequiredSSOMigrationCatalogGuardsExactObjectsInSelectedSchema(t *testing.T) {
	for _, schema := range []string{"session_store", "selected_recovery"} {
		t.Run(schema, func(t *testing.T) {
			catalog, err := requiredSSOMigrationCatalog(t.Context(), nil, schema)
			if err != nil {
				t.Fatal(err)
			}
			want := map[string][]migrationGuard{
				"identity_sso_enforcement": {
					{version: 1, schema: "sso_providers", tables: []string{"enforcement_policies"}},
					{version: 2, schema: "sso_providers", columns: []string{
						"enforcement_policies.recovery_user_id", "enforcement_policies.recovery_totp_id",
						"enforcement_policies.recovery_totp_version", "enforcement_policies.recovery_factor_authority_version",
					}, constraints: []string{"enforcement_policies.enforcement_policies_mode_recovery_check"}},
					{version: 3, schema: "sso_providers", tables: []string{"enforcement_policy_domains"},
						constraints: []string{"enforcement_policy_domains.enforcement_policy_domains_pkey",
							"enforcement_policy_domains.enforcement_policy_domains_tenant_id_organization_id_fkey"}},
				},
				"identity_sso_recovery_session": {
					{version: 1, schema: schema, tables: []string{"sso_recovery_sessions"}},
					{version: 2, schema: schema, columns: []string{"sso_recovery_sessions.used_at", "sso_recovery_sessions.use_command_id"},
						constraints: []string{"sso_recovery_sessions.sso_recovery_sessions_use_pair"}},
				},
			}
			for namespace, guards := range want {
				index := slices.IndexFunc(catalog, func(h migrationHistory) bool { return h.namespace == namespace })
				if index < 0 || !reflect.DeepEqual(catalog[index].guards, guards) {
					t.Fatalf("%q did not guard the exact native physical objects in %q", namespace, schema)
				}
			}
		})
	}
}

func TestRequiredSSOMigrationCatalogRejectsInvalidSchemaAndCancellation(t *testing.T) {
	for _, schema := range []string{"", "invalid-schema"} {
		if catalog, err := requiredSSOMigrationCatalog(t.Context(), nil, schema); err == nil || catalog != nil {
			t.Fatal("invalid recovery schema returned installable history")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if catalog, err := requiredSSOMigrationCatalog(ctx, nil, "session_store"); !errors.Is(err, context.Canceled) || catalog != nil {
		t.Fatal("cancelled catalogue did not preserve cancellation without partial history", err)
	}
}

func TestRequiredSSOMigrationCatalogRejectsConflictingSharedAuthorityOrder(t *testing.T) {
	catalog, err := requiredSSOMigrationCatalog(t.Context(), nil, "session_store")
	if err != nil {
		t.Fatal(err)
	}
	for _, before := range [][]migrationHistory{
		{catalog[3], catalog[0]},
		{catalog[1], catalog[0]},
		{catalog[0], catalog[0]},
	} {
		if after, err := requiredSSOMigrationCatalog(t.Context(), before, "session_store"); err == nil || after != nil {
			t.Fatal("inconsistent or duplicate shared authorities returned installable history")
		}
	}
}

func selectSSOMigrationHistories(catalog []migrationHistory, selected []int) []migrationHistory {
	var histories []migrationHistory
	for _, index := range selected {
		histories = append(histories, catalog[index])
	}
	return histories
}

func ssoMigrationSelectionName(selected []int) string {
	if len(selected) == 0 {
		return "fresh"
	}
	name := "existing"
	for _, index := range selected {
		name += string(rune('0' + index))
	}
	return name
}
