package reference

import (
	"reflect"
	"slices"
	"testing"

	identityhttp "github.com/faustbrian/go-identity/http"
	migrations "github.com/faustbrian/go-migrations/v3"
	ssopg "github.com/faustbrian/go-sso/postgres"
)

func TestSSOProviderDisableSAMLSelection(t *testing.T) {
	c := providerDisableSelectionConfiguration()
	c.SSOProviderDisable.Protocol = "saml"
	if err := validateSSOProviderDisableSelection(c); err != nil {
		t.Fatal("SAML shutdown required a signer, login or another provider feature", err)
	}
	c.HTTPRate = &HTTPRateConfiguration{}
	c.HTTPSSOProviderDisable = &HTTPSSOProviderDisableConfiguration{Origins: []identityhttp.Origin{"https://identity.example.test"}}
	if err := validateSSOProviderDisableSelection(c); err != nil {
		t.Fatal("SAML shutdown rejected the existing original-cookie browser profile", err)
	}
	for _, protocol := range []string{"SAML", "saml2", " saml", "saml "} {
		c.SSOProviderDisable.Protocol = protocol
		if err := validateSSOProviderDisableSelection(c); err == nil {
			t.Fatal("SAML shutdown admitted an inexact protocol selector", protocol)
		}
	}
}

func TestSSOProviderDisableSAMLRetainsNativeMigrationPrefixes(t *testing.T) {
	stores := StoreSet{state: &storeState{features: &featureState{ssoProviderDisable: &ssoProviderDisableState{scope: SSOProviderDisableConfiguration{Protocol: "oidc"}}}}}
	baseline, err := stores.ssoProviderDisableMigrationCatalog(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	stores.state.features.ssoProviderDisable.scope.Protocol = "oauth2"
	oauth, err := stores.ssoProviderDisableMigrationCatalog(t.Context(), nil)
	if err != nil || !reflect.DeepEqual(baseline, oauth) {
		t.Fatal("exact OAuth selection changed the established disable histories", err)
	}
	stores.state.features.ssoProviderDisable.scope.Protocol = "saml"
	saml, err := stores.ssoProviderDisableMigrationCatalog(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(saml) != len(baseline)+1 {
		t.Fatal("SAML shutdown must add only the existing SAML protocol history", len(saml), len(baseline))
	}
	for i, original := range baseline {
		selected := saml[i]
		if original.namespace == "identity_enterprise_oauth2" {
			selected.history = selected.history[:len(original.history)]
			selected.guards = selected.guards[:len(original.guards)]
			selected.owners = make(map[migrations.Version]ModuleID, len(original.owners))
			for version := range original.owners {
				selected.owners[version] = saml[i].owners[version]
			}
		}
		if !reflect.DeepEqual(original, selected) {
			t.Fatal("SAML shutdown rewrote an installed disable prefix", original.namespace)
		}
	}
	for _, want := range []struct {
		namespace string
		sources   []migrations.Source
	}{
		{"identity_enterprise_oauth2", []migrations.Source{
			ssopg.ProviderProtocolMigrationSource{Version: 1, ValidationVersion: 2},
			ssopg.LoginTransactionProtocolMigrationSource{Version: 3, ValidationVersion: 4},
		}},
		{"identity_enterprise_saml", []migrations.Source{
			ssopg.ProviderSAMLProtocolMigrationSource{Version: 1, ValidationVersion: 2},
			ssopg.LoginTransactionSAMLProtocolMigrationSource{Version: 3, ValidationVersion: 4},
		}},
	} {
		index := slices.IndexFunc(saml, func(h migrationHistory) bool { return h.namespace == want.namespace })
		if index < 0 {
			t.Fatal("missing required protocol predecessor", want.namespace)
		}
		selected := saml[index]
		var expected []migrations.Migration
		for _, source := range want.sources {
			loaded, err := source.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			expected = append(expected, loaded...)
		}
		if len(selected.history) != len(expected) || len(selected.owners) != len(expected) {
			t.Fatal("shutdown selected login vault, replay or another unrelated suffix", want.namespace)
		}
		for i, migration := range expected {
			actual := selected.history[i]
			if actual.Version() != migration.Version() || actual.Checksum() != migration.Checksum() || selected.owners[actual.Version()] != "sso/postgres" {
				t.Fatal("shutdown changed the native protocol history or owner", want.namespace, migration.Version())
			}
		}
	}

	t.Run("reselection does not duplicate installed histories", func(t *testing.T) {
		repeated, err := stores.ssoProviderDisableMigrationCatalog(t.Context(), saml)
		if err != nil || !reflect.DeepEqual(repeated, saml) {
			t.Fatal("SAML shutdown duplicated an installed migration history", err)
		}
	})
	t.Run("disabled SAML registration upgrades its original prefixes", func(t *testing.T) {
		registered, err := appendSSOSAMLProviderProtocolHistory(t.Context(), slices.Clone(baseline[:len(baseline)-1]))
		if err != nil {
			t.Fatal(err)
		}
		upgraded, err := stores.ssoProviderDisableMigrationCatalog(t.Context(), registered)
		if err != nil || !reflect.DeepEqual(upgraded, saml) {
			t.Fatal("SAML shutdown did not extend the already installed registration prefixes", err)
		}
	})
	t.Run("co-selected login retains its complete existing histories", func(t *testing.T) {
		stores.state.features.enterpriseSAML = &enterpriseSAMLState{sessionSchema: "session_store"}
		full, err := stores.enterpriseOIDCMigrationCatalog(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		full, err = stores.enterpriseOAuth2MigrationCatalog(t.Context(), full)
		if err != nil {
			t.Fatal(err)
		}
		full, err = appendSSOSAMLProviderProtocolHistory(t.Context(), full)
		if err != nil {
			t.Fatal(err)
		}
		samlIndex := slices.IndexFunc(full, func(h migrationHistory) bool { return h.namespace == "identity_enterprise_saml" })
		for _, step := range []struct {
			source migrations.Source
			guard  migrationGuard
		}{
			{ssopg.LoginTransactionSAMLProtocolMigrationSource{Version: 3, ValidationVersion: 4}, migrationGuard{version: 3,
				schema: "sso_providers", constraints: []string{"login_transactions.login_transactions_saml_lifetime_check"}}},
			{ssopg.SAMLReplayMigrationSource{Version: 5}, migrationGuard{version: 5, schema: "sso_providers", tables: []string{"saml_replay_members"}}},
		} {
			if err := appendEnterpriseMigration(t.Context(), &full[samlIndex], "sso/postgres", step.source, step.guard); err != nil {
				t.Fatal(err)
			}
		}
		selected, err := stores.ssoProviderDisableMigrationCatalog(t.Context(), slices.Clone(full))
		if err != nil || !reflect.DeepEqual(selected, full) {
			t.Fatal("SAML shutdown changed or duplicated co-selected login histories", err)
		}
	})
}
